//! Explicit local verification findings and observation settlement.

use super::SubmitError;
use super::coordinator::{
    Coordinator, Work, installation_path, platform_error, store_error, update_phase,
};
use super::gate::{self, AdmissionContext, GateRequest, HostFacts, ProfileFacts};
use super::realizer::{StagingDir, check_cancelled, run_verify_probes};
use crate::domain::preparation::{
    PreparedRealizationRecord, ReadinessFreshness, ReadinessInvalidationReason, ReadinessRecord,
    ReadinessScope, ReadinessStatus, ResolvedPreparationTarget,
};
use crate::store::{
    Store,
    preparation::{OperationUpdate, VerificationSettlement},
};
use crate::support::Catalog;
use dissect3d_api::{
    ErrorCode, ObservationReason, OperationId, PreparationOperationPhase as Phase,
};

use dissect3d_platform::RelativePath;
use dissect3d_platform::preparation_files::{
    StagedPreparationFile, verify_installed_preparation_file,
    verify_installed_preparation_membership,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

impl Coordinator {
    pub(super) async fn run_verify(
        self: Arc<Self>,
        operation: OperationId,
        request: Verification,
        _permit: OwnedSemaphorePermit,
    ) {
        let service = self.clone();
        let id = operation.clone();
        let result = tokio::task::spawn_blocking(move || service.execute_verify(id, request))
            .await
            .unwrap_or(Err(ErrorCode::StoreUnavailable));
        if let Err(error) = result {
            self.settle_error(operation, error).await;
        }
    }

    fn execute_verify(
        &self,
        operation: OperationId,
        request: Verification,
    ) -> Result<(), ErrorCode> {
        check_cancelled(&self.cancel)?;
        update_phase(&self.store, operation.clone(), Phase::Verifying)?;
        let (host, scope) = request.host.snapshot();
        let active = self
            .store
            .query_active_installation(request.target.clone())
            .map_err(store_error)?
            .filter(|active| active.target == request.target);
        let Some(active) = active else {
            return unprepared(&self.store, operation, host, &request.facts);
        };
        let work = self
            .work(
                &request.catalog,
                request.target,
                request.kind,
                scope.clone(),
            )
            .map_err(SubmitError::code)?;
        let result = self.verify_installed(&work, &active, host, &request.facts);
        check_cancelled(&self.cancel)?;
        let (current_host, current_scope) = request.host.snapshot();
        let result = result.and_then(|()| {
            compatibility(current_host, &request.facts).map_err(VerifyFailure::host)?;
            if let Some(reason) = current_scope.invalidations_from(&scope).into_iter().next() {
                return Err(VerifyFailure::scope_changed(reason));
            }
            Ok(())
        });
        let readiness = work.readiness(&operation, &active.realization_id, &active.digest)?;
        settle(&self.store, operation, readiness, result)
    }

    fn verify_installed(
        &self,
        work: &Work,
        active: &PreparedRealizationRecord,
        host: super::HostFacts,
        facts: &super::gate::ProfileFacts,
    ) -> Result<(), VerifyFailure> {
        compatibility(host, facts).map_err(VerifyFailure::host)?;
        let installed = self.installed_files(work, active)?;
        self.check_installed_files(&installed)?;
        let context = StagingDir {
            root: &self.root,
            path: &installed.path,
            cancelled: &self.cancel,
        };
        use crate::support::declarations::VerifyProbe;
        let mut probes = work.runtime.verify_probes.clone();
        if !probes
            .iter()
            .any(|probe| matches!(probe, VerifyProbe::FallbackGuardCheck {}))
        {
            probes.push(VerifyProbe::FallbackGuardCheck {});
        }
        run_verify_probes(
            &context,
            &installed.runtime,
            &probes,
            &work.runtime.declared_cpu_fallbacks,
            Duration::from_secs(60),
        )
        .map_err(VerifyFailure::runtime)?;
        self.check_installed_files(&installed)
    }

    fn installed_files(
        &self,
        work: &Work,
        active: &PreparedRealizationRecord,
    ) -> Result<InstalledFiles, VerifyFailure> {
        use VerifyFailure;
        let path = installation_path(&active.target, &active.realization_id)
            .map_err(VerifyFailure::runtime)?;
        let installed = StagingDir {
            root: &self.root,
            path: &path,
            cancelled: &self.cancel,
        };
        let runtime = work
            .realizer
            .inspect(&work.runtime, &installed)
            .map_err(VerifyFailure::runtime)?;
        let mut assets = Vec::new();
        for file in work.assets.iter().flat_map(|asset| &asset.files) {
            let path = installed
                .child(&format!("assets/{}", file.relative_path.as_str()))
                .map_err(VerifyFailure::asset)?;
            let digest = file
                .sha256
                .clone()
                .ok_or(ErrorCode::IntegrityCheckFailed)
                .map_err(VerifyFailure::asset)?;
            assets.push(StagedPreparationFile::new(
                path,
                digest,
                file.byte_length,
                false,
            ));
        }
        Ok(InstalledFiles {
            path,
            runtime,
            assets,
        })
    }

    pub(super) fn check_existing_installation(
        &self,
        work: &Work,
        active: &PreparedRealizationRecord,
    ) -> Result<(), VerifyFailure> {
        self.installed_files(work, active)
            .and_then(|installed| self.check_installed_files(&installed))
    }

    fn check_installed_files(&self, installed: &InstalledFiles) -> Result<(), VerifyFailure> {
        for file in &installed.assets {
            verify_installed_preparation_file(&self.root, file, &self.cancel)
                .map_err(platform_error)
                .map_err(VerifyFailure::asset)?;
        }
        for file in &installed.runtime.files {
            verify_installed_preparation_file(&self.root, file, &self.cancel)
                .map_err(platform_error)
                .map_err(VerifyFailure::runtime)?;
        }
        verify_installed_preparation_membership(
            &self.root,
            &installed.path,
            installed.assets.iter().chain(&installed.runtime.files),
            &self.cancel,
        )
        .map_err(platform_error)
        .map_err(VerifyFailure::runtime)?;
        Ok(())
    }

    pub(super) fn current_invalidations(
        &self,
        catalog: &Catalog,
        active: &PreparedRealizationRecord,
        evidence: &ReadinessRecord,
        host: super::HostFacts,
        facts: &super::gate::ProfileFacts,
        scope: ReadinessScope,
    ) -> Vec<crate::domain::preparation::ReadinessInvalidationReason> {
        use crate::domain::preparation::ReadinessInvalidationReason as Reason;
        let mut reasons = evidence.scope.as_ref().map_or_else(
            || vec![Reason::HostEnvironmentChanged],
            |prior| scope.invalidations_from(prior),
        );
        if let Err(error) = compatibility(host, facts) {
            if let Some(reason) = VerifyFailure::host(error).invalidation
                && !reasons.contains(&reason)
            {
                reasons.push(reason);
            }
            return reasons;
        }
        let kind = match &active.target {
            ResolvedPreparationTarget::Model { .. } => {
                dissect3d_api::PreparationOperationKind::ModelsPrepare
            }
            ResolvedPreparationTarget::Runtime { .. } => {
                dissect3d_api::PreparationOperationKind::RuntimesPrepare
            }
        };
        let Ok(work) = self.work(catalog, active.target.clone(), kind, scope) else {
            reasons.push(Reason::RuntimeIntegrityFailed);
            return reasons;
        };
        if let Some(reason) = self
            .installed_files(&work, active)
            .and_then(|installed| self.check_installed_files(&installed))
            .err()
            .and_then(|failure| failure.invalidation)
            && !reasons.contains(&reason)
        {
            reasons.push(reason);
        }
        reasons
    }
}
struct InstalledFiles {
    path: RelativePath,
    runtime: super::realizer::StagedRuntime,
    assets: Vec<StagedPreparationFile>,
}

pub(super) struct Verification {
    pub(super) catalog: Arc<Catalog>,
    pub(super) target: ResolvedPreparationTarget,
    pub(super) kind: dissect3d_api::PreparationOperationKind,
    pub(super) host: super::HostSource,
    pub(super) facts: super::gate::ProfileFacts,
}

pub(super) fn compatibility(
    host: HostFacts,
    profile: &ProfileFacts,
) -> Result<(), gate::GateError> {
    // Verification measures the target and the local prerequisites. Holding
    // a verify grant does not award tested support or qualification rights.
    let isolation = host.offline_isolation;
    gate::evaluate_admission(
        &AdmissionContext { host },
        &GateRequest {
            profile,
            needs_acquisition: false,
            acquisition_provider: None,
            holds_qualify_grant: true,
            evaluation_consent: true,
        },
    )?;
    if isolation != dissect3d_api::OfflineIsolationStatus::Ready {
        return Err(gate::GateError::OfflineIsolationUnavailable);
    }
    Ok(())
}

pub(super) fn unprepared(
    store: &Store,
    operation: OperationId,
    host: HostFacts,
    profile: &ProfileFacts,
) -> Result<(), ErrorCode> {
    let mut findings = vec![finding(
        "not_prepared",
        "installation",
        "prepare_or_choose_an_installed_target",
    )];
    if let Err(error) = compatibility(host, profile) {
        findings.push(compatibility_finding(error));
    }
    store
        .update_preparation_phase(
            operation,
            OperationUpdate {
                phase: Phase::Failed,
                findings,
                progress: None,
                error: Some(ErrorCode::NotPrepared),
            },
        )
        .map_err(store_error)
}

pub(super) fn settle(
    store: &Store,
    operation: OperationId,
    mut record: ReadinessRecord,
    verification: Result<(), VerifyFailure>,
) -> Result<(), ErrorCode> {
    let error = if let Err(failure) = verification {
        if failure.code == ErrorCode::EngineStopping {
            return Err(failure.code);
        }
        record.status = ReadinessStatus::Invalid;
        record.freshness = ReadinessFreshness::Fresh;
        record.findings.push(failure.finding);
        record.invalidation_reasons.extend(failure.invalidation);
        Some(failure.code)
    } else {
        None
    };
    store
        .settle_preparation_verification(
            record,
            VerificationSettlement {
                operation_id: operation,
                error,
            },
        )
        .map_err(store_error)
}

pub(super) struct VerifyFailure {
    code: ErrorCode,
    finding: ObservationReason,
    pub(super) invalidation: Option<ReadinessInvalidationReason>,
}

impl VerifyFailure {
    pub(super) fn runtime(code: ErrorCode) -> Self {
        Self {
            code,
            finding: finding(
                "runtime_integrity_failed",
                "runtime",
                "verify_or_repair_managed_runtime",
            ),
            invalidation: Some(ReadinessInvalidationReason::RuntimeIntegrityFailed),
        }
    }

    pub(super) fn asset(code: ErrorCode) -> Self {
        Self {
            code,
            finding: finding(
                "asset_integrity_failed",
                "assets",
                "verify_or_repair_assets",
            ),
            invalidation: Some(ReadinessInvalidationReason::AssetIntegrityFailed),
        }
    }

    fn scope_changed(reason: ReadinessInvalidationReason) -> Self {
        Self {
            code: ErrorCode::IncompatibleProfile,
            finding: invalidation_finding(&reason),
            invalidation: Some(reason),
        }
    }

    pub(super) fn host(error: gate::GateError) -> Self {
        Self {
            code: error.code(),
            finding: compatibility_finding(error),
            invalidation: match error {
                gate::GateError::OfflineIsolationUnavailable => {
                    Some(ReadinessInvalidationReason::OfflineIsolationUnavailable)
                }
                gate::GateError::IncompatibleProfile => {
                    Some(ReadinessInvalidationReason::HostEnvironmentChanged)
                }
                _ => None,
            },
        }
    }
}

fn finding(code: &str, field: &str, guidance: &str) -> ObservationReason {
    ObservationReason {
        code: code.into(),
        field: field.into(),
        guidance: guidance.into(),
    }
}

fn compatibility_finding(error: gate::GateError) -> ObservationReason {
    match error {
        gate::GateError::OfflineIsolationUnavailable => finding(
            "offline_isolation_unavailable",
            "offline_isolation",
            "configure_the_native_offline_boundary",
        ),
        gate::GateError::IncompatibleProfile => finding(
            "incompatible_profile",
            "compatibility",
            "choose_a_compatible_profile",
        ),
        _ => finding(
            "verification_prerequisite_missing",
            "compatibility",
            "review_preparation_prerequisites",
        ),
    }
}

/// Projects exact installed preparation evidence over the existing catalog and
/// execution observations. Called only on the bounded blocking discovery pool.
pub(in crate::preparation) struct PreparationFacts {
    pub(super) service: std::sync::Arc<super::PreparationService>,
    pub(super) base: std::sync::Arc<dyn crate::support::ObservationSource>,
}

impl crate::support::ObservationSource for PreparationFacts {
    fn facts(&self, scope: &crate::support::InspectionScope) -> crate::support::ObservationFacts {
        use crate::support::InspectionScope;
        use dissect3d_api::PreparationTarget;
        let mut facts = self.base.facts(scope);
        let service = &self.service;
        let target = match scope {
            InspectionScope::Runtime { runtime_ref, .. } => {
                if !service
                    .catalog
                    .runtime(runtime_ref)
                    .is_some_and(|runtime| runtime.realization.is_some())
                {
                    return facts;
                }
                PreparationTarget::Runtime {
                    selector: runtime_ref.clone(),
                }
            }
            InspectionScope::Selection(selection) => {
                if !service
                    .catalog
                    .model(&selection.support_ref)
                    .is_some_and(|model| !model.asset_closures.is_empty())
                {
                    return facts;
                }
                PreparationTarget::Model {
                    selector: selection.support_ref.clone(),
                    runtime_selector: Some(selection.runtime_ref.clone()),
                    variant: Some(selection.variant.clone()),
                }
            }
            InspectionScope::Binding { .. } => return facts,
        };
        let (host, scope) = service.host.snapshot();
        let Ok(resolved) = super::profile::resolve(&service.catalog, &target, &host) else {
            return facts;
        };
        let active = match service
            .store
            .query_active_installation(resolved.target.clone())
        {
            Ok(Some(active)) if active.target == resolved.target => active,
            Ok(_) => return facts,
            Err(_) => {
                facts.unknowns.push(finding(
                    "store_unavailable",
                    "installation",
                    "retry_discovery",
                ));
                return facts;
            }
        };
        facts.installation_status = "installed".into();
        facts.realization = Some(active.realization_id.clone());
        facts
            .blockers
            .retain(|reason| reason.code != "not_prepared");
        let configuration = resolved
            .target
            .readiness_configuration(&active.realization_id, &service.catalog.revision);
        let Ok(Some(record)) = service.store.query_latest_readiness(configuration) else {
            facts.readiness_status = "not_checked".into();
            facts.freshness = "stale".into();
            return facts;
        };
        let profile = &resolved.facts;
        #[cfg(test)]
        let profile = service.profile_override.as_ref().unwrap_or(profile);
        let mut reasons = record.invalidation_reasons.clone();
        let live = service
            .coordinator
            .as_ref()
            .map_or_else(Vec::new, |coordinator| {
                coordinator.current_invalidations(
                    &service.catalog,
                    &active,
                    &record,
                    host,
                    profile,
                    scope,
                )
            });
        for reason in &live {
            if !reasons.contains(reason) {
                reasons.push(*reason);
            }
        }
        facts.configuration_id = Some(record.configuration_id);
        facts.fingerprint = Some(record.fingerprint.as_str().to_owned());
        facts.check_id = Some(record.check_id);
        facts.checked_at_ms = u64::try_from(record.checked_at_ms).ok();
        facts.findings = record.findings;
        facts.invalidation_reasons = reasons.iter().map(invalidation_finding).collect();
        facts.readiness_status =
            if !reasons.is_empty() || record.status == ReadinessStatus::Invalid {
                "invalid"
            } else if record.status == ReadinessStatus::Ready {
                "ready"
            } else {
                "not_checked"
            }
            .into();
        facts.freshness = if !live.is_empty() {
            "invalidated"
        } else {
            match record.freshness {
                ReadinessFreshness::Fresh => "fresh",
                ReadinessFreshness::Stale => "stale",
                ReadinessFreshness::Invalidated => "invalidated",
            }
        }
        .into();
        facts
            .blockers
            .extend(facts.invalidation_reasons.iter().cloned());
        facts
    }
}

fn invalidation_finding(reason: &ReadinessInvalidationReason) -> ObservationReason {
    let code = match reason {
        ReadinessInvalidationReason::AssetIntegrityFailed => "asset_integrity_failed",
        ReadinessInvalidationReason::RuntimeIntegrityFailed => "runtime_integrity_failed",
        ReadinessInvalidationReason::HostEnvironmentChanged => "host_environment_changed",
        ReadinessInvalidationReason::PolicyRevisionChanged => "policy_revision_changed",
        ReadinessInvalidationReason::CoverageRevisionChanged => "coverage_revision_changed",
        ReadinessInvalidationReason::ConformanceKitVersionChanged => {
            "conformance_kit_version_changed"
        }
        ReadinessInvalidationReason::OfflineIsolationUnavailable => "offline_isolation_unavailable",
        ReadinessInvalidationReason::OfflineDependencyMissing => "offline_dependency_missing",
    };
    finding(code, "readiness", "verify_the_selected_realization")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::preparation::ReadinessScope;
    use dissect3d_api::ContentDigest;

    #[test]
    fn detects_each_scope_change_and_derives_an_exact_fingerprint() {
        use ReadinessInvalidationReason as Reason;
        let initial = ReadinessScope {
            host_os_build: Some("controlled-build-a".into()),
            accelerator_identity: Some("controlled-device-a".into()),
            driver_version: Some("controlled-driver-a".into()),
            offline_policy_revision: Some("controlled-policy-a".into()),
            offline_coverage_revision: Some("controlled-coverage-a".into()),
            conformance_kit_version: Some("controlled-kit-a".into()),
        };
        let digest = ContentDigest::parse("1".repeat(64)).unwrap();
        let hash = initial.fingerprint(&digest).unwrap();
        assert!(initial.invalidations_from(&initial).is_empty());
        let cases = [
            (
                ReadinessScope {
                    host_os_build: None,
                    ..initial.clone()
                },
                Reason::HostEnvironmentChanged,
            ),
            (
                ReadinessScope {
                    accelerator_identity: None,
                    ..initial.clone()
                },
                Reason::HostEnvironmentChanged,
            ),
            (
                ReadinessScope {
                    driver_version: None,
                    ..initial.clone()
                },
                Reason::HostEnvironmentChanged,
            ),
            (
                ReadinessScope {
                    offline_policy_revision: None,
                    ..initial.clone()
                },
                Reason::PolicyRevisionChanged,
            ),
            (
                ReadinessScope {
                    offline_coverage_revision: None,
                    ..initial.clone()
                },
                Reason::CoverageRevisionChanged,
            ),
            (
                ReadinessScope {
                    conformance_kit_version: None,
                    ..initial.clone()
                },
                Reason::ConformanceKitVersionChanged,
            ),
        ];
        for (changed, expected) in cases {
            assert_eq!(changed.invalidations_from(&initial), [expected]);
            assert_ne!(changed.fingerprint(&digest).unwrap(), hash);
        }
        assert_ne!(
            initial
                .fingerprint(&ContentDigest::parse("2".repeat(64)).unwrap())
                .unwrap(),
            hash
        );
    }
}
