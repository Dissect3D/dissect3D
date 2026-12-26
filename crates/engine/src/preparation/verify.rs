//! Explicit local verification findings and observation settlement.

use super::SubmitError;
use super::coordinator::{
    Coordinator, Work, installation_path, legacy_installation_path, platform_error, store_error,
    update_phase,
};
use super::gate::{
    self, AdmissionContext, GateRequest, HostAccelerator, HostArch, HostFacts, HostOs, ProfileFacts,
};
use super::hybrid_realizer::check_inventory_binding;
use super::realizer::{StagingDir, check_cancelled, run_verify_probes};
use crate::domain::preparation::{
    DispatchReadinessWitness, PreparedRealizationRecord, ReadinessFreshness,
    ReadinessInvalidationReason, ReadinessRecord, ReadinessStatus, ResolvedPreparationTarget,
    StoredReadinessScope,
};
use crate::store::{
    Store,
    preparation::{ActiveReadiness, OperationUpdate, VerificationSettlement},
};
use crate::support::{Catalog, evidence::ACTIVE_CONFORMANCE_KIT_VERSION};
use dissect3d_api::{
    AcceleratorKind, ErrorCode, ObservationReason, OperationId, PreparationOperationPhase as Phase,
    ResolvedJob,
};

use dissect3d_platform::preparation_files::{
    StagedPreparationFile, installation_exists, verify_installed_preparation_file,
    verify_installed_preparation_membership,
};
use dissect3d_platform::{PlatformError, RelativePath};
use std::path::PathBuf;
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
        let active = self
            .store
            .query_active_readiness(request.target.clone(), request.catalog.revision.clone())
            .map_err(store_error)?
            .filter(|active| active.installation.target == request.target);
        if request.incompatible_declaration {
            return settle_incompatible_profile(&self.store, operation, &request, active);
        }
        let (host, scope) = request.host.fresh_observation(&self.store);
        let Some(active) = active else {
            return unprepared(&self.store, operation, host, &request.facts);
        };
        let Some(scope) = scope else {
            let failure =
                VerifyFailure::scope_changed(ReadinessInvalidationReason::HostEnvironmentChanged);
            return settle_failed_check(&self.store, operation, active.readiness, failure);
        };
        let work = self
            .work(
                &request.catalog,
                request.target,
                request.kind,
                scope.clone(),
            )
            .map_err(SubmitError::code)?;
        let active = active.installation;
        let result = self.verify_installed(&work, &active, host, &request.facts);
        check_cancelled(&self.cancel)?;
        let (current_host, current_scope) = request.host.fresh_observation(&self.store);
        let result = result.and_then(|()| {
            compatibility(current_host, &request.facts).map_err(VerifyFailure::host)?;
            let current_scope = current_scope.ok_or_else(|| {
                VerifyFailure::scope_changed(ReadinessInvalidationReason::HostEnvironmentChanged)
            })?;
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
        self.check_installed_files(&installed, &self.cancel)?;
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
            &work.declared_cpu_fallbacks,
            Duration::from_secs(60),
        )
        .map_err(VerifyFailure::runtime)?;
        self.check_installed_files(&installed, &self.cancel)
    }

    fn installed_files(
        &self,
        work: &Work,
        active: &PreparedRealizationRecord,
    ) -> Result<InstalledFiles, VerifyFailure> {
        use VerifyFailure;
        let mut path = installation_path(&active.target, &active.realization_id)
            .map_err(VerifyFailure::runtime)?;
        if matches!(active.target, ResolvedPreparationTarget::Runtime { .. })
            && !installation_exists(&self.root, &path)
                .map_err(platform_error)
                .map_err(VerifyFailure::runtime)?
        {
            path = legacy_installation_path(&active.target, &active.realization_id)
                .map_err(VerifyFailure::runtime)?;
        }
        let installed = StagingDir {
            root: &self.root,
            path: &path,
            cancelled: &self.cancel,
        };
        let runtime = work
            .realizer
            .inspect(&work.runtime, &installed)
            .map_err(VerifyFailure::runtime)?;
        if work.runtime.kind == crate::support::declarations::RealizationKind::Hybrid {
            check_inventory_binding(&runtime, &installed, &active.blobs)
                .map_err(VerifyFailure::runtime)?;
        }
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
            .and_then(|installed| self.check_installed_files(&installed, &self.cancel))
    }

    fn check_installed_files(
        &self,
        installed: &InstalledFiles,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<(), VerifyFailure> {
        for file in &installed.assets {
            verify_installed_preparation_file(&self.root, file, cancelled)
                .map_err(installed_member_error)
                .map_err(VerifyFailure::asset)?;
        }
        let files = &installed.runtime.files;
        let check = |i: usize| verify_installed_preparation_file(&self.root, &files[i], cancelled);
        #[cfg(windows)]
        let verified = super::installed_readers::verify_members(files.len(), cancelled, check);
        #[cfg(not(windows))]
        let verified = (0..files.len()).try_for_each(check);
        verified
            .map_err(installed_member_error)
            .map_err(VerifyFailure::runtime)?;
        verify_installed_preparation_membership(
            &self.root,
            &installed.path,
            installed.assets.iter().chain(&installed.runtime.files),
            cancelled,
        )
        .map_err(installed_member_error)
        .map_err(VerifyFailure::runtime)?;
        Ok(())
    }
}

fn installed_member_error(error: PlatformError) -> ErrorCode {
    match error {
        PlatformError::NotFound => ErrorCode::IntegrityCheckFailed,
        other => platform_error(other),
    }
}

/// Request-time checks compare the recorded evidence with live host facts.
/// Explicit verification and the bound launch check own file and namespace I/O.
pub(super) fn readiness_scope_invalidations(
    evidence: &ReadinessRecord,
    mut host: HostFacts,
    facts: &ProfileFacts,
    scope: Option<&StoredReadinessScope>,
) -> Vec<ReadinessInvalidationReason> {
    use ReadinessInvalidationReason as Reason;
    let mut reasons = match (scope, evidence.scope.as_ref()) {
        (Some(current), Some(prior)) => current.invalidations_from(prior),
        (None, Some(StoredReadinessScope::V2(prior)))
            if matches!(
                host.accelerator,
                HostAccelerator::CpuOnly | HostAccelerator::Unknown
            ) =>
        {
            // An absent or unobserved device supplies no replacement identity.
            // Check the known host and declaration fields without making this
            // prior accelerator usable for authorization, verification or launch.
            let mut reasons = Vec::new();
            if !matches!(
                (host.os, prior.os.as_str()),
                (HostOs::Windows, "windows") | (HostOs::Macos, "macos")
            ) || !matches!(
                (host.arch, prior.arch.as_str()),
                (HostArch::X86_64, "x86_64") | (HostArch::Aarch64, "aarch64")
            ) {
                reasons.push(Reason::HostEnvironmentChanged);
            }
            if prior.active_kit_version != ACTIVE_CONFORMANCE_KIT_VERSION {
                reasons.push(Reason::ConformanceKitVersionChanged);
            }
            host.accelerator = match prior.accelerator_kind {
                AcceleratorKind::Cuda => HostAccelerator::NvidiaCuda {
                    driver_version: prior.driver_scope.clone(),
                },
                AcceleratorKind::Mps => HostAccelerator::AppleMps,
            };
            reasons
        }
        _ => return vec![Reason::HostEnvironmentChanged],
    };
    if let Err(error) = compatibility(host, facts)
        && let Some(reason) = VerifyFailure::host(error).invalidation
        && !reasons.contains(&reason)
    {
        reasons.push(reason);
    }
    reasons
}
struct InstalledFiles {
    path: RelativePath,
    runtime: super::realizer::StagedRuntime,
    assets: Vec<StagedPreparationFile>,
}

/// Paths from the exact sealed installation whose readiness was captured.
pub(crate) struct PreparedExecution {
    pub(crate) target: ResolvedPreparationTarget,
    pub(crate) interpreter: PathBuf,
    pub(crate) python_home: PathBuf,
    pub(crate) module_dir: RelativePath,
    pub(crate) runtime_files: Vec<StagedPreparationFile>,
    pub(crate) asset_files: std::collections::BTreeMap<String, Vec<PathBuf>>,
    pub(crate) accelerator: Option<String>,
}

type AssetPaths = std::collections::BTreeMap<String, Vec<PathBuf>>;
fn asset_paths(
    context: &StagingDir<'_>,
    assets: &[crate::support::declarations::AssetClosure],
) -> Result<AssetPaths, ErrorCode> {
    assets
        .iter()
        .map(|asset| {
            let files = asset
                .files
                .iter()
                .map(|file| {
                    let path = context.child(&format!("assets/{}", file.relative_path.as_str()))?;
                    Ok(context.root.path_for_native_vfs(&path))
                })
                .collect::<Result<Vec<_>, ErrorCode>>()?;
            Ok((asset.asset_id.clone(), files))
        })
        .collect()
}

impl super::PreparationService {
    /// A small document requires no capability evidence. Only inspect the
    /// installed inventory and host when the conservative bound is exceeded.
    pub(super) fn check_task_resolution(
        &self,
        selection: &dissect3d_api::SelectionSnapshot,
        active: &PreparedRealizationRecord,
    ) -> Result<(), ErrorCode> {
        use crate::domain::adapter_platform::{ResolutionError, serialize_prepared_resolution};
        let model = self
            .catalog
            .model(&selection.support_ref)
            .ok_or(ErrorCode::NotPrepared)?;
        let runtime = self
            .catalog
            .runtime(&selection.runtime_ref)
            .ok_or(ErrorCode::NotPrepared)?;
        if super::profile::incompatible_declaration(&self.catalog, runtime, Some(model)) {
            return Err(ErrorCode::IncompatibleProfile);
        }
        let task = model
            .tasks
            .iter()
            .find(|task| task.id == selection.task_binding_id)
            .ok_or(ErrorCode::NotPrepared)?;
        let shape = task.registered_shape().ok_or(ErrorCode::NotPrepared)?;
        let policy = task
            .registered()
            .ok_or(ErrorCode::NotPrepared)?
            .policy()
            .candidate_policy();
        let coordinator = self.coordinator.as_ref().ok_or(ErrorCode::NotPrepared)?;
        let path = installation_path(&active.target, &active.realization_id)?;
        let context = StagingDir {
            root: &coordinator.root,
            path: &path,
            cancelled: &coordinator.cancel,
        };
        let paths = asset_paths(&context, &model.asset_closures)?;
        match serialize_prepared_resolution(
            selection,
            shape,
            &runtime.declared_cpu_fallbacks,
            &paths,
            "",
            policy,
        ) {
            Ok(_) => return Ok(()),
            Err(ResolutionError::Encoding) => return Err(ErrorCode::IntegrityCheckFailed),
            Err(ResolutionError::TooLarge | ResolutionError::UnsupportedPolicy) => {}
        }
        let scope = self
            .host
            .readiness_scope(&self.store)
            .ok_or(ErrorCode::NotPrepared)?;
        let installed = self.execution_paths(active, scope)?;
        self.check_installed_resolution(selection, &installed)
    }

    pub(crate) fn check_installed_resolution(
        &self,
        selection: &dissect3d_api::SelectionSnapshot,
        installed: &PreparedExecution,
    ) -> Result<(), ErrorCode> {
        use crate::domain::adapter_platform::{ResolutionError, serialize_prepared_resolution};
        let model = self
            .catalog
            .model(&selection.support_ref)
            .ok_or(ErrorCode::NotPrepared)?;
        let runtime = self
            .catalog
            .runtime(&selection.runtime_ref)
            .ok_or(ErrorCode::NotPrepared)?;
        let task = model
            .tasks
            .iter()
            .find(|task| task.id == selection.task_binding_id)
            .ok_or(ErrorCode::NotPrepared)?;
        let shape = task.registered_shape().ok_or(ErrorCode::NotPrepared)?;
        let policy = task
            .registered()
            .ok_or(ErrorCode::NotPrepared)?
            .policy()
            .candidate_policy();
        let digest = super::worker_resolution::sealed_host_digest(
            &self.store.preparation_root(),
            installed,
        )?;
        serialize_prepared_resolution(
            selection,
            shape,
            &runtime.declared_cpu_fallbacks,
            &installed.asset_files,
            &digest,
            policy,
        )
        .map(|_| ())
        .map_err(|error| match error {
            ResolutionError::TooLarge | ResolutionError::UnsupportedPolicy => {
                ErrorCode::IncompatibleProfile
            }
            ResolutionError::Encoding => ErrorCode::IntegrityCheckFailed,
        })
    }

    pub(crate) fn dispatch_host(&self) -> super::HostSource {
        self.host.clone()
    }

    /// Polling uses cached scope and checks the sealed host only when the task needs the larger cap.
    /// The attempt preparation path verifies the sealed files before launch.
    pub(crate) fn dispatch_readiness(
        &self,
        admitted: &ResolvedJob,
    ) -> Result<DispatchReadinessWitness, ErrorCode> {
        let target = ResolvedPreparationTarget::for_job(admitted);
        let active = self
            .store
            .query_active_readiness(target.clone(), self.catalog.revision.clone())
            .map_err(store_error)?
            .filter(|active| {
                active.installation.target == target
                    && active.installation.realization_id == admitted.readiness.runtime_realization
                    && active.installation.digest == admitted.readiness.integrity_sha256
            })
            .ok_or(ErrorCode::NotPrepared)?;
        self.check_task_resolution(&admitted.selection, &active.installation)?;
        let scope = self
            .host
            .readiness_scope(&self.store)
            .ok_or(ErrorCode::NotPrepared)?;
        let ready = active.readiness.filter(|record| {
            record.ready_and_fresh()
                && !(self.host.requires_current_physical_scope()
                    && record.requires_physical_reverification())
                && record.check_id == admitted.readiness.check_id
                && record.fingerprint == admitted.readiness.fingerprint
                && record
                    .scope
                    .as_ref()
                    .is_some_and(|prior| scope.invalidations_from(prior).is_empty())
        });
        let Some(ready) = ready else {
            return self.substitute_dispatch_witness(admitted);
        };
        Ok(DispatchReadinessWitness {
            original_check_id: admitted.readiness.check_id.clone(),
            selected_check_id: ready.check_id,
            selected_sequence: None,
            configuration_id: ready.configuration_id,
            catalog_revision: self.catalog.revision.clone(),
            realization_id: active.installation.realization_id,
            realization_digest: active.installation.digest,
            scope_digest: ready.fingerprint,
            target,
            scope: ready.scope.ok_or(ErrorCode::NotPrepared)?,
        })
    }

    pub(crate) fn matches_dispatch_scope(
        &self,
        scope: &StoredReadinessScope,
        device: &crate::resources::PrivateDeviceSnapshot,
    ) -> bool {
        match scope {
            StoredReadinessScope::V2(scope) => {
                super::host::observed_scope(device, &self.store).as_ref() == Some(scope)
            }
            StoredReadinessScope::V1(_) => !self.host.requires_current_physical_scope(),
        }
    }

    pub(crate) fn launch_physical_scope(
        &self,
        ordinal: Option<&str>,
    ) -> Result<
        (
            Option<crate::domain::preparation::ReadinessScopeV2>,
            Option<crate::support::evidence::HardwareClass>,
        ),
        ErrorCode,
    > {
        if !self.host.requires_current_physical_scope() {
            return Ok((None, None));
        }
        let (facts, scope) = self.host.fresh_observation(&self.store);
        match scope {
            Some(StoredReadinessScope::V2(scope))
                if ordinal == Some(scope.selected_ordinal.as_str()) =>
            {
                Ok((Some(scope), facts.hardware_class))
            }
            _ => Err(ErrorCode::NotPrepared),
        }
    }

    pub(crate) fn check_exact_retry_readiness(
        &self,
        admitted: &ResolvedJob,
    ) -> Result<(), ErrorCode> {
        let active = self.require_exact_readiness(admitted, &admitted.readiness)?;
        self.check_task_resolution(&admitted.selection, &active)
    }

    /// The bind freezes the selected check. A later verification can rotate
    /// readiness without changing the installation backing this attempt.
    pub(crate) fn recheck_bound_installation(
        &self,
        witness: &DispatchReadinessWitness,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<(), ErrorCode> {
        let active = self
            .store
            .query_active_readiness(witness.target.clone(), witness.catalog_revision.clone())
            .map_err(store_error)?
            .ok_or(ErrorCode::NotPrepared)?
            .installation;
        let scope = self
            .host
            .readiness_scope(&self.store)
            .ok_or(ErrorCode::NotPrepared)?;
        if active.target != witness.target
            || active.realization_id != witness.realization_id
            || active.digest != witness.realization_digest
            || scope != witness.scope
        {
            return Err(ErrorCode::NotPrepared);
        }
        let coordinator = self.coordinator.as_ref().ok_or(ErrorCode::NotPrepared)?;
        let work = coordinator
            .work(
                &self.catalog,
                active.target.clone(),
                dissect3d_api::PreparationOperationKind::ModelsPrepare,
                scope,
            )
            .map_err(SubmitError::code)?;
        coordinator
            .installed_files(&work, &active)
            .and_then(|installed| coordinator.check_installed_files(&installed, cancelled))
            .map_err(|failure| {
                if !cancelled.load(std::sync::atomic::Ordering::Acquire)
                    && failure.code == ErrorCode::IntegrityCheckFailed
                    && let Some(reason) = failure.invalidation
                {
                    let _ = self
                        .store
                        .invalidate_bound_installation(witness.clone(), reason);
                }
                failure.code
            })
    }

    pub(crate) fn prepared_dispatch_execution(
        &self,
        admitted: &ResolvedJob,
        witness: &DispatchReadinessWitness,
    ) -> Result<PreparedExecution, ErrorCode> {
        let readiness = dissect3d_api::PreparedReadiness {
            check_id: witness.selected_check_id.clone(),
            fingerprint: witness.scope_digest.clone(),
            runtime_realization: witness.realization_id.clone(),
            integrity_sha256: witness.realization_digest.clone(),
        };
        let active = self.require_exact_readiness(admitted, &readiness)?;
        let scope = self
            .host
            .readiness_scope(&self.store)
            .filter(|scope| scope == &witness.scope)
            .ok_or(ErrorCode::NotPrepared)?;
        self.execution_paths(&active, scope)
    }

    pub(super) fn require_exact_readiness(
        &self,
        admitted: &ResolvedJob,
        expected: &dissect3d_api::PreparedReadiness,
    ) -> Result<PreparedRealizationRecord, ErrorCode> {
        let selected = &admitted.selection;
        let host = self.host.facts();
        let resolved = super::profile::resolve(
            &self.catalog,
            &dissect3d_api::PreparationTarget::Model {
                selector: selected.support_ref.clone(),
                runtime_selector: Some(selected.runtime_ref.clone()),
                variant: Some(selected.variant.clone()),
            },
            &host,
        )
        .map_err(SubmitError::code)?;
        if resolved.incompatible_declaration {
            return Err(ErrorCode::IncompatibleProfile);
        }
        #[cfg(test)]
        let profile = self.profile_override.as_ref().unwrap_or(&resolved.facts);
        #[cfg(not(test))]
        let profile = &resolved.facts;
        let (readiness, active) = self
            .exact_current_job_readiness(&resolved.target, profile)?
            .ok_or(ErrorCode::NotPrepared)?;
        if readiness != *expected || active.target != resolved.target {
            return Err(ErrorCode::NotPrepared);
        }
        Ok(active)
    }

    fn execution_paths(
        &self,
        active: &PreparedRealizationRecord,
        scope: StoredReadinessScope,
    ) -> Result<PreparedExecution, ErrorCode> {
        let coordinator = self.coordinator.as_ref().ok_or(ErrorCode::NotPrepared)?;
        let kind = dissect3d_api::PreparationOperationKind::ModelsPrepare;
        let accelerator = scope.ordinal().map(str::to_owned);
        let work = coordinator
            .work(&self.catalog, active.target.clone(), kind, scope)
            .map_err(SubmitError::code)?;
        let installed = coordinator
            .installed_files(&work, active)
            .map_err(|failure| failure.code)?;
        let context = StagingDir {
            root: &coordinator.root,
            path: &installed.path,
            cancelled: &coordinator.cancel,
        };
        let module_dir = context.child(&format!(
            "runtime/{}",
            super::hybrid_realizer::site_packages(&work.runtime)
        ))?;
        let asset_files = asset_paths(&context, &work.assets)?;
        Ok(PreparedExecution {
            target: active.target.clone(),
            interpreter: coordinator
                .root
                .path_for_native_vfs(&installed.runtime.interpreter),
            python_home: coordinator
                .root
                .path_for_native_vfs(&context.child("runtime")?),
            module_dir,
            runtime_files: installed.runtime.files,
            asset_files,
            accelerator,
        })
    }

    /// Dispatch can use a newer explicit verification when the catalog lists
    /// tested support for the job's exact task. A qualification grant applies
    /// only to the verification operation.
    fn substitute_dispatch_witness(
        &self,
        admitted: &ResolvedJob,
    ) -> Result<DispatchReadinessWitness, ErrorCode> {
        let selected = &admitted.selection;
        if !self.catalog.matches_snapshot(selected) {
            return Err(ErrorCode::NotPrepared);
        }
        let (host, scope) = self.host.observation(&self.store);
        let Some(StoredReadinessScope::V2(scope)) = scope else {
            return Err(ErrorCode::NotPrepared);
        };
        let resolved = super::profile::resolve_for_task(
            &self.catalog,
            &dissect3d_api::PreparationTarget::Model {
                selector: selected.support_ref.clone(),
                runtime_selector: Some(selected.runtime_ref.clone()),
                variant: Some(selected.variant.clone()),
            },
            &host,
            Some(&selected.task),
        )
        .map_err(SubmitError::code)?;
        ordinary_dispatch_authority(host, &resolved.facts)?;
        let checks = self
            .store
            .query_dispatch_verification(
                resolved.target.clone(),
                self.catalog.revision.clone(),
                admitted.readiness.clone(),
            )
            .map_err(store_error)?
            .ok_or(ErrorCode::NotPrepared)?;
        let key = self.store.installation_hmac_key().map_err(store_error)?;
        let scope_digest = scope
            .fingerprint(&admitted.readiness.integrity_sha256, &key)
            .map_err(|_| ErrorCode::NotPrepared)?;
        if scope_digest != admitted.readiness.fingerprint
            || !checks.original.equivalent_dispatch_check(
                &checks.selected,
                &admitted.readiness,
                &scope,
            )
        {
            return Err(ErrorCode::NotPrepared);
        }
        Ok(DispatchReadinessWitness {
            original_check_id: checks.original.check_id,
            selected_check_id: checks.selected.check_id,
            selected_sequence: Some(checks.sequence),
            configuration_id: checks.selected.configuration_id,
            catalog_revision: self.catalog.revision.clone(),
            realization_id: admitted.readiness.runtime_realization.clone(),
            realization_digest: admitted.readiness.integrity_sha256.clone(),
            scope_digest,
            target: resolved.target,
            scope: StoredReadinessScope::V2(scope),
        })
    }
}

pub(super) fn ordinary_dispatch_authority(
    host: HostFacts,
    profile: &ProfileFacts,
) -> Result<(), ErrorCode> {
    match gate::evaluate_admission(
        &AdmissionContext { host },
        &GateRequest {
            profile,
            needs_acquisition: false,
            acquisition_provider: None,
            holds_qualify_grant: false,
            evaluation_consent: false,
        },
    ) {
        Ok(gate::GateDecision::TestedSupport) => Ok(()),
        _ => Err(ErrorCode::NotPrepared),
    }
}

pub(super) struct Verification {
    pub(super) catalog: Arc<Catalog>,
    pub(super) target: ResolvedPreparationTarget,
    pub(super) kind: dissect3d_api::PreparationOperationKind,
    pub(super) host: super::HostSource,
    pub(super) facts: super::gate::ProfileFacts,
    pub(super) incompatible_declaration: bool,
}

pub(super) fn compatibility(
    host: HostFacts,
    profile: &ProfileFacts,
) -> Result<(), gate::GateError> {
    // Verification measures the target and the local prerequisites. Holding
    // a verify grant does not award tested support or qualification rights.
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
    Ok(())
}

fn settle_incompatible_profile(
    store: &Store,
    operation: OperationId,
    request: &Verification,
    active: Option<ActiveReadiness>,
) -> Result<(), ErrorCode> {
    let previous = active.map(|active| {
        active.readiness.unwrap_or_else(|| {
            let installation = active.installation;
            // There is no observation for this catalog revision. Bind the
            // failed check to the installation without claiming a host scope.
            ReadinessRecord {
                check_id: String::new(),
                configuration_id: request.target.readiness_configuration(
                    &installation.realization_id,
                    &request.catalog.revision,
                ),
                realization_id: installation.realization_id,
                fingerprint: installation.digest,
                scope: None,
                checked_at_ms: 0,
                status: ReadinessStatus::Invalid,
                freshness: ReadinessFreshness::Fresh,
                findings: Vec::new(),
                invalidation_reasons: Vec::new(),
            }
        })
    });
    let error = gate::GateError::IncompatibleProfile;
    let failure = VerifyFailure {
        code: error.code(),
        finding: compatibility_finding(error),
        invalidation: None,
    };
    settle_failed_check(store, operation, previous, failure)
}

fn settle_failed_check(
    store: &Store,
    operation: OperationId,
    previous: Option<ReadinessRecord>,
    failure: VerifyFailure,
) -> Result<(), ErrorCode> {
    if let Some(previous) = previous {
        let record = ReadinessRecord {
            check_id: format!("check_{}", operation.as_str()),
            checked_at_ms: super::coordinator::readiness_timestamp()?,
            findings: Vec::new(),
            invalidation_reasons: Vec::new(),
            ..previous
        };
        return settle(store, operation, record, Err(failure));
    }
    store
        .update_preparation_phase(
            operation,
            OperationUpdate {
                phase: Phase::Failed,
                findings: vec![failure.finding],
                progress: None,
                error: Some(failure.code),
            },
        )
        .map_err(store_error)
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
        record.freshness = failure.freshness();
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
    fn freshness(&self) -> ReadinessFreshness {
        if self.invalidation.is_some() {
            ReadinessFreshness::Invalidated
        } else {
            ReadinessFreshness::Fresh
        }
    }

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
            finding: reason.finding(),
            invalidation: Some(reason),
        }
    }

    pub(super) fn host(error: gate::GateError) -> Self {
        Self {
            code: error.code(),
            finding: compatibility_finding(error),
            invalidation: match error {
                gate::GateError::IncompatibleProfile => {
                    Some(ReadinessInvalidationReason::HostEnvironmentChanged)
                }
                _ => None,
            },
        }
    }
}

#[cfg(test)]
#[path = "verification_freshness_tests.rs"]
mod verification_freshness_tests;

fn finding(code: &str, field: &str, guidance: &str) -> ObservationReason {
    ObservationReason {
        code: code.into(),
        field: field.into(),
        guidance: guidance.into(),
    }
}

fn compatibility_finding(error: gate::GateError) -> ObservationReason {
    match error {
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
    fn active_model(&self, model: &crate::support::ModelRecord) -> Option<(String, String)> {
        if model.test_only || model.adapter_entrypoint.is_none() || model.asset_closures.is_empty()
        {
            return None;
        }
        let ResolvedPreparationTarget::Model {
            runtime_id,
            variant: Some(variant),
            ..
        } = self
            .service
            .store
            .query_active_model_target(model.id.clone())
            .ok()
            .flatten()?
        else {
            return None;
        };
        let runtime = self.service.catalog.runtime(&runtime_id)?;
        if runtime.id != runtime_id
            || runtime.test_only
            || runtime.realization.is_none()
            || runtime.declaration["execution_kind"] != "managed_python"
        {
            return None;
        }
        Some((runtime.runtime_ref.clone(), variant))
    }

    fn facts(&self, scope: &crate::support::InspectionScope) -> crate::support::ObservationFacts {
        use crate::support::InspectionScope;
        use dissect3d_api::PreparationTarget;
        let mut facts = self.base.facts(scope);
        let service = &self.service;
        let (target, observes_installation, authorization_task) = match scope {
            InspectionScope::Runtime { runtime_ref, .. } => {
                if !service
                    .catalog
                    .runtime(runtime_ref)
                    .is_some_and(|runtime| runtime.realization.is_some())
                {
                    return facts;
                }
                (
                    PreparationTarget::Runtime {
                        selector: runtime_ref.clone(),
                    },
                    true,
                    None,
                )
            }
            InspectionScope::Selection(selection) => {
                let Some(model) = service.catalog.model(&selection.support_ref) else {
                    return facts;
                };
                let target = PreparationTarget::Model {
                    selector: selection.support_ref.clone(),
                    runtime_selector: Some(selection.runtime_ref.clone()),
                    variant: Some(selection.variant.clone()),
                };
                let observes_authorization = !model.test_only
                    && selection.unresolved_paths.is_empty()
                    && service
                        .catalog
                        .runtime(&selection.runtime_ref)
                        .is_some_and(|runtime| runtime.realization.is_some());
                (
                    target,
                    !model.asset_closures.is_empty(),
                    observes_authorization.then(|| dissect3d_api::SubmittedTask {
                        id: selection.task.id().into(),
                        version: selection.task.version().into(),
                    }),
                )
            }
            InspectionScope::Binding { .. } => return facts,
        };
        let (host, scope) = service.host.observation(&service.store);
        if let Some(task) = authorization_task.as_ref()
            && let Ok(profile) =
                super::profile::resolve_for_task(&service.catalog, &target, &host, Some(task))
        {
            facts.project_execution_authorization(
                !profile.incompatible_declaration
                    && compatibility(host.clone(), &profile.facts).is_ok(),
                profile.facts.tested_support,
            );
        }
        let Ok(resolved) = super::profile::resolve(&service.catalog, &target, &host) else {
            return facts;
        };
        if resolved.incompatible_declaration {
            facts
                .blockers
                .push(compatibility_finding(gate::GateError::IncompatibleProfile));
        }
        if !observes_installation {
            return facts;
        }
        let selection = match service
            .store
            .query_active_readiness(resolved.target.clone(), service.catalog.revision.clone())
        {
            Ok(Some(selection)) => selection,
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
        let active = selection.installation;
        facts.installation_status = "installed".into();
        facts.realization = Some(active.realization_id.clone());
        facts
            .blockers
            .retain(|reason| reason.code != "not_prepared");
        let Some(record) = selection.readiness else {
            facts.readiness_status = "not_checked".into();
            facts.freshness = "stale".into();
            return facts;
        };
        let profile = &resolved.facts;
        #[cfg(test)]
        let profile = service.profile_override.as_ref().unwrap_or(profile);
        let mut reasons = record.invalidation_reasons.clone();
        let mut live = readiness_scope_invalidations(&record, host, profile, scope.as_ref());
        if service.host.requires_current_physical_scope()
            && record.requires_physical_reverification()
            && !live.contains(&ReadinessInvalidationReason::HostEnvironmentChanged)
        {
            live.push(ReadinessInvalidationReason::HostEnvironmentChanged);
        }
        for reason in &live {
            if !reasons.contains(reason) {
                reasons.push(*reason);
            }
        }
        facts.configuration_id = Some(record.configuration_id);
        facts.fingerprint = Some(record.fingerprint.as_str().to_owned());
        facts.check_id = Some(record.check_id);
        if let Some(StoredReadinessScope::V2(scope)) = &record.scope {
            facts.verified_device_id = Some(scope.selected_ordinal.clone());
        }
        facts.checked_at_ms = u64::try_from(record.checked_at_ms).ok();
        facts.findings = record.findings;
        facts.invalidation_reasons = reasons
            .iter()
            .copied()
            .map(ReadinessInvalidationReason::finding)
            .collect();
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

#[cfg(test)]
#[path = "discovery_scope_regressions.rs"]
mod discovery_scope_regressions;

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
            conformance_kit_version: Some("controlled-kit-a".into()),
            ..ReadinessScope::default()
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
