//! Engine-owned preparation handles admission, durable operations,
//! acquisition, realization and bounded shutdown.

pub(crate) mod acquisition;
mod coordinator;
pub(crate) mod gate;
mod host;
mod hybrid_realizer;
pub(crate) use hybrid_realizer::removal_members;
#[cfg(windows)]
mod installed_readers;
mod profile;
mod realizer;
pub(crate) mod recovery;
mod verify;
pub(crate) mod worker_resolution;

#[cfg(test)]
mod readiness_equivalence_tests;

use crate::credentials::AuthContext;
use crate::resources::ResourceMonitor;
use crate::store::{
    CoreError, Store,
    preparation::{ListError, PreparationAcceptance},
};
use crate::support::Catalog;
use dissect3d_api::{
    ErrorCode, IdempotencyKey, OperationId, OperationListQuery, OperationPage,
    PREPARATION_CONTRACT_VERSION, PreparationCapability, PreparationOperationKind,
    PreparationOperationReceipt, PreparationOperationRequest, PreparationOperationSnapshot,
    RedactedString,
};
use dissect3d_platform::DeploymentDir;
use gate::{AdmissionContext, GateError, GateRequest, HostFacts};
use std::sync::Arc;

pub(crate) use coordinator::{installation_path, legacy_installation_path};
pub(crate) use host::HostSource;
pub(crate) use verify::PreparedExecution;

/// The four kinds this engine serves.
pub(crate) const SUPPORTED_KINDS: [PreparationOperationKind; 4] = [
    PreparationOperationKind::ModelsPrepare,
    PreparationOperationKind::ModelsVerify,
    PreparationOperationKind::RuntimesPrepare,
    PreparationOperationKind::RuntimesVerify,
];

/// Reserved replacement, repair, removal, and retention kinds return `operation_unavailable`.
pub(crate) const DEFERRED_KINDS: [&str; 7] = [
    "models.update",
    "models.repair",
    "models.remove",
    "runtimes.update",
    "runtimes.repair",
    "runtimes.remove",
    dissect3d_api::STORAGE_RETENTION_UPDATE_KIND,
];

/// An upstream acquisition credential parsed at the HTTP edge. It lives in
/// memory only and is never handed to the Store or a worker.
pub(crate) struct AcquisitionAuth {
    pub(crate) provider_id: String,
    pub(crate) secret: RedactedString,
}

impl std::fmt::Debug for AcquisitionAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AcquisitionAuth")
            .field("provider_id", &self.provider_id)
            .field("secret", &self.secret)
            .finish()
    }
}

/// A preparation request failure, mapped once at the HTTP boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmitError {
    Gate(GateError),
    Forbidden,
    InvalidRequest,
    IncompatibleContract,
    RequiredFeatureUnsupported,
    NotFound,
    AmbiguousSelection,
    InvalidInput,
    IdempotencyConflict,
    Unauthorized,
    LimitReached,
    Busy,
    Unavailable,
    AlreadyPrepared,
    LicenseRequired,
    RealizerUnavailable,
    IncompatibleRealization,
}

impl From<CoreError> for SubmitError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Unauthorized => Self::Unauthorized,
            CoreError::Conflict => Self::IdempotencyConflict,
            CoreError::LimitReached => Self::LimitReached,
            CoreError::Busy => Self::Busy,
            CoreError::NotFound => Self::NotFound,
            _ => Self::Unavailable,
        }
    }
}

/// Owns preparation admission and durable operation records.
pub(crate) struct PreparationService {
    store: Arc<Store>,
    catalog: Arc<Catalog>,
    host: HostSource,
    coordinator: Option<Arc<coordinator::Coordinator>>,
    /// Route tests supply declaration facts directly.
    #[cfg(test)]
    profile_override: Option<gate::ProfileFacts>,
}

impl PreparationService {
    pub(crate) fn new(store: Arc<Store>, catalog: Arc<Catalog>, host: HostSource) -> Self {
        Self {
            store,
            catalog,
            host,
            coordinator: None,
            #[cfg(test)]
            profile_override: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_profile_override(mut self, facts: gate::ProfileFacts) -> Self {
        self.profile_override = Some(facts);
        self
    }

    /// Production composition: live accelerator facts.
    pub(crate) fn live(
        store: Arc<Store>,
        catalog: Arc<Catalog>,
        resources: Arc<ResourceMonitor>,
    ) -> Self {
        Self::live_with_set(store, catalog, resources, None)
    }

    pub(crate) fn live_with_set(
        store: Arc<Store>,
        catalog: Arc<Catalog>,
        resources: Arc<ResourceMonitor>,
        set: Option<Arc<DeploymentDir>>,
    ) -> Self {
        let mut service = Self::new(store, catalog, HostSource::Live(resources));
        service.coordinator = url::Url::parse("https://huggingface.co/")
            .ok()
            .and_then(|provider| {
                coordinator::Coordinator::with_set(
                    service.store.clone(),
                    Some(Arc::new(hybrid_realizer::HybridRealizer)),
                    provider,
                    acquisition::AcquisitionConfig::default(),
                    set,
                )
                .ok()
            })
            .map(Arc::new);
        service
    }

    #[cfg(test)]
    pub(crate) fn with_fixture_realizer(self, provider: url::Url) -> Self {
        self.with_fixture_source(provider, None)
    }

    #[cfg(test)]
    pub(crate) fn with_local_fixture_realizer(
        self,
        provider: url::Url,
        set: Arc<DeploymentDir>,
    ) -> Self {
        self.with_fixture_source(provider, Some(set))
    }

    #[cfg(test)]
    fn with_fixture_source(mut self, provider: url::Url, set: Option<Arc<DeploymentDir>>) -> Self {
        let config = acquisition::AcquisitionConfig {
            allow_loopback_http: true,
            ..acquisition::AcquisitionConfig::default()
        };
        let realizer: Arc<dyn realizer::RuntimeRealizer> =
            if self.catalog.runtimes.values().any(|runtime| {
                runtime.realization.as_ref().is_some_and(|realization| {
                    realization.kind == crate::support::declarations::RealizationKind::Hybrid
                })
            }) {
                Arc::new(hybrid_realizer::HybridRealizer)
            } else {
                Arc::new(realizer::FixtureRealizer)
            };
        self.coordinator = Some(Arc::new(
            coordinator::Coordinator::with_set(
                self.store.clone(),
                Some(realizer),
                provider,
                config,
                set,
            )
            .unwrap(),
        ));
        self
    }

    pub(crate) fn begin_shutdown(&self, deadline: std::time::Instant) {
        if let Some(coordinator) = &self.coordinator {
            coordinator.begin_shutdown(deadline);
        }
    }

    pub(crate) async fn drain(&self, deadline: std::time::Instant) -> bool {
        match &self.coordinator {
            Some(coordinator) => coordinator.drain(deadline).await,
            None => true,
        }
    }

    pub(crate) fn observations(
        self: &Arc<Self>,
        base: Arc<dyn crate::support::ObservationSource>,
    ) -> Arc<dyn crate::support::ObservationSource> {
        Arc::new(verify::PreparationFacts {
            service: self.clone(),
            base,
        })
    }

    fn host_facts(&self) -> HostFacts {
        self.host.facts()
    }

    /// The additive `GET /v1/info` preparation block.
    pub(crate) fn capability(&self) -> PreparationCapability {
        PreparationCapability {
            contract_version: PREPARATION_CONTRACT_VERSION.to_owned(),
            supported_kinds: SUPPORTED_KINDS
                .iter()
                .map(|kind| kind.as_str().to_owned())
                .collect(),
            supported_provisioners: ["curated_bundle", "wheel_closure", "hybrid"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }

    /// Admit and durably accept one preparation or verification operation.
    pub(crate) async fn submit(
        &self,
        context: AuthContext,
        key: IdempotencyKey,
        request: PreparationOperationRequest,
        acquisition: Option<AcquisitionAuth>,
    ) -> Result<PreparationOperationReceipt, SubmitError> {
        let kind = request.kind;
        if !context
            .granted_operations()
            .iter()
            .any(|g| g == kind.as_str())
        {
            return Err(SubmitError::Forbidden);
        }
        if request.api_version != dissect3d_api::API_VERSION {
            return Err(SubmitError::IncompatibleContract);
        }
        if !request.required_features.is_empty() {
            return Err(SubmitError::RequiredFeatureUnsupported);
        }
        let needs_acquisition = matches!(
            kind,
            PreparationOperationKind::ModelsPrepare | PreparationOperationKind::RuntimesPrepare
        );
        if acquisition.is_some() && !needs_acquisition {
            return Err(SubmitError::InvalidRequest);
        }
        let host = self.host.facts();
        #[cfg_attr(
            not(test),
            expect(unused_mut, reason = "route tests fix profile facts")
        )]
        let mut resolved = profile::resolve(&self.catalog, &request.target, &host)?;
        #[cfg(test)]
        if let Some(facts) = &self.profile_override {
            resolved.facts = facts.clone();
        }
        let store = self.store.clone();
        let consent = request.options.evaluation_consent;
        let notice = if needs_acquisition {
            profile::license(&self.catalog, &resolved.target)?
        } else {
            None
        };
        let accepted = request.options.license_acceptance.as_deref();
        if accepted.is_some() && accepted != notice {
            return Err(SubmitError::InvalidRequest);
        }
        let license = notice.map(|text| (text.to_owned(), accepted.is_some()));
        if needs_acquisition {
            let local = self
                .coordinator
                .as_ref()
                .is_some_and(|coordinator| coordinator.uses_local_set());
            let holds_qualify_grant = context
                .granted_operations()
                .iter()
                .any(|g| g == "evaluation.qualify");
            let admission = if local && acquisition.is_some() {
                Err(SubmitError::InvalidRequest)
            } else if resolved.incompatible_declaration {
                Err(SubmitError::Gate(GateError::IncompatibleProfile))
            } else {
                gate::evaluate_admission(
                    &AdmissionContext { host: host.clone() },
                    &GateRequest {
                        profile: &resolved.facts,
                        needs_acquisition: !local,
                        acquisition_provider: acquisition.as_ref().map(|a| a.provider_id.as_str()),
                        holds_qualify_grant,
                        evaluation_consent: consent == Some(true),
                    },
                )
                .map_err(SubmitError::Gate)
            };
            if let Err(gate) = admission {
                // Live host facts gate new work. The Store still checks the
                // exact retained binding and current credential for a replay.
                let replay = tokio::task::spawn_blocking(move || {
                    store.replay_preparation_operation(context, key, kind, resolved.target, consent)
                })
                .await
                .map_err(|_| SubmitError::Unavailable)??;
                return replay.ok_or(gate);
            }
        }
        let coordinator = self.coordinator.clone();
        let verification_host = self.host.clone();
        let catalog = self.catalog.clone();
        let executor = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || -> Result<_, SubmitError> {
            if let Some(coordinator) = coordinator {
                if let Some(replay) = store.replay_preparation_operation(
                    context.clone(),
                    key.clone(),
                    kind,
                    resolved.target.clone(),
                    consent,
                )? {
                    return Ok(replay);
                }
                if !needs_acquisition {
                    let permit = coordinator.reserve()?;
                    let receipt = store.accept_preparation_operation(
                        context,
                        key,
                        kind,
                        resolved.target.clone(),
                        consent,
                    )?;
                    if !receipt.replayed {
                        executor.spawn(coordinator.run_verify(
                            receipt.operation_id.clone(),
                            verify::Verification {
                                catalog,
                                target: resolved.target,
                                kind,
                                host: verification_host,
                                facts: resolved.facts,
                                incompatible_declaration: resolved.incompatible_declaration,
                            },
                            permit,
                        ));
                    }
                    return Ok(receipt);
                }
                let (current, scope) = verification_host.observation(&store);
                let scope = scope
                    .filter(|_| current == host)
                    .ok_or(SubmitError::Gate(GateError::IncompatibleProfile))?;
                let mut work = coordinator.work(&catalog, resolved.target.clone(), kind, scope)?;
                work.requires_current_physical_scope =
                    verification_host.requires_current_physical_scope();
                if work.requires_current_physical_scope {
                    work.live_host = Some(verification_host);
                }
                let permit = coordinator.reserve()?;
                let receipt = admit(
                    &store,
                    crate::store::preparation::PreparationAdmission {
                        context,
                        key,
                        kind,
                        target: resolved.target,
                        consent,
                        license,
                        managed_guard: Some(work.guard()?),
                    },
                )?;
                if !receipt.replayed {
                    executor.spawn(coordinator.run(
                        receipt.operation_id.clone(),
                        work,
                        acquisition,
                        permit,
                    ));
                }
                return Ok(receipt);
            }
            admit(
                &store,
                crate::store::preparation::PreparationAdmission {
                    context,
                    key,
                    kind,
                    target: resolved.target,
                    consent,
                    license,
                    managed_guard: None,
                },
            )
        })
        .await
        .map_err(|_| SubmitError::Unavailable)?
    }

    /// Admit only a catalog selection covered by the installed, current readiness check.
    pub(crate) fn admit_job(
        &self,
        context: &AuthContext,
        request: &dissect3d_api::JobRequest,
    ) -> Result<
        Option<(
            crate::support::ResolvedSelection,
            dissect3d_api::PreparedReadiness,
        )>,
        ErrorCode,
    > {
        if self
            .catalog
            .model(&request.support_ref)
            .is_none_or(|model| model.test_only)
        {
            return Ok(None);
        }
        let host = self.host_facts();
        let target = dissect3d_api::PreparationTarget::Model {
            selector: request.support_ref.clone(),
            runtime_selector: request.runtime_ref.clone(),
            variant: request.variant.clone(),
        };
        #[cfg_attr(
            not(test),
            expect(unused_mut, reason = "route tests fix profile facts")
        )]
        let mut resolved =
            profile::resolve_for_task(&self.catalog, &target, &host, Some(&request.task))
                .map_err(SubmitError::code)?;
        #[cfg(test)]
        if let Some(facts) = &self.profile_override {
            resolved.facts = facts.clone();
        }
        if resolved.incompatible_declaration {
            return Err(ErrorCode::IncompatibleProfile);
        }
        gate::evaluate_admission(
            &AdmissionContext { host },
            &GateRequest {
                profile: &resolved.facts,
                needs_acquisition: false,
                acquisition_provider: None,
                holds_qualify_grant: context
                    .granted_operations()
                    .iter()
                    .any(|g| g == "evaluation.qualify"),
                evaluation_consent: request.evaluation_consent,
            },
        )
        .map_err(GateError::code)?;
        let Some((readiness, installation)) =
            self.exact_current_job_readiness(&resolved.target, &resolved.facts)?
        else {
            return Ok(None);
        };
        let selection = self
            .catalog
            .resolve_job_request(request)
            .map_err(|error| match error {
                crate::support::DiscoveryError::RequiredFeatureUnsupported => {
                    ErrorCode::RequiredFeatureUnsupported
                }
                _ => ErrorCode::IncompatibleProfile,
            })?;
        self.check_task_resolution(&selection.snapshot(), &installation)?;
        Ok(Some((selection, readiness)))
    }

    fn exact_current_job_readiness(
        &self,
        target: &crate::domain::preparation::ResolvedPreparationTarget,
        profile: &gate::ProfileFacts,
    ) -> Result<
        Option<(
            dissect3d_api::PreparedReadiness,
            crate::domain::preparation::PreparedRealizationRecord,
        )>,
        ErrorCode,
    > {
        if self.coordinator.is_none() {
            return Ok(None);
        }
        let Some(active) = self
            .store
            .query_active_readiness(target.clone(), self.catalog.revision.clone())
            .map_err(|_| ErrorCode::PersistenceUnavailable)?
        else {
            return Ok(None);
        };
        let Some(record) = active.readiness.as_ref().filter(|r| r.ready_and_fresh()) else {
            return Ok(None);
        };
        if self.host.requires_current_physical_scope() && record.requires_physical_reverification()
        {
            return Ok(None);
        }
        let (host, scope) = self.host.observation(&self.store);
        // Discovery can retain a recorded check during a probe outage. Job
        // admission still needs a live scope, including after the first gate.
        if scope.is_none()
            || !verify::readiness_scope_invalidations(record, host, profile, scope.as_ref())
                .is_empty()
        {
            return Ok(None);
        }
        let ready = dissect3d_api::PreparedReadiness {
            check_id: record.check_id.clone(),
            fingerprint: record.fingerprint.clone(),
            runtime_realization: active.installation.realization_id.clone(),
            integrity_sha256: active.installation.digest.clone(),
        };
        Ok(Some((ready, active.installation)))
    }

    pub(crate) async fn list(
        &self,
        context: AuthContext,
        query: OperationListQuery,
    ) -> Result<OperationPage, ListError> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.list_preparation_operations(context, query))
            .await
            .map_err(|_| ListError::Store(CoreError::StoreUnavailable))?
    }

    pub(crate) async fn show(
        &self,
        context: AuthContext,
        id: OperationId,
    ) -> Result<PreparationOperationSnapshot, CoreError> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.show_preparation_operation(context, id))
            .await
            .map_err(|_| CoreError::StoreUnavailable)?
    }
}

fn admit(
    store: &Store,
    admission: crate::store::preparation::PreparationAdmission,
) -> Result<PreparationOperationReceipt, SubmitError> {
    match store.accept_catalog_operation(admission)? {
        PreparationAcceptance::Receipt(receipt) => Ok(receipt),
        PreparationAcceptance::AlreadyPrepared => Err(SubmitError::AlreadyPrepared),
        PreparationAcceptance::LicenseRequired => Err(SubmitError::LicenseRequired),
    }
}

impl SubmitError {
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::Gate(error) => error.code(),
            Self::Forbidden => ErrorCode::Forbidden,
            Self::InvalidRequest => ErrorCode::InvalidRequest,
            Self::IncompatibleContract => ErrorCode::IncompatibleContract,
            Self::RequiredFeatureUnsupported => ErrorCode::RequiredFeatureUnsupported,
            Self::NotFound => ErrorCode::NotFound,
            Self::AmbiguousSelection => ErrorCode::AmbiguousSelection,
            Self::InvalidInput => ErrorCode::InvalidInput,
            Self::IdempotencyConflict => ErrorCode::IdempotencyConflict,
            Self::Unauthorized => ErrorCode::Unauthorized,
            Self::LimitReached | Self::Busy => ErrorCode::Busy,
            Self::Unavailable => ErrorCode::PersistenceUnavailable,
            Self::LicenseRequired => ErrorCode::LicenseAcceptanceRequired,
            Self::AlreadyPrepared => ErrorCode::AlreadyPrepared,
            Self::RealizerUnavailable => ErrorCode::OperationUnavailable,
            Self::IncompatibleRealization => ErrorCode::IncompatibleProfile,
        }
    }
}

#[cfg(test)]
#[cfg(windows)]
mod package_tests;
#[cfg(test)]
#[path = "preparation_tests.rs"]
mod tests;
