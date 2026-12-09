//! FEAT-08a engine-owned preparation: admission, durable operations and
//! acquisition, realization and bounded shutdown.

pub(crate) mod acquisition;
mod coordinator;
pub(crate) mod gate;
mod host;
mod profile;
mod realizer;
pub(crate) mod recovery;
mod verify;

use crate::credentials::AuthContext;
use crate::resources::ResourceMonitor;
use crate::store::{
    CoreError, Store,
    preparation::{ListError, PreparationAcceptance},
};
use crate::support::Catalog;
use dissect3d_api::{
    ErrorCode, IdempotencyKey, OfflineIsolationStatus, OperationId, OperationListQuery,
    OperationPage, PREPARATION_CONTRACT_VERSION, PreparationCapability, PreparationOperationKind,
    PreparationOperationReceipt, PreparationOperationRequest, PreparationOperationSnapshot,
    RedactedString,
};
use gate::{AdmissionContext, GateError, GateRequest, HostFacts};
use std::sync::Arc;

pub(crate) use host::HostSource;

/// The four kinds this engine serves.
pub(crate) const SUPPORTED_KINDS: [PreparationOperationKind; 4] = [
    PreparationOperationKind::ModelsPrepare,
    PreparationOperationKind::ModelsVerify,
    PreparationOperationKind::RuntimesPrepare,
    PreparationOperationKind::RuntimesVerify,
];

/// `FEAT-08b` lifecycle kinds, refused with `operation_unavailable`.
pub(crate) const DEFERRED_KINDS: [&str; 6] = [
    "models.update",
    "models.repair",
    "models.remove",
    "runtimes.update",
    "runtimes.repair",
    "runtimes.remove",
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
    /// Route tests fix declaration facts before T-05 declarations exist.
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
        let mut service = Self::new(store, catalog, HostSource::Live(resources));
        service.coordinator = url::Url::parse("https://huggingface.co/")
            .ok()
            .and_then(|provider| {
                coordinator::Coordinator::new(
                    service.store.clone(),
                    None,
                    provider,
                    acquisition::AcquisitionConfig::default(),
                )
                .ok()
            })
            .map(Arc::new);
        service
    }

    #[cfg(test)]
    fn with_fixture_realizer(mut self, provider: url::Url) -> Self {
        let config = acquisition::AcquisitionConfig {
            allow_loopback_http: true,
            ..acquisition::AcquisitionConfig::default()
        };
        self.coordinator = Some(Arc::new(
            coordinator::Coordinator::new(
                self.store.clone(),
                Some(Arc::new(realizer::FixtureRealizer)),
                provider,
                config,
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

    /// The additive `GET /v1/info` preparation block (C-02).
    pub(crate) fn capability(&self) -> PreparationCapability {
        PreparationCapability {
            contract_version: PREPARATION_CONTRACT_VERSION.to_owned(),
            supported_kinds: SUPPORTED_KINDS
                .iter()
                .map(|kind| kind.as_str().to_owned())
                .collect(),
            // ENG-016 stays open: the realization kinds the seam accepts.
            supported_provisioners: vec!["curated_bundle".to_owned(), "wheel_closure".to_owned()],
            offline_isolation_status: self.host_facts().offline_isolation,
            offline_policy_revision: None,
            offline_coverage_revision: None,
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
        if request.api_version != "1.0" {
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
        let (host, scope) = self.host.snapshot();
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
        if needs_acquisition {
            let holds_qualify_grant = context
                .granted_operations()
                .iter()
                .any(|g| g == "evaluation.qualify");
            if let Err(gate) = gate::evaluate_admission(
                &AdmissionContext { host: host.clone() },
                &GateRequest {
                    profile: &resolved.facts,
                    needs_acquisition,
                    acquisition_provider: acquisition.as_ref().map(|a| a.provider_id.as_str()),
                    holds_qualify_grant,
                    evaluation_consent: consent == Some(true),
                },
            ) {
                // Live host facts gate new work. The Store still checks the
                // exact retained binding and current credential for a replay.
                let replay = tokio::task::spawn_blocking(move || {
                    store.replay_preparation_operation(context, key, kind, resolved.target, consent)
                })
                .await
                .map_err(|_| SubmitError::Unavailable)??;
                return replay.ok_or(SubmitError::Gate(gate));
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
                            },
                            permit,
                        ));
                    }
                    return Ok(receipt);
                }
                let work = coordinator.work(&catalog, resolved.target.clone(), kind, scope)?;
                let permit = coordinator.reserve()?;
                let receipt = match store.accept_managed_preparation_operation(
                    context,
                    key,
                    kind,
                    resolved.target,
                    consent,
                    coordinator.admission_guard(&work)?,
                )? {
                    PreparationAcceptance::Receipt(receipt) => receipt,
                    PreparationAcceptance::AlreadyPrepared => {
                        return Err(SubmitError::AlreadyPrepared);
                    }
                };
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
            Ok(store.accept_preparation_operation(context, key, kind, resolved.target, consent)?)
        })
        .await
        .map_err(|_| SubmitError::Unavailable)?
    }

    /// C-07 for `jobs.submit`: production (non-test-only) selections pass the
    /// same tiers before durable acceptance. Readiness (`not_prepared`) stays
    /// with submission admission; test-only fixtures keep their own path.
    pub(crate) fn admit_job(
        &self,
        context: &AuthContext,
        request: &dissect3d_api::JobRequest,
    ) -> Result<(), ErrorCode> {
        let Some(model) = self.catalog.model(&request.support_ref) else {
            return Ok(());
        };
        if model.test_only {
            return Ok(());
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
            profile::resolve(&self.catalog, &target, &host).map_err(SubmitError::code)?;
        #[cfg(test)]
        if let Some(facts) = &self.profile_override {
            resolved.facts = facts.clone();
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
        .map(drop)
        .map_err(GateError::code)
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
            Self::AlreadyPrepared => ErrorCode::AlreadyPrepared,
            Self::RealizerUnavailable => ErrorCode::OperationUnavailable,
            Self::IncompatibleRealization => ErrorCode::IncompatibleProfile,
        }
    }
}

/// Production offline-isolation readiness until the `FEAT-15` Option 2b
/// launch boundary is integrated (T-10): never `ready`.
pub(crate) fn production_offline_isolation(os: gate::HostOs) -> OfflineIsolationStatus {
    match os {
        gate::HostOs::Windows => OfflineIsolationStatus::SetupRequired,
        _ => OfflineIsolationStatus::Unsupported,
    }
}

#[cfg(test)]
#[path = "preparation_tests.rs"]
mod tests;
