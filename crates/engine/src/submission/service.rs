//! Engine-owned submission orchestration; files never cross into the actor.

use super::SubmissionError;
use super::admission::{AdmissionError, PreparedAdmission, PreparedAdmissionSet, build_candidate};
use crate::domain::equivalence::SubmittedJobRequest;
use crate::{AuthContext, Store, support::Catalog};
use dissect3d_api::{AcceptanceReceipt, ErrorCode, IdempotencyKey, JobRequest};
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::{Mutex, Weak};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};

type KeyGates = BTreeMap<(String, String), Weak<tokio::sync::Mutex<()>>>;

pub(crate) struct SubmissionService {
    #[cfg(test)]
    test_hooks: Arc<super::test_support::Hooks>,
    store: Arc<Store>,
    root: Arc<OwnedRoot>,
    catalog: Arc<Catalog>,
    prepared: PreparedAdmissionSet,
    inputs: Arc<crate::inputs::InputService>,
    jobs: Arc<crate::jobs::JobsService>,
    validation: Arc<Semaphore>,
    keys: Mutex<KeyGates>,
    execution_wake: Option<mpsc::Sender<()>>,
    /// Compatibility and qualification checks for production selections.
    preparation: Option<Arc<crate::preparation::PreparationService>>,
}

impl SubmissionService {
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn new(
        store: Arc<Store>,
        root: Arc<OwnedRoot>,
        catalog: Arc<Catalog>,
        prepared: Option<super::admission::PreparedAdmission>,
        inputs: Arc<crate::inputs::InputService>,
        jobs: Arc<crate::jobs::JobsService>,
    ) -> Self {
        Self::with_prepared_set(
            store,
            root,
            catalog,
            prepared.into_iter().collect(),
            inputs,
            jobs,
            None,
        )
    }

    pub(crate) fn with_prepared_set(
        store: Arc<Store>,
        root: Arc<OwnedRoot>,
        catalog: Arc<Catalog>,
        prepared: PreparedAdmissionSet,
        inputs: Arc<crate::inputs::InputService>,
        jobs: Arc<crate::jobs::JobsService>,
        execution_wake: Option<mpsc::Sender<()>>,
    ) -> Self {
        Self {
            #[cfg(test)]
            test_hooks: super::test_support::for_root(root.path()),
            store,
            root,
            catalog,
            prepared,
            inputs,
            jobs,
            validation: Arc::new(Semaphore::new(2)),
            keys: Mutex::new(BTreeMap::new()),
            execution_wake,
            preparation: None,
        }
    }

    /// Check qualification and compatibility before accepting production selections.
    pub(crate) fn with_preparation_gate(
        mut self,
        preparation: Arc<crate::preparation::PreparationService>,
    ) -> Self {
        self.preparation = Some(preparation);
        self
    }

    async fn probe(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: SubmittedJobRequest,
    ) -> Result<Option<AcceptanceReceipt>, SubmissionError> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || match request {
            SubmittedJobRequest::Legacy(r) => store.probe_job_binding(auth, key, r),
            SubmittedJobRequest::Execution(r) => store.probe_execution_binding(auth, key, r),
        })
        .await
        .map_err(|_| SubmissionError::from(ErrorCode::StoreUnavailable))?
    }

    pub(crate) async fn submit(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: JobRequest,
    ) -> Result<AcceptanceReceipt, SubmissionError> {
        self.submit_request(auth, key, SubmittedJobRequest::Legacy(request))
            .await
    }
    pub(crate) async fn submit_execution(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::ExecutionJobRequest,
    ) -> Result<AcceptanceReceipt, SubmissionError> {
        self.submit_request(auth, key, SubmittedJobRequest::Execution(request))
            .await
    }
    /// Exact linked retry. Replay of a retained binding never consults
    /// readiness or reconciliation; fresh work requires both.
    pub(crate) async fn retry_execution(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        source: dissect3d_api::JobId,
    ) -> Result<dissect3d_api::ExecutionAcceptance, SubmissionError> {
        let live_readiness = self.preparation.clone().map(|preparation| {
            let catalog = self.catalog.clone();
            let check: crate::store::retry::LiveReadinessCheck = Arc::new(move |retained| {
                catalog.matches_snapshot(&retained.selection)
                    && preparation.check_exact_retry_readiness(retained).is_ok()
            });
            check
        });
        let prerequisites = crate::store::retry::RetryPrerequisites {
            live_readiness,
            prepared: self.prepared.retry_selections(),
            reconciled: self.inputs.is_reconciled() && self.jobs.is_reconciled(),
        };
        let store = self.store.clone();
        let wake = self.execution_wake.clone();
        tokio::task::spawn_blocking(move || {
            let receipt = store.retry_job(auth, key, source, prerequisites)?;
            wake_after_commit(wake, receipt.replayed);
            Ok(receipt)
        })
        .await
        .map_err(|_| SubmissionError::from(ErrorCode::StoreUnavailable))?
    }
    /// A legacy submission body under the execution negotiation header replays
    /// its retained binding exactly. It never creates fresh work on an
    /// execution-enabled engine.
    pub(crate) async fn replay_legacy(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: JobRequest,
    ) -> Result<AcceptanceReceipt, SubmissionError> {
        self.probe(auth, key, SubmittedJobRequest::Legacy(request))
            .await?
            .ok_or_else(|| ErrorCode::IncompatibleContract.into())
    }
    #[expect(
        clippy::await_holding_invalid_type,
        reason = "Intentional: the per-key gate (`_gate`) stays held across probe/fresh/probe so \
                  same-key submissions are serialized; clippy reports it at the async body, so \
                  the expectation cannot sit on the guard binding itself."
    )]
    async fn submit_request(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: SubmittedJobRequest,
    ) -> Result<AcceptanceReceipt, SubmissionError> {
        request
            .encoded_size()
            .map_err(|_| SubmissionError::from(ErrorCode::InvalidRequest))?;
        #[cfg(test)]
        if self
            .test_hooks
            .expire_unreferenced
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            let store = self.store.clone();
            tokio::task::spawn_blocking(move || {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64;
                store.claim_input_cleanup_at(now + crate::inputs::policy::UPLOAD_TTL_MS + 1)
            })
            .await
            .map_err(|_| SubmissionError::from(ErrorCode::StoreUnavailable))??;
        }
        let gate = {
            let mut keys = self
                .keys
                .lock()
                .map_err(|_| SubmissionError::from(ErrorCode::StoreUnavailable))?;
            keys.retain(|_, gate| gate.strong_count() != 0);
            let identity = (
                auth.client_id().as_str().to_owned(),
                key.as_str().to_owned(),
            );
            if let Some(gate) = keys.get(&identity).and_then(Weak::upgrade) {
                gate
            } else {
                if keys.len() >= 64 {
                    return Err(ErrorCode::CapacityExceeded.into());
                }
                let gate = Arc::new(tokio::sync::Mutex::new(()));
                keys.insert(identity, Arc::downgrade(&gate));
                gate
            }
        };
        // This finite coalescing wait saves validation slots; only SQLite can
        // bind the key. A dropped caller never cancels an actor commit.
        let _gate = tokio::time::timeout(Duration::from_secs(3), gate.lock_owned())
            .await
            .map_err(|_| SubmissionError::from(ErrorCode::CapacityExceeded))?;
        if let Some(receipt) = self
            .probe(auth.clone(), key.clone(), request.clone())
            .await?
        {
            return Ok(receipt);
        }
        let result = self.fresh(auth.clone(), key.clone(), request.clone()).await;
        if result.is_err() {
            #[cfg(test)]
            self.test_hooks.failure().await;
            // Another validator may have committed while this one failed. Its
            // retained binding takes precedence over obsolete fresh prerequisites.
            if let Some(receipt) = self.probe(auth, key, request).await? {
                return Ok(receipt);
            }
        }
        result
    }

    async fn fresh(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: SubmittedJobRequest,
    ) -> Result<AcceptanceReceipt, SubmissionError> {
        if !self.inputs.is_reconciled() || !self.jobs.is_reconciled() {
            return Err(ErrorCode::EngineRecovering.into());
        }
        if request.version() == 1 && !request.base().required_features.is_empty() {
            return Err(ErrorCode::RequiredFeatureUnsupported.into());
        }
        let permit = self
            .validation
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionError::from(ErrorCode::CapacityExceeded))?;
        let prepared = self.prepared.clone();
        let store = self.store.clone();
        let root = self.root.clone();
        let catalog = self.catalog.clone();
        let preparation = self.preparation.clone();
        let wake = self.execution_wake.clone();
        #[cfg(test)]
        let test_hooks = self.test_hooks.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let production;
            let prepared = match prepared.for_request(&catalog, request.base()) {
                Ok(prepared) => prepared,
                // An unprepared production selection reports its gate
                // tier (for example `incompatible_profile`) before
                // `not_prepared`. Prepared admissions were admitted by their
                // preparation owner.
                Err(
                    error @ (AdmissionError::NotPrepared | AdmissionError::UnsupportedSelection),
                ) => {
                    let Some(preparation) = &preparation else {
                        return Err(admission_error(error));
                    };
                    let Some((selection, readiness)) = preparation
                        .admit_job(&auth, request.base())
                        .map_err(SubmissionError::from)?
                    else {
                        return Err(admission_error(error));
                    };
                    production = PreparedAdmission::from_verified_profile(
                        selection,
                        readiness,
                        &catalog.revision,
                    );
                    &production
                }
                Err(error) => return Err(admission_error(error)),
            };
            let ids = request
                .base()
                .inputs
                .values()
                .flatten()
                .map(|input| input.input_id.clone())
                .collect();
            let pins = store.pin_verified_inputs(auth.clone(), ids)?;
            let mut readers: BTreeMap<String, Box<dyn Read + Send>> = BTreeMap::new();
            for identity in &pins.identities {
                let path =
                    RelativePath::parse(format!("inputs/data/{}.bin", identity.input_id.as_str()))
                        .map_err(|_| SubmissionError::from(ErrorCode::StorageUnavailable))?;
                let reader = root
                    .open_immutable_input(&path)
                    .map_err(|_| SubmissionError::from(ErrorCode::StorageIntegrityFault))?;
                readers.insert(identity.input_id.as_str().to_owned(), Box::new(reader));
            }
            let size = request
                .encoded_size()
                .map_err(|_| SubmissionError::from(ErrorCode::InvalidRequest))?;
            let candidate = match &request {
                SubmittedJobRequest::Legacy(r) => {
                    build_candidate(&catalog, prepared, r, size, pins, readers)
                }
                SubmittedJobRequest::Execution(r) => super::admission::build_execution_candidate(
                    &catalog, prepared, r, size, pins, readers,
                ),
            }
            .map_err(admission_error)?;
            #[cfg(test)]
            if !test_hooks.before_commit() {
                return Err(ErrorCode::StoreUnavailable.into());
            }
            match request {
                SubmittedJobRequest::Legacy(r) => store.accept_job(auth, key, r, candidate),
                SubmittedJobRequest::Execution(r) => {
                    let receipt = store.accept_execution_job(auth, key, r, candidate)?;
                    wake_after_commit(wake, receipt.replayed);
                    Ok(receipt)
                }
            }
        })
        .await
        .map_err(|_| SubmissionError::from(ErrorCode::StoreUnavailable))?
    }
}

fn wake_after_commit(wake: Option<mpsc::Sender<()>>, replayed: bool) {
    // The blocking handoff owns a fresh acceptance through the controller wake,
    // even if the HTTP request no longer waits for its receipt.
    if !replayed && let Some(wake) = wake {
        let _ = wake.try_send(());
    }
}

fn admission_error(error: AdmissionError) -> SubmissionError {
    match error {
        AdmissionError::InvalidRequest => ErrorCode::InvalidRequest,
        AdmissionError::UnsupportedSelection => ErrorCode::IncompatibleProfile,
        AdmissionError::UnsupportedParameter => ErrorCode::UnsupportedParameter,
        AdmissionError::RequiredFeatureUnsupported => ErrorCode::RequiredFeatureUnsupported,
        AdmissionError::InvalidInput => ErrorCode::InvalidInput,
        AdmissionError::InputUnavailable => ErrorCode::InputUnavailable,
        AdmissionError::NotPrepared => ErrorCode::NotPrepared,
        AdmissionError::StorageIntegrityFault => ErrorCode::StorageIntegrityFault,
        AdmissionError::CapacityExceeded => ErrorCode::CapacityExceeded,
    }
    .into()
}

pub(crate) fn capability() -> dissect3d_api::SubmissionCapability {
    let mut capability = crate::inputs::policy::capability();
    capability.operations = ["inputs.create", "jobs.submit", "jobs.list", "jobs.show"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for (key, value) in [
        ("job_input_bytes_max", 1_073_741_824),
        ("queued_jobs_max", 128),
        ("submission_bindings_max", 65_536),
        ("submission_binding_bytes_max", 16_384),
        ("captured_input_bytes_max", 17_179_869_184),
        ("job_control_bytes_max", 65_536),
        ("job_metadata_bytes_max", 262_144),
        ("job_inputs_max", 64),
        ("job_roles_max", 16),
        ("job_list_default", 20),
        ("job_list_max", 100),
        ("job_cursor_bytes_max", 1024),
    ] {
        capability.limits.insert(key.to_owned(), value);
    }
    capability
}
