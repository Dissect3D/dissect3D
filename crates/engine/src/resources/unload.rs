//! `models.unload` orchestration (FEAT-07a C-03, Behaviour rule 5).
//!
//! A request resolves its target, replays an exactly matching accepted
//! operation, then atomically starts releasing matching idle allocations
//! (refusing while a matching attempt executes or its cleanup is
//! unconfirmed) and commits the operation durably before replying. The
//! release runs as an engine-owned task: it outlives the request and only
//! drops tracked memory after reclamation converges. It never touches model
//! weights, runtimes, inputs or published results.
use super::ResourceMonitor;
use crate::domain::operations::{MaintenanceOperationRecord, UnloadPhase, UnloadTargetRecord};
use crate::execution::loaded::{LoadedWorkers, UnloadConflict, UnloadStart};
use crate::store::operations::UnloadCreateOutcome;
use crate::support::Catalog;
use crate::{AuthContext, CoreError, Store};
use dissect3d_api::{
    IdempotencyKey, MaintenanceOperationReceipt, MaintenanceOperationTarget, ModelsUnloadRequest,
    OperationId, OperationState,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Why an unload request was refused; nothing was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnloadError {
    NotFound,
    ActiveExecutionProtected { active_attempt_count: usize },
    CleanupUnconfirmed,
    IdempotencyConflict,
    Unauthorized,
    Busy,
    LimitReached,
    Unavailable,
}

impl From<CoreError> for UnloadError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Conflict => Self::IdempotencyConflict,
            CoreError::Unauthorized => Self::Unauthorized,
            CoreError::Busy => Self::Busy,
            CoreError::LimitReached => Self::LimitReached,
            _ => Self::Unavailable,
        }
    }
}

/// Accepts and runs `models.unload` operations for one execution host.
pub(crate) struct UnloadService {
    store: Arc<Store>,
    catalog: Arc<Catalog>,
    loaded: Arc<LoadedWorkers>,
    resources: Arc<ResourceMonitor>,
    /// Serializes acceptance (replay lookup, `begin_unload`, durable create)
    /// so a concurrent request never observes, or aborts, another's
    /// half-accepted release.
    accepting: tokio::sync::Mutex<()>,
    /// Asks the dispatch loop for a turn once a release has ended, so work
    /// waiting on this memory is reconsidered.
    wake: Box<dyn Fn() + Send + Sync>,
}

/// Bounded retries of a phase write the store refused as busy.
const WRITE_ATTEMPTS: u32 = 40;
const WRITE_RETRY: Duration = Duration::from_millis(50);

impl UnloadService {
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "only the explicit execution host composes resource management"
        )
    )]
    pub(crate) fn new(
        store: Arc<Store>,
        catalog: Arc<Catalog>,
        loaded: Arc<LoadedWorkers>,
        resources: Arc<ResourceMonitor>,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            store,
            catalog,
            loaded,
            resources,
            accepting: tokio::sync::Mutex::new(()),
            wake,
        }
    }

    /// Accept (or replay) an unload. The work runs on an engine-owned task,
    /// so a disconnected caller never strands a half-accepted operation.
    pub(crate) async fn request_unload(
        self: &Arc<Self>,
        context: AuthContext,
        key: IdempotencyKey,
        request: ModelsUnloadRequest,
    ) -> Result<MaintenanceOperationReceipt, UnloadError> {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.accept(context, key, request.target).await })
            .await
            .unwrap_or(Err(UnloadError::Unavailable))
    }

    /// The canonical target and the support it releases (`None`: all).
    fn resolve(
        &self,
        target: MaintenanceOperationTarget,
    ) -> Result<(UnloadTargetRecord, Option<String>), UnloadError> {
        match target {
            MaintenanceOperationTarget::Model { selector } => {
                let model = self.catalog.model(&selector).ok_or(UnloadError::NotFound)?;
                let support_ref = model.support_ref.clone();
                Ok((
                    UnloadTargetRecord::Model {
                        model_id: model.id.clone(),
                        selector,
                    },
                    Some(support_ref),
                ))
            }
            MaintenanceOperationTarget::AllLoaded {} => Ok((UnloadTargetRecord::AllLoaded, None)),
        }
    }

    #[expect(
        clippy::await_holding_invalid_type,
        reason = "acceptance is serialized across its bounded store calls so no request sees \
                  another's half-accepted release; it never awaits a release or reclamation"
    )]
    async fn accept(
        self: Arc<Self>,
        context: AuthContext,
        key: IdempotencyKey,
        target: MaintenanceOperationTarget,
    ) -> Result<MaintenanceOperationReceipt, UnloadError> {
        let (target, support_ref) = self.resolve(target)?;
        // Held across the whole acceptance; it never waits on a release.
        let _accepting = self.accepting.lock().await;
        // An exact replay answers with the original, whatever is loaded now.
        let store = Arc::clone(&self.store);
        let (lookup_context, lookup_key, lookup_target) =
            (context.clone(), key.clone(), target.clone());
        let found = tokio::task::spawn_blocking(move || {
            store.find_unload_operation(&lookup_context, lookup_key, lookup_target)
        })
        .await
        .map_err(|_| UnloadError::Unavailable)??;
        if let Some(record) = found {
            return Ok(receipt(record, true));
        }
        let start = self
            .loaded
            .begin_unload(support_ref.as_deref())
            .map_err(|conflict| match conflict {
                UnloadConflict::ActiveExecutionProtected {
                    active_attempt_count,
                } => UnloadError::ActiveExecutionProtected {
                    active_attempt_count,
                },
                UnloadConflict::CleanupUnconfirmed => UnloadError::CleanupUnconfirmed,
            })?;
        let ids: Vec<String> = start.started.iter().map(|a| a.attempt_id.clone()).collect();
        let (state, phase) = if start.is_empty() {
            (OperationState::Succeeded, UnloadPhase::AlreadyUnloaded)
        } else {
            (OperationState::Queued, UnloadPhase::Accepted)
        };
        let store = Arc::clone(&self.store);
        let created = tokio::task::spawn_blocking(move || {
            store.create_unload_operation(&context, key, target, state, phase)
        })
        .await
        .unwrap_or(Err(CoreError::StoreUnavailable));
        match created {
            Ok(UnloadCreateOutcome::Created(record)) => {
                if !start.is_empty() {
                    let service = Arc::clone(&self);
                    let operation_id = record.operation_id.clone();
                    tokio::spawn(async move {
                        Arc::clone(&service).release(operation_id, start).await;
                        (service.wake)();
                    });
                }
                Ok(receipt(record, false))
            }
            // A concurrent request accepted the same key first.
            Ok(UnloadCreateOutcome::Replayed(record)) => {
                self.loaded.abort_unload(&ids);
                Ok(receipt(record, true))
            }
            Err(error) => {
                self.loaded.abort_unload(&ids);
                Err(error.into())
            }
        }
    }

    /// Release accepted allocations: memory stays tracked until reclamation
    /// converges; a fault keeps it, unconfirmed, and marks the device.
    /// Allocations another unload is releasing are awaited, and their
    /// outcome is this operation's too.
    async fn release(self: Arc<Self>, operation_id: OperationId, start: UnloadStart) {
        let UnloadStart { started, joined } = start;
        let ids: Vec<String> = started.iter().map(|a| a.attempt_id.clone()).collect();
        // FEAT-07a fixture workers exit before publication, so no live idle
        // process remains to terminate here.
        self.transition(
            &operation_id,
            OperationState::Running,
            UnloadPhase::Unloading,
            None,
        )
        .await;
        self.transition(
            &operation_id,
            OperationState::Running,
            UnloadPhase::Reclaiming,
            None,
        )
        .await;
        let bound = Duration::from_millis(self.resources.policy().reclamation_timeout_ms);
        let deadline = Instant::now() + bound;
        for allocation in &started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let reclaimed = crate::execution::reclamation::reclaim(
                &self.resources,
                &allocation.reservation,
                remaining,
            )
            .await;
            if let Err(reason) = reclaimed {
                self.loaded.fail_unload_unconfirmed(&ids);
                self.transition(
                    &operation_id,
                    OperationState::Failed,
                    UnloadPhase::Failed,
                    Some(reason),
                )
                .await;
                return;
            }
        }
        self.loaded.finish_unload(&ids);
        // The other release has its own reclamation bound; this wait is
        // bounded by twice it.
        let joined_deadline = Instant::now() + bound * 2;
        let failure = loop {
            match self.loaded.joined_state(&joined) {
                (false, false) => break None,
                (false, true) => break Some("cleanup_unconfirmed"),
                (true, _) if Instant::now() >= joined_deadline => {
                    break Some("reclamation_timeout");
                }
                (true, _) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        };
        if let Some(reason) = failure {
            self.transition(
                &operation_id,
                OperationState::Failed,
                UnloadPhase::Failed,
                Some(reason),
            )
            .await;
            return;
        }
        self.transition(
            &operation_id,
            OperationState::Succeeded,
            UnloadPhase::UnloadCommitted,
            None,
        )
        .await;
    }

    /// Retried while the store is busy, within a bound. A write still lost
    /// leaves the row non-terminal, and restart interrupts it; the in-memory
    /// holds follow reclamation regardless.
    async fn transition(
        &self,
        operation_id: &OperationId,
        state: OperationState,
        phase: UnloadPhase,
        error_code: Option<&'static str>,
    ) {
        for _ in 0..WRITE_ATTEMPTS {
            let store = Arc::clone(&self.store);
            let operation_id = operation_id.clone();
            let written = tokio::task::spawn_blocking(move || {
                store.transition_unload_operation(&operation_id, state, phase, error_code)
            })
            .await;
            if !matches!(written, Ok(Err(CoreError::Busy))) {
                return;
            }
            tokio::time::sleep(WRITE_RETRY).await;
        }
    }
}

fn receipt(record: MaintenanceOperationRecord, replayed: bool) -> MaintenanceOperationReceipt {
    MaintenanceOperationReceipt {
        api_version: "1.0".to_owned(),
        accepted: true,
        operation_id: record.operation_id,
        target: record.target.wire(),
        state: record.state,
        replayed,
    }
}
