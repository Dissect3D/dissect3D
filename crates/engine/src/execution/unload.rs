//! `models.unload` orchestration (FEAT-07a C-03; FEAT-07b T-06, CR-RM-03).
//!
//! After strict decode and authorization, a request first reads the receipt
//! retained under its key: an equivalent target (the accepted selector, or
//! one resolving to the same canonical model) replays it, whatever is loaded
//! now and whether or not the catalog still knows the selector; a changed
//! target conflicts. Otherwise the target is resolved and the Store accepts
//! it in one transaction with its immutable original members (held standalone
//! idle allocations), re-checking active and unconfirmed matching work.
//!
//! Each newly started member gets exactly one engine-owned cleanup sequence,
//! independent of the request and of receipt delivery: native whole-tree stop
//! (or native evidence that an already-exited tree is gone), then the
//! reclamation gate for discrete memory, then one Store release transaction
//! that also settles every unfinished receipt naming the member. A native
//! fault keeps the hold; a reclamation fault keeps it too and hands it to
//! engine-owned recovery (T-05). Nothing here touches model weights,
//! runtimes, inputs or published results.
use crate::domain::operations::{MaintenanceOperationRecord, UnloadPhase, UnloadTargetRecord};
use crate::execution::holds::{HoldQueue, HoldTarget, UnresolvedHold};
use crate::execution::loaded::{LoadedWorkers, UnloadConflict};
use crate::execution::shutdown::ShutdownClock;
use crate::resources::ResourceMonitor;
use crate::store::allocations::{AllocationId, IdleRelease};
use crate::store::cleanup::CleanupOutcome;
use crate::store::unload_release::{AccountingHold, UnloadAcceptance, UnloadMatch};
use crate::support::Catalog;
use crate::{AuthContext, CoreError, Store};
use dissect3d_api::{
    IdempotencyKey, MaintenanceOperationReceipt, MaintenanceOperationTarget, ModelsUnloadRequest,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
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
    /// Serializes acceptance so a concurrent request never observes another's
    /// half-applied projection change. It never waits on a release.
    accepting: tokio::sync::Mutex<()>,
    /// Asks the dispatch loop for a turn once a release has ended, so work
    /// waiting on this memory is reconsidered.
    wake: Box<dyn Fn() + Send + Sync>,
    /// Allocations whose one cleanup sequence is running.
    releasing: Mutex<HashSet<String>>,
    /// Engine-owned recovery for holds a reclamation fault keeps.
    holds: Option<Arc<HoldQueue>>,
    /// Caps every bounded wait by the engine shutdown deadline.
    clock: Arc<ShutdownClock>,
    root: Option<Arc<dissect3d_platform::OwnedRoot>>,
    /// Test barrier before each native stop, so acceptance and the live
    /// tree can be observed together.
    #[cfg(test)]
    stop_gate: Option<Arc<tokio::sync::Semaphore>>,
}

/// Bounded retries of a phase write the store refused as busy.
const WRITE_RETRY: Duration = Duration::from_millis(50);
/// Bound of one native whole-tree stop sequence (cooperative then forced).
const STOP_BOUND: Duration = Duration::from_secs(10);
/// A native stop that could not be confirmed.
const STOP_UNCONFIRMED: &str = "cleanup_unconfirmed";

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
            releasing: Mutex::default(),
            holds: None,
            clock: Arc::default(),
            root: None,
            #[cfg(test)]
            stop_gate: None,
        }
    }

    /// Hold every native stop until the test adds a permit.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn with_stop_gate(mut self, gate: Arc<tokio::sync::Semaphore>) -> Self {
        self.stop_gate = Some(gate);
        self
    }

    /// Share the controller's hold recovery and shutdown deadline.
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "only the explicit execution host composes resource management"
        )
    )]
    pub(crate) fn with_recovery(
        mut self,
        holds: Arc<HoldQueue>,
        clock: Arc<ShutdownClock>,
        root: Arc<dissect3d_platform::OwnedRoot>,
    ) -> Self {
        self.holds = Some(holds);
        self.clock = clock;
        self.root = Some(root);
        self
    }

    /// Accept (or replay) an unload. Acceptance and every release run on
    /// engine-owned tasks, so a disconnected caller never strands one.
    pub(crate) async fn request_unload(
        self: &Arc<Self>,
        context: AuthContext,
        key: IdempotencyKey,
        request: ModelsUnloadRequest,
    ) -> Result<MaintenanceOperationReceipt, UnloadError> {
        let service = Arc::clone(self);
        let accepting = self.loaded.release_started();
        tokio::spawn(async move {
            let _accepting = accepting;
            service.accept(context, key, request.target).await
        })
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

    /// Whether a request names a retained receipt's canonical target: the
    /// accepted selector itself, or one resolving to the same model.
    fn equivalent(
        &self,
        retained: &UnloadTargetRecord,
        wanted: &MaintenanceOperationTarget,
    ) -> bool {
        match (retained, wanted) {
            (UnloadTargetRecord::AllLoaded, MaintenanceOperationTarget::AllLoaded {}) => true,
            (
                UnloadTargetRecord::Model { model_id, selector },
                MaintenanceOperationTarget::Model { selector: asked },
            ) => {
                asked == selector
                    || self
                        .catalog
                        .model(asked)
                        .is_some_and(|model| &model.id == model_id)
            }
            _ => false,
        }
    }

    #[expect(
        clippy::await_holding_invalid_type,
        reason = "acceptance is serialized across its bounded store calls so no request sees \
                  another's half-applied projection; it never awaits a release or reclamation"
    )]
    async fn accept(
        self: Arc<Self>,
        context: AuthContext,
        key: IdempotencyKey,
        wanted: MaintenanceOperationTarget,
    ) -> Result<MaintenanceOperationReceipt, UnloadError> {
        let _accepting = self.accepting.lock().await;
        // The retained binding first: an equivalent replay answers with the
        // original whatever is loaded now, a changed target conflicts.
        let store = Arc::clone(&self.store);
        let (lookup_context, lookup_key) = (context.clone(), key.clone());
        let retained =
            tokio::task::spawn_blocking(move || store.unload_binding(&lookup_context, lookup_key))
                .await
                .map_err(|_| UnloadError::Unavailable)??;
        if let Some(record) = retained {
            return if self.equivalent(&record.target, &wanted) {
                Ok(receipt(record, true))
            } else {
                Err(UnloadError::IdempotencyConflict)
            };
        }
        let (target, support_ref) = self.resolve(wanted)?;
        self.loaded
            .unload_conflicts(support_ref.as_deref())
            .map_err(|conflict| match conflict {
                UnloadConflict::ActiveExecutionProtected {
                    active_attempt_count,
                } => UnloadError::ActiveExecutionProtected {
                    active_attempt_count,
                },
                UnloadConflict::CleanupUnconfirmed => UnloadError::CleanupUnconfirmed,
            })?;
        let matching = UnloadMatch {
            model_id: match &target {
                UnloadTargetRecord::Model { model_id, .. } => Some(model_id.clone()),
                UnloadTargetRecord::AllLoaded => None,
            },
            // Test-support accounting holds of the target, retained as
            // members in the acceptance transaction.
            accounting: self
                .loaded
                .idle_attempts(support_ref.as_deref())
                .into_iter()
                .map(|(attempt_id, device_memory)| AccountingHold {
                    attempt_id,
                    device_memory,
                })
                .collect(),
            support_ref,
        };
        #[cfg(feature = "test-support")]
        self.park_fixture_acceptance().await;
        let store = Arc::clone(&self.store);
        let accepted = tokio::task::spawn_blocking(move || {
            store.accept_unload_operation(&context, key, target, matching)
        })
        .await
        .map_err(|_| UnloadError::Unavailable)??;
        match accepted {
            UnloadAcceptance::Replayed(record) => Ok(receipt(record, true)),
            UnloadAcceptance::ActiveExecutionProtected {
                active_attempt_count,
            } => Err(UnloadError::ActiveExecutionProtected {
                active_attempt_count,
            }),
            UnloadAcceptance::CleanupUnconfirmed => Err(UnloadError::CleanupUnconfirmed),
            UnloadAcceptance::Created {
                record,
                started,
                joined: _,
                seeded,
                unbacked,
            } => {
                for (attempt, allocation) in &seeded {
                    self.loaded.rekey(attempt, allocation.as_str(), None);
                }
                // No accelerator grant and confirmed attempt cleanup:
                // committed released with the receipt.
                if !unbacked.is_empty() {
                    for attempt in &unbacked {
                        let _ = self.loaded.mark_unloading(attempt);
                    }
                    self.loaded.finish_unload(&unbacked);
                    (self.wake)();
                }
                #[cfg(feature = "test-support")]
                let receipt_gate = started
                    .iter()
                    .find_map(|allocation| self.loaded.fixture_receipt_gate(allocation.as_str()));
                for allocation in started {
                    let service = Arc::clone(&self);
                    // Counted before the task runs, so shutdown drains it.
                    let running = self.loaded.release_started();
                    tokio::spawn(async move {
                        Arc::clone(&service).release(allocation).await;
                        (service.wake)();
                        drop(running);
                    });
                }
                #[cfg(feature = "test-support")]
                if let Some(gate) = receipt_gate {
                    // This fixture can stop HTTP delivery after Store commit
                    // without pausing the release or another client's request.
                    drop(_accepting);
                    let barrier = async {
                        while tokio::fs::try_exists(&gate).await.unwrap_or(false) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    };
                    tokio::select! {
                        _ = self.clock.started() => {},
                        _ = tokio::time::timeout(Duration::from_secs(8), barrier) => {},
                    }
                }
                Ok(receipt(record, false))
            }
        }
    }

    /// The explicit fixture host can witness a submitted request after its
    /// binding lookup and before it reaches the Store acceptance command.
    #[cfg(feature = "test-support")]
    async fn park_fixture_acceptance(&self) {
        let Some(root) = &self.root else { return };
        let run = root.path().join("run");
        let gate = run.join("hold-unload-acceptance");
        if !tokio::fs::try_exists(&gate).await.unwrap_or(false)
            || tokio::fs::write(run.join("unload-before-acceptance"), b"")
                .await
                .is_err()
        {
            return;
        }
        let _ = self
            .clock
            .within(Instant::now() + Duration::from_secs(8), async {
                while tokio::fs::try_exists(&gate).await.unwrap_or(false) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
    }

    /// The one cleanup sequence of `allocation`. Later receipts that join it
    /// are settled by the same Store release transaction.
    async fn release(self: Arc<Self>, allocation: AllocationId) {
        let key = allocation.as_str().to_owned();
        if !self
            .releasing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone())
        {
            return;
        }
        self.release_once(&allocation, &key).await;
        self.releasing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    async fn release_once(&self, allocation: &AllocationId, key: &str) {
        let _ = self.loaded.mark_unloading(key);
        // The Store has already committed the release claim. A live handle
        // can start native stop without another Store call.
        let (stopped, frozen) = if let Some(tree) = self.loaded.take_tree(key) {
            let (native, frozen) = self.stop_live(allocation, tree).await;
            (Some(native), frozen)
        } else {
            self.phase(allocation, UnloadPhase::Unloading).await;
            (None, None)
        };
        let store = Arc::clone(&self.store);
        let id = allocation.clone();
        let row = match tokio::task::spawn_blocking(move || store.unreleased_allocation(id)).await {
            Ok(Ok(Some(row))) => row,
            // Already released: nothing this sequence may do.
            Ok(Ok(None)) => return,
            // Unreadable now: fail closed, the hold stays.
            _ => {
                self.fail_closed(allocation, key).await;
                return;
            }
        };
        let Some(grant) = row.grant.clone() else {
            self.fail_closed(allocation, key).await;
            return;
        };
        let native = match stopped {
            Some(native) => native,
            None => match row.launch_identity.clone() {
                Some(identity) => {
                    let root = self.root.clone();
                    let allocation = row.clone();
                    let deadline = Instant::now() + Duration::from_secs(2);
                    let task = tokio::task::spawn_blocking(move || {
                        exited_tree(
                            root.as_deref(),
                            &allocation,
                            &identity,
                            deadline.saturating_duration_since(Instant::now()),
                        )
                    });
                    match self.clock.within(deadline, task).await {
                        Some(Ok(CleanupOutcome::Confirmed(evidence))) => Ok(evidence),
                        Some(Ok(CleanupOutcome::Fault { reason })) => Err(reason),
                        _ => Err(STOP_UNCONFIRMED.to_owned()),
                    }
                }
                None => Err(IDENTITY_UNRECORDED.to_owned()),
            },
        };
        let native = match native {
            Ok(evidence) => evidence,
            Err(reason) => {
                // The projection turns unconfirmed before any receipt can
                // read terminal.
                self.loaded.fail_unload_unconfirmed(&[key.to_owned()]);
                self.settle(allocation, IdleRelease::Fault(reason)).await;
                return;
            }
        };
        // Seal only the frozen evidence, after the OS stop was signaled.
        // A refused write leaves the durable baseline as the fallback.
        let occupied_free = match (row.occupied_free, frozen) {
            (None, Some(sample)) => {
                let free = match sample.memory {
                    crate::domain::resources::SampledMemory::Discrete { free_bytes, .. } => {
                        Some(free_bytes)
                    }
                    crate::domain::resources::SampledMemory::Unified => None,
                };
                let store = Arc::clone(&self.store);
                let id = allocation.clone();
                tokio::task::spawn_blocking(move || store.record_occupied_anchor(id, sample))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .and(free)
            }
            (stored, _) => stored,
        };
        self.phase(allocation, UnloadPhase::Reclaiming).await;
        let evidence = crate::execution::reclamation::reclaim_standalone(
            &self.resources,
            &grant,
            occupied_free,
            native,
            &self.clock,
        )
        .await;
        match evidence {
            Ok(evidence) => {
                // Memory stays tracked (unloading) until the release commits.
                if self
                    .settle(allocation, IdleRelease::Confirmed(evidence))
                    .await
                {
                    self.loaded.finish_unload(&[key.to_owned()]);
                } else {
                    // Never leave the receipts waiting on a release that no
                    // longer runs: fail them, the hold stays.
                    self.fail_closed(allocation, key).await;
                }
            }
            Err((native, reason)) => {
                self.loaded.fail_unload_unconfirmed(&[key.to_owned()]);
                if self
                    .settle(allocation, IdleRelease::Fault(reason.to_owned()))
                    .await
                    && let Some(holds) = &self.holds
                {
                    holds.register(UnresolvedHold {
                        target: HoldTarget::Standalone(allocation.clone()),
                        evidence: *native,
                        grant,
                        occupied_free,
                        reason: Some(reason.to_owned()),
                        profile: None,
                    });
                }
            }
        }
    }

    async fn stop_live(
        &self,
        allocation: &AllocationId,
        mut tree: crate::execution::loaded::LiveTree,
    ) -> (
        Result<crate::store::cleanup::CleanupEvidence, String>,
        Option<crate::domain::resources::DeviceSample>,
    ) {
        #[cfg(test)]
        if let Some(gate) = &self.stop_gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        #[cfg(feature = "test-support")]
        let stop_trace = tree
            .stop_gate
            .as_ref()
            .map(|path| path.with_file_name("native-stop-count"));
        #[cfg(feature = "test-support")]
        if let Some(gate) = tree.stop_gate.take() {
            let barrier = async {
                while !tokio::fs::try_exists(&gate).await.unwrap_or(false) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::select! {
                _ = self.clock.started() => {},
                _ = tokio::time::timeout(Duration::from_secs(8), barrier) => {},
            }
        }
        #[cfg(feature = "test-support")]
        let frozen = tree.occupancy.take().and_then(|occupancy| {
            occupancy.freeze(Duration::from_millis(
                self.resources.policy().reclamation_timeout_ms,
            ))
        });
        #[cfg(not(feature = "test-support"))]
        let frozen = None;
        let deadline = Instant::now() + STOP_BOUND;
        let clock = Arc::clone(&self.clock);
        let native = tokio::task::spawn_blocking(move || {
            let evidence = tree
                .process
                .terminate_tree_until(|| clock.cap_deadline(deadline))
                .map(crate::store::cleanup::CleanupEvidence::from_witness);
            #[cfg(feature = "test-support")]
            if let Some(path) = stop_trace
                && let Ok(mut trace) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
            {
                use std::io::Write;
                let _ = trace.write_all(b"1\n");
            }
            evidence
        });
        self.phase(allocation, UnloadPhase::Unloading).await;
        let confirmed = match native.await {
            Ok(Ok(confirmed)) => Ok(confirmed),
            _ => Err(STOP_UNCONFIRMED.to_owned()),
        };
        (confirmed, frozen)
    }

    /// The release cannot proceed: keep the hold, fail its receipts.
    async fn fail_closed(&self, allocation: &AllocationId, key: &str) {
        self.loaded.fail_unload_unconfirmed(&[key.to_owned()]);
        self.settle(allocation, IdleRelease::Fault(STOP_UNCONFIRMED.to_owned()))
            .await;
    }

    /// Retry contention within a fixed budget. An unavailable actor or an
    /// expired budget leaves durable reconciliation to the next engine.
    async fn settle(&self, allocation: &AllocationId, release: IdleRelease) -> bool {
        let budget = Instant::now() + crate::store::CONTROL_WRITE_WINDOW;
        while Instant::now() < self.clock.cap_deadline(budget) {
            let deadline = self.clock.cap_deadline(budget);
            let store = Arc::clone(&self.store);
            let id = allocation.clone();
            let attempt = clone_release(&release);
            let written = tokio::task::spawn_blocking(move || {
                let confirmed = matches!(&attempt, IdleRelease::Confirmed(_));
                let result = store.release_idle_allocation_before(id.clone(), attempt, deadline);
                match result {
                    Err(CoreError::Conflict)
                        if confirmed
                            && store
                                .unreleased_allocation_before(id.clone(), deadline)?
                                .is_none() =>
                    {
                        Ok(())
                    }
                    result => result,
                }
            })
            .await;
            match written {
                Ok(Ok(())) => return true,
                Ok(Err(CoreError::Busy)) => tokio::time::sleep(WRITE_RETRY).await,
                _ => return false,
            }
        }
        false
    }

    /// Mark the receipts naming `allocation`; retried while busy. A lost
    /// write leaves them at their previous phase, which is never success.
    async fn phase(&self, allocation: &AllocationId, phase: UnloadPhase) {
        let budget = Instant::now() + crate::store::CONTROL_WRITE_WINDOW;
        while Instant::now() < self.clock.cap_deadline(budget) {
            let deadline = self.clock.cap_deadline(budget);
            let store = Arc::clone(&self.store);
            let id = allocation.clone();
            let written = tokio::task::spawn_blocking(move || {
                store.unload_release_phase(id, phase, deadline)
            })
            .await;
            if !matches!(written, Ok(Err(CoreError::Busy))) {
                return;
            }
            tokio::time::sleep(WRITE_RETRY).await;
        }
    }
}

/// A grant whose launch was never bound cannot be shown cleaned up.
const IDENTITY_UNRECORDED: &str = "cleanup_identity_unrecorded";

/// Native evidence that an already-exited recorded tree is gone.
#[cfg(feature = "test-support")]
fn exited_tree(
    root: Option<&dissect3d_platform::OwnedRoot>,
    allocation: &crate::store::allocations::AllocationRecovery,
    identity: &dissect3d_platform::WorkerIdentity,
    timeout: Duration,
) -> CleanupOutcome {
    crate::execution::recovery::exited_tree_outcome(root, allocation, identity, timeout)
}
/// Resource management runs only on the explicit execution host.
#[cfg(not(feature = "test-support"))]
fn exited_tree(
    _root: Option<&dissect3d_platform::OwnedRoot>,
    _allocation: &crate::store::allocations::AllocationRecovery,
    _identity: &dissect3d_platform::WorkerIdentity,
    _timeout: Duration,
) -> CleanupOutcome {
    CleanupOutcome::Fault {
        reason: STOP_UNCONFIRMED.into(),
    }
}

/// A release to retry after a busy Store.
fn clone_release(release: &IdleRelease) -> IdleRelease {
    match release {
        IdleRelease::Confirmed(evidence) => IdleRelease::Confirmed(evidence.clone()),
        IdleRelease::NeverLaunched => IdleRelease::NeverLaunched,
        IdleRelease::Fault(reason) => IdleRelease::Fault(reason.clone()),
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
