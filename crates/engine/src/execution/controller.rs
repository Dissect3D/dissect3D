//! One controller task runs every dispatch turn so a committed
//! `DispatchRecord` is launched once.
//!
//! For each committed attempt the owner first registers the attempt's stop
//! handle, keyed by attempt ID, and only then starts the attempt task. A
//! cancellation that finds the registered handle therefore reaches the
//! supervisor before or during launch, never after a missed window. A record
//! whose attempt ID is already registered (the Store's duplicate path returns
//! the live record) is never launched a second time.
//!
//! An attempt task runs on its own and is never dropped by the owner: once a
//! dispatch is committed it always reaches supervision cleanup and exactly
//! one routing step. A candidate goes to `publication::service::publish`, the
//! only path that succeeds a job; an ended attempt goes to finalization with
//! its cleanup facts. `NotOwned` and `Uncertain` are recorded for restart
//! reconciliation and never retried. "Not owned" is not proof that
//! another writer finished the attempt, so the controller neither releases
//! nor forgets anything for it; the Store keeps whatever holds it has.
//!
//! The SQLite queue stays authoritative; the controller keeps no queue. A
//! turn runs at start, after every attempt ends, and on `wake`.
//!
//! The controller also records which workers it holds loaded (`loaded`) for
//! discovery: from the supervisor's first `executing` phase until the
//! attempt's cleanup is confirmed.
use super::cleanup_proof::NeverLaunched;
use super::stops::StopRegistry;
use super::supervisor::{LaunchLedger, Supervision, WorkerLauncher};
use crate::CoreError;
use crate::domain::attempt_observation::{AttemptPhase, ObservationUpdate};
use crate::domain::{
    adapter_platform::PartSetPublishContext,
    publication_policy::{DEFAULT_PART_SET_VALIDATION_BUDGET_MS, PublicationLimitsMode},
    resources::DeviceSample,
};
use crate::execution::backend::{
    CleanupConfirmation, ExecutionBackend, LaunchRequest, ManagedPython, Reclamation,
};
use crate::execution::holds::{HoldQueue, HoldSettlement, HoldTarget, UnresolvedHold};
use crate::execution::loaded::{LoadedProfile, LoadedWorkers, Reservation};
use crate::execution::scheduler::{
    DispatchStore, Eligibility, QueueEligibility, QueuedBlocker, dispatch_turn,
    merge_dispatch_blocker, observe_blocker, queued_blockers, verified_blockers,
};
use crate::execution::shutdown::ShutdownClock;
use crate::execution::types::{
    AttemptEnd, AttemptExit, AttemptPlan, StopIntent, SupervisionLimits, VerifiedAttemptInput,
    attempt_inputs_max,
};
use crate::publication::service::{PublicationStore, PublishOutcome, PublishRequest, publish};
use crate::resources::{DeviceDispatchState, ResourceMonitor};
use crate::store::allocations::AllocationId;
use crate::store::cleanup::AttemptRef;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use crate::store::finalize::{AttemptCleanup, AttemptFinalization, AttemptObservation};
use crate::worker_protocol::ExecuteInput;
use dissect3d_api::JobId;
use dissect3d_platform::{AttemptRoot, OwnedRoot};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Host-side test hold options for `execution_test_host`.
///
/// Strictly compiled behind `cfg(feature = "test-support")`; never
/// exposed via production engine builds, CLI flags, config files, or env vars.
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionTestHolds {
    /// Delay returning the `POST /v1/jobs` acceptance reply on negotiated
    /// submissions to exercise Ctrl+C before receipt.
    pub pre_receipt_hold: Option<Duration>,
    /// Delay delivering active user cancellation from `cancel_requested` to
    /// worker termination to exercise Ctrl+C during cancellation.
    pub cancel_wait_hold: Option<Duration>,
    /// Withhold this many committed native `authorize_execution` replies to
    /// simulate acknowledgement loss.
    pub drop_authorization_acks: u32,
}

/// Most unreconciled entries kept; later ones are counted only.
const UNRECONCILED_MAX: usize = 64;

/// Finite controller bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExecutionLimits {
    /// Concurrent attempts. The CPU fixture profile runs one.
    pub(crate) max_active: usize,
    /// Wall-clock budget for candidate capture and part-set validation.
    pub(crate) part_set_validation_budget_ms: u32,
}
impl ExecutionLimits {
    pub(crate) const CONTROLLED: Self = Self {
        max_active: 1,
        part_set_validation_budget_ms: DEFAULT_PART_SET_VALIDATION_BUDGET_MS,
    };
}

/// One prepared attempt: its private files, verified launch and the inputs
/// publication re-verifies.
pub(crate) struct PreparedAttempt<L> {
    pub(crate) plan: AttemptPlan,
    pub(crate) launcher: L,
    pub(crate) staging: AttemptRoot,
    pub(crate) inputs: Vec<VerifiedAttemptInput>,
    pub(crate) part_set: Option<PartSetPublishContext>,
}

/// The binding is frozen before launch and stays outside the backend.
pub(crate) type BoundAttempt<L> = (
    PreparedAttempt<L>,
    &'static crate::support::task_registry::TaskBinding,
);

/// Verified prepared support, readiness and captured inputs held outside
/// the Store.
pub(crate) trait AttemptSource: Send + Sync + 'static {
    type Launcher: WorkerLauncher;
    /// Blocking eligibility of one queued job; reserves nothing.
    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility;
    fn dispatch_host(&self) -> Option<crate::preparation::HostSource> {
        None
    }

    fn worker_load_ceiling(&self) -> Duration {
        SupervisionLimits::CONTRACT.load
    }

    fn queued_eligibility(&self, candidate: &QueuedCandidate) -> QueueEligibility {
        self.eligibility(candidate).into()
    }
    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        _clock: &ShutdownClock,
    ) -> Eligibility {
        self.eligibility(candidate)
    }
    /// Blocking: create this attempt's private files and verified launch.
    /// A refusal means no process was started.
    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()>;
    /// The accelerator the attempt is granted, if any.
    fn device_id(&self, _record: &DispatchRecord) -> Option<String> {
        None
    }
    #[cfg(not(test))]
    /// Pin the trusted binding alongside preparation, before backend launch.
    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()>;
    #[cfg(test)]
    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        use crate::support::task_registry::{COPY, builtin};
        let prepared = self.prepare(record)?;
        let binding = builtin(
            prepared
                .part_set
                .as_ref()
                .map_or(COPY, |p| p.task_shape.as_str()),
        )
        .ok_or(())?;
        Ok((prepared, binding))
    }

    /// Accelerator memory the attempt is tracked as holding from dispatch;
    /// zero when none is declared.
    fn memory_bytes(&self, _record: &DispatchRecord) -> u64 {
        0
    }
}

/// The Store operations the controller needs.
pub(crate) trait ControllerStore:
    DispatchStore + PublicationStore + LaunchLedger + Send + Sync + 'static
{
    fn observe(&self, observation: AttemptObservation) -> Result<(), CoreError>;
    /// The committed stop intent of this instance's running attempt.
    fn stop_intent(&self, attempt: AttemptRef) -> Result<StopIntent, CoreError>;
    fn seal_occupied(
        &self,
        _allocation: AllocationId,
        _sample: DeviceSample,
    ) -> Result<(), CoreError> {
        Err(CoreError::Conflict)
    }
    /// Settle an unresolved hold with a qualifying sample.
    fn settle_unresolved(
        &self,
        _hold: &UnresolvedHold,
        _sample: DeviceSample,
        _deadline: Instant,
    ) -> Result<(), CoreError> {
        Err(CoreError::Conflict)
    }
}
impl<T: ControllerStore> HoldSettlement for T {
    fn settle_hold(
        &self,
        hold: &UnresolvedHold,
        sample: DeviceSample,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.settle_unresolved(hold, sample, deadline)
    }
}
impl ControllerStore for crate::Store {
    fn observe(&self, observation: AttemptObservation) -> Result<(), CoreError> {
        self.record_attempt_observation(observation).map(|_| ())
    }
    fn stop_intent(&self, attempt: AttemptRef) -> Result<StopIntent, CoreError> {
        self.attempt_stop_intent(attempt)
    }
    fn seal_occupied(
        &self,
        allocation: AllocationId,
        sample: DeviceSample,
    ) -> Result<(), CoreError> {
        self.record_occupied_anchor(allocation, sample)
    }
    /// A job hold settles through the single cleanup writer: one revision
    /// and event, the release, and any pending cancellation, together. A
    /// repeat of committed evidence changes nothing.
    fn settle_unresolved(
        &self,
        hold: &UnresolvedHold,
        sample: DeviceSample,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        let deadline = deadline.min(Instant::now() + crate::store::CONTROL_WRITE_WINDOW);
        let evidence = hold.evidence.clone().with_reclamation(sample);
        match &hold.target {
            HoldTarget::Job(attempt) => self
                .record_recovered_cleanup(
                    crate::store::cleanup::CleanupReport {
                        attempt: attempt.clone(),
                        outcome: crate::store::cleanup::CleanupOutcome::Confirmed(evidence),
                    },
                    deadline,
                )
                .map(|_| ()),
            HoldTarget::Standalone(allocation) => {
                let result = self.release_recovered_idle_allocation(
                    allocation.clone(),
                    crate::store::allocations::IdleRelease::Confirmed(evidence),
                    deadline,
                );
                match result {
                    Err(CoreError::Conflict | CoreError::StoreUnavailable)
                        if self
                            .unreleased_allocation_before(allocation.clone(), deadline)?
                            .is_none() =>
                    {
                        Ok(())
                    }
                    result => result,
                }
            }
        }
    }
}

/// Why an attempt or dispatch could not be settled by this instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unreconciled {
    /// A dispatch whose commit could not be established.
    Dispatch(JobId),
    /// The Store refused the attempt's outcome as not this instance's.
    NotOwned { job_id: JobId, attempt_id: String },
    /// Neither commit nor finalization could be established.
    Uncertain { job_id: JobId, attempt_id: String },
    /// A dispatch turn failed; records it may have committed are unknown.
    Turn,
}

#[derive(Default)]
struct Report {
    unreconciled: Vec<Unreconciled>,
    overflow: u64,
}
impl Report {
    fn push(&mut self, entry: Unreconciled) {
        if self.unreconciled.len() < UNRECONCILED_MAX {
            self.unreconciled.push(entry);
        } else {
            self.overflow += 1;
        }
    }
}

pub(crate) struct ExecutionDependencies<S, A> {
    pub(crate) store: Arc<S>,
    pub(crate) root: Arc<OwnedRoot>,
    pub(crate) source: Arc<A>,
    pub(crate) limits: ExecutionLimits,
}

/// The running controller. Dropping every handle stops new turns; attempts
/// already dispatched still run to their outcome.
pub(crate) struct ExecutionHandle {
    pub(crate) wake: mpsc::Sender<()>,
    pub(crate) worker_load_ceiling: Duration,
    owned: Arc<Owned>,
}

/// State the owner task and every handle share.
struct Owned {
    stops: StopRegistry,
    report: Mutex<Report>,
    blocked: Mutex<HashMap<JobId, QueuedBlocker>>,
    preparation_host: Option<crate::preparation::HostSource>,
    loaded: Arc<LoadedWorkers>,
    /// The accelerator inventory that gates reservation release, when the
    /// host composes one.
    resources: Option<Arc<ResourceMonitor>>,
    /// The engine's shutdown deadline once shutdown began.
    clock: Arc<ShutdownClock>,
    /// Unresolved holds for engine-owned recovery.
    unresolved: Arc<HoldQueue>,
    /// Shutdown began: no further dispatch turns.
    stopping: AtomicBool,
    /// Attempts dispatched and not yet routed to an outcome.
    active: watch::Sender<usize>,
    #[cfg(feature = "test-support")]
    holds: ExecutionTestHolds,
    #[cfg(feature = "test-support")]
    shutdown_signal: watch::Sender<bool>,
}

impl ExecutionHandle {
    /// Ask for a dispatch turn (new acceptance or readiness change).
    /// Coalesces with a turn already requested.
    pub(crate) fn wake(&self) {
        let _ = self.wake.try_send(());
    }
    /// Wait out the host-side `pre_receipt_hold`, if configured.
    /// Aborts immediately if engine shutdown begins.
    #[cfg(feature = "test-support")]
    pub(crate) async fn wait_pre_receipt_hold(&self) {
        let Some(delay) = self.owned.holds.pre_receipt_hold else {
            return;
        };
        if self.owned.stopping.load(Ordering::Acquire) {
            return;
        }
        let mut stopping = self.owned.shutdown_signal.subscribe();
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            _ = stopping.wait_for(|done| *done) => {}
        }
    }
    /// Deliver a durably committed stop intent (see `StopRegistry::signal`).
    pub(crate) fn signal(&self, job_id: &JobId, intent: StopIntent) -> bool {
        #[cfg(feature = "test-support")]
        if intent == StopIntent::UserCancel
            && let Some(delay) = self.owned.holds.cancel_wait_hold
            && !self.owned.stopping.load(Ordering::Acquire)
        {
            if !self.owned.stops.has_job(job_id) {
                return false;
            }
            let owned = Arc::clone(&self.owned);
            let job_id = job_id.clone();
            tokio::spawn(async move {
                let mut stopping = owned.shutdown_signal.subscribe();
                tokio::select! {
                    () = tokio::time::sleep(delay) => {
                        owned.stops.signal(&job_id, StopIntent::UserCancel);
                    }
                    _ = stopping.wait_for(|done| *done) => {
                        owned.stops.signal(&job_id, StopIntent::UserCancel);
                    }
                }
            });
            return true;
        }
        self.owned.stops.signal(job_id, intent)
    }
    /// Recheck device reservations on the authorized jobs in this read.
    pub(crate) fn blockers(
        &self,
        store: &crate::Store,
        jobs: &[JobId],
    ) -> HashMap<JobId, &'static str> {
        let candidates = {
            let blocked = self.owned.blocked.lock().unwrap_or_else(|e| e.into_inner());
            jobs.iter()
                .filter_map(|job| {
                    blocked
                        .get(job)
                        .map(|blocker| (job.clone(), blocker.clone()))
                })
                .collect()
        };
        verified_blockers(
            store,
            self.owned.resources.as_deref(),
            &self.owned.loaded,
            self.owned.preparation_host.as_ref(),
            candidates,
        )
    }

    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn blocker(&self, job_id: &JobId) -> Option<&'static str> {
        let blocked = self.owned.blocked.lock().unwrap_or_else(|e| e.into_inner());
        observe_blocker(
            blocked.get(job_id)?,
            self.owned.resources.as_deref(),
            &self.owned.loaded.device_usage(),
        )
        .err()
    }
    /// The workers this controller holds loaded, for discovery observations.
    pub(crate) fn loaded(&self) -> Arc<LoadedWorkers> {
        Arc::clone(&self.owned.loaded)
    }
    /// Hand holds whose native verdict restart reconciliation established to
    /// engine-owned recovery. The Store keeps excluding
    /// their devices until each one releases.
    pub(crate) fn adopt_holds(&self, holds: Vec<UnresolvedHold>) {
        for hold in holds {
            self.owned.unresolved.register(hold);
        }
    }
    /// Engine-owned recovery of unresolved holds from standalone idle allocations
    /// released outside the controller.
    pub(crate) fn hold_queue(&self) -> Arc<HoldQueue> {
        Arc::clone(&self.owned.unresolved)
    }
    /// The controller's shutdown clock: other engine-owned cleanup caps its
    /// bounded waits by the same deadline.
    pub(crate) fn shutdown_clock(&self) -> Arc<ShutdownClock> {
        Arc::clone(&self.owned.clock)
    }
    /// Attempts and dispatches left for restart reconciliation, and how many
    /// more were not kept.
    pub(crate) fn unreconciled(&self) -> (Vec<Unreconciled>, u64) {
        let report = self.owned.report.lock().unwrap_or_else(|e| e.into_inner());
        (report.unreconciled.clone(), report.overflow)
    }

    /// Stop for engine shutdown within the core deadline.
    /// The Store's shutdown barrier is already committed, so nothing new
    /// dispatches or publishes; this stops further turns, delivers
    /// `EngineShutdown` to every running attempt (an earlier user
    /// cancellation stays), and waits for every attempt to reach its outcome.
    /// Each attempt's cooperative and termination phases are capped by the
    /// time left. `Clean` only when every attempt ended in time with
    /// confirmed cleanup and a settled outcome; otherwise the stop is
    /// reported unconfirmed, never clean, and the deadline is not extended.
    pub(crate) async fn shutdown(&self, deadline: Instant) -> ShutdownOutcome {
        self.owned.clock.begin(deadline);
        #[cfg(feature = "test-support")]
        self.owned.loaded.stop_idle_observations();
        self.owned.stopping.store(true, Ordering::Release);
        #[cfg(feature = "test-support")]
        self.owned.shutdown_signal.send_replace(true);
        self.owned.stops.signal_all(StopIntent::EngineShutdown);
        let mut active = self.owned.active.subscribe();
        let drained = matches!(
            tokio::time::timeout_at(deadline.into(), active.wait_for(|n| *n == 0)).await,
            Ok(Ok(_))
        );
        let settled = {
            let report = self.owned.report.lock().unwrap_or_else(|e| e.into_inner());
            report.overflow == 0
                && !report.unreconciled.iter().any(|entry| {
                    matches!(
                        entry,
                        Unreconciled::NotOwned { .. } | Unreconciled::Uncertain { .. }
                    )
                })
        };
        // Unload releases already running are joined within the same
        // deadline (their bounded waits are capped by this clock).
        let released = self.owned.loaded.releases_drained(deadline).await;
        // Idle workers end with the engine; unconfirmed holds stay.
        self.owned.loaded.clear_all_idle();
        if drained
            && released
            && settled
            && !self.owned.loaded.any_unconfirmed()
            && !self.owned.loaded.has_live_trees()
        {
            ShutdownOutcome::Clean
        } else {
            ShutdownOutcome::Unconfirmed
        }
    }
}

/// How the execution side stopped for engine shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownOutcome {
    Clean,
    /// An attempt outlived the deadline, or its cleanup or outcome is
    /// uncertain: holds stay and restart reconciles it.
    Unconfirmed,
}

/// Start the single owner of dispatch turns. Requires a Tokio runtime.
pub(crate) fn start<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
) -> ExecutionHandle {
    start_controller(
        deps,
        Arc::new(LoadedWorkers::default()),
        None,
        #[cfg(feature = "test-support")]
        ExecutionTestHolds::default(),
    )
}

pub(crate) fn start_prepared<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
    loaded: Arc<LoadedWorkers>,
    resources: Arc<ResourceMonitor>,
) -> ExecutionHandle {
    start_controller(
        deps,
        loaded,
        Some(resources),
        #[cfg(feature = "test-support")]
        ExecutionTestHolds::default(),
    )
}

/// Start the controller with host-side `test-support` holds.
#[cfg(feature = "test-support")]
pub(crate) fn start_with_holds<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
    holds: ExecutionTestHolds,
) -> ExecutionHandle {
    start_with_resources(deps, holds, Arc::new(LoadedWorkers::default()), None)
}

/// Start the controller for a host whose attempts may hold accelerators.
/// The attempt source uses `loaded` for eligibility, and `resources` checks
/// post-exit reclamation before releasing reservations.
#[cfg(feature = "test-support")]
pub(crate) fn start_with_resources<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
    holds: ExecutionTestHolds,
    loaded: Arc<LoadedWorkers>,
    resources: Option<Arc<ResourceMonitor>>,
) -> ExecutionHandle {
    start_controller(deps, loaded, resources, holds)
}

fn start_controller<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
    loaded: Arc<LoadedWorkers>,
    resources: Option<Arc<ResourceMonitor>>,
    #[cfg(feature = "test-support")] holds: ExecutionTestHolds,
) -> ExecutionHandle {
    let (wake, wakes) = mpsc::channel(1);
    let worker_load_ceiling = deps.source.worker_load_ceiling();
    let owned = Arc::new(Owned {
        stops: StopRegistry::default(),
        report: Mutex::new(Report::default()),
        blocked: Mutex::new(HashMap::new()),
        preparation_host: deps.source.dispatch_host(),
        loaded,
        resources,
        clock: Arc::default(),
        unresolved: Arc::default(),
        stopping: AtomicBool::new(false),
        active: watch::channel(0).0,
        #[cfg(feature = "test-support")]
        holds,
        #[cfg(feature = "test-support")]
        shutdown_signal: watch::channel(false).0,
    });
    tokio::spawn(own_turns(deps, wakes, Arc::clone(&owned)));
    let handle = ExecutionHandle {
        wake,
        worker_load_ceiling,
        owned,
    };
    handle.wake();
    handle
}

async fn own_turns<S: ControllerStore, A: AttemptSource>(
    deps: ExecutionDependencies<S, A>,
    mut wakes: mpsc::Receiver<()>,
    owned: Arc<Owned>,
) {
    let (stops, report, blocked) = (&owned.stops, &owned.report, &owned.blocked);
    let max_active = deps.limits.max_active.max(1);
    // Each attempt sends exactly once, and at most `max_active` run.
    let (ended, mut endings) = mpsc::channel::<(String, Option<Unreconciled>)>(max_active);
    let mut active = 0usize;
    // Every handle is gone: no new turns, but stay until active attempts end
    // so their stop handles are not dropped (a dropped handle reads as an
    // engine stop the Store never committed).
    let mut closing = false;
    // A bounded re-probe while queued work waits on a device fact.
    // The deadline survives unrelated wakes, so it always fires. The refresh
    // runs off this loop and reports back, so endings, wakes and releases
    // stay responsive while it is parked.
    let mut next_recovery_probe: Option<tokio::time::Instant> = None;
    let (refreshed_tx, mut refreshed) = mpsc::channel::<()>(1);
    let mut refreshing = false;
    // Engine-owned recovery of unresolved holds; it ends with this loop.
    let (released_tx, mut released) = mpsc::unbounded_channel::<UnresolvedHold>();
    let _recovery = owned.resources.as_ref().map(|resources| {
        AbortOnDrop(tokio::spawn(crate::execution::holds::run(
            Arc::clone(&owned.unresolved),
            Arc::clone(resources),
            Arc::clone(&deps.store),
            Arc::clone(&owned.clock),
            released_tx,
        )))
    });
    loop {
        if next_recovery_probe.is_none() && !closing && !refreshing {
            next_recovery_probe =
                recovery_cooldown(&owned).map(|c| tokio::time::Instant::now() + c);
        }
        let recovery_at = next_recovery_probe;
        tokio::select! {
            wake = wakes.recv(), if !closing => {
                if wake.is_none() {
                    closing = true;
                }
            }
            () = async {
                if let Some(at) = recovery_at {
                    tokio::time::sleep_until(at).await;
                }
            }, if recovery_at.is_some() && !closing => {
                next_recovery_probe = None;
                if let Some(resources) = &owned.resources {
                    refreshing = true;
                    let (resources, refresh_owned) = (Arc::clone(resources), Arc::clone(&owned));
                    let done = refreshed_tx.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            biased;
                            _ = refresh_owned.clock.started() => {}
                            _ = resources.refresh() => {}
                        }
                        let _ = done.send(()).await;
                    });
                    continue;
                }
            }
            Some(()) = refreshed.recv() => {
                refreshing = false;
            }
            Some(hold) = released.recv() => {
                // The Store committed the release: clear the projection and
                // offer the device to queued work.
                match &hold.target {
                    HoldTarget::Job(attempt) => owned.loaded.cleaned(&attempt.attempt_id),
                    HoldTarget::Standalone(allocation) => {
                        owned.loaded.finish_unload(&[allocation.as_str().to_owned()]);
                        owned.loaded.cleaned(allocation.as_str());
                    }
                }
                if let (Some(resources), Some(physical_id)) =
                    (&owned.resources, &hold.grant.physical_id)
                {
                    resources.clear_physical_fault(physical_id);
                }
            }
            Some((attempt_id, unsettled)) = endings.recv() => {
                active -= 1;
                stops.remove(&attempt_id);
                if let Some(entry) = unsettled {
                    report.lock().unwrap_or_else(|e| e.into_inner()).push(entry);
                }
                // After the outcome is recorded, so a drained count implies it.
                owned.active.send_replace(active);
            }
        }
        if closing {
            if active == 0 {
                return;
            }
            continue;
        }
        // Shutdown began: attempts finish, nothing new is dispatched.
        if owned.stopping.load(Ordering::Acquire) {
            continue;
        }
        if owned
            .resources
            .as_ref()
            .is_some_and(|resources| resources.initial_probe_pending())
        {
            continue;
        }
        let free = max_active - active;
        let dispatching = free > 0
            && owned.active.send_if_modified(|count| {
                if owned.stopping.load(Ordering::Acquire) {
                    return false;
                }
                // A committed record can be in flight before its stop is registered.
                *count = active + 1;
                true
            });
        let store = Arc::clone(&deps.store);
        let source = Arc::clone(&deps.source);
        let turn_owned = Arc::clone(&owned);
        let turn = tokio::task::spawn_blocking(move || {
            // A failing eligibility check blocks that job; it never unwinds
            // through the turn, which would drop records already committed.
            let eligibility = |candidate: &QueuedCandidate| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    source.queued_eligibility(candidate)
                }))
                .unwrap_or_else(|_| Eligibility::Blocked("eligibility_failed").into())
            };
            // At capacity nothing is dispatched, but blockers stay current.
            let turn = dispatching.then(|| {
                dispatch_turn(
                    &*store,
                    |candidate| {
                        if turn_owned.clock.deadline().is_some() {
                            return Eligibility::Stopping;
                        }
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            source.dispatch_eligibility(candidate, &turn_owned.clock)
                        }))
                        .unwrap_or(Eligibility::Blocked("eligibility_failed"))
                    },
                    free,
                )
            });
            let blockers = turn_owned
                .clock
                .deadline()
                .is_none()
                .then(|| queued_blockers(&*store, eligibility));
            (turn, blockers)
        })
        .await;
        let turn = match turn {
            Ok((turn, scanned)) => {
                match scanned {
                    Some(Ok(scanned)) => {
                        let mut combined: HashMap<_, _> = scanned.into_iter().collect();
                        if let Some(turn) = &turn {
                            for (job, code) in &turn.blocked {
                                merge_dispatch_blocker(
                                    &mut combined,
                                    job,
                                    code,
                                    owned.resources.as_deref(),
                                );
                            }
                        }
                        *blocked.lock().unwrap_or_else(|e| e.into_inner()) = combined;
                    }
                    Some(Err(_)) => blocked
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|_, blocker| matches!(blocker, QueuedBlocker::Eligibility(_))),
                    None => {}
                }
                match turn {
                    Some(turn) => Ok(turn),
                    None => continue,
                }
            }
            Err(error) => Err(error),
        };
        let Ok(turn) = turn else {
            report
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Unreconciled::Turn);
            owned.active.send_replace(active);
            continue;
        };
        if let Some(job) = turn.uncertain {
            report
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Unreconciled::Dispatch(job));
        }
        for record in turn.dispatched {
            // Registered before the attempt task exists, so before launch.
            let Some(stop) = stops.register(&record) else {
                continue;
            };
            // Tracked from dispatch, before any worker can allocate.
            reserve(&owned, &*deps.source, &record);
            active += 1;
            let attempt_id = record.attempt_id.clone();
            let ended = ended.clone();
            let store = Arc::clone(&deps.store);
            let root = Arc::clone(&deps.root);
            let source = Arc::clone(&deps.source);
            let attempt_owned = Arc::clone(&owned);
            let loaded = Arc::clone(&owned.loaded);
            let part_set_validation_budget_ms = deps.limits.part_set_validation_budget_ms;
            tokio::spawn(async move {
                let job_id = record.job_id.clone();
                // A panic inside the attempt is an outcome nobody
                // established: report it, so the slot is never lost, and
                // keep whatever it held as unconfirmed.
                let attempt = run_attempt(
                    store,
                    root,
                    source,
                    record,
                    stop,
                    attempt_owned,
                    part_set_validation_budget_ms,
                );
                let outcome = match tokio::spawn(attempt).await {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        loaded.cleanup_unconfirmed(&attempt_id);
                        PublishOutcome::Uncertain
                    }
                };
                let unsettled = match outcome {
                    PublishOutcome::Published(_) | PublishOutcome::Ended(_) => None,
                    PublishOutcome::NotOwned => Some(Unreconciled::NotOwned {
                        job_id,
                        attempt_id: attempt_id.clone(),
                    }),
                    PublishOutcome::Uncertain => Some(Unreconciled::Uncertain {
                        job_id,
                        attempt_id: attempt_id.clone(),
                    }),
                };
                let _ = ended.send((attempt_id, unsettled)).await;
            });
        }
        owned.active.send_replace(active);
    }
}

/// Stops a background task when its owner returns.
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Re-probe cooldown while queued work waits on a device fact only a probe
/// changes (a release without a launch takes none); `None` if none is due.
fn recovery_cooldown(owned: &Owned) -> Option<Duration> {
    let resources = owned.resources.as_ref()?;
    if owned.stopping.load(Ordering::Acquire) || resources.initial_probe_pending() {
        return None;
    }
    let unhealthy = resources.any_unhealthy();
    let missing_managed_scope =
        owned.preparation_host.is_some() && resources.needs_inventory_observation();
    let blocked = owned.blocked.lock().unwrap_or_else(|e| e.into_inner());
    let usage = owned.loaded.device_usage();
    let waiting =
        blocked.values().any(
            |blocker| match observe_blocker(blocker, Some(resources), &usage) {
                Err("device_unhealthy") => unhealthy,
                Err("insufficient_memory" | "hardware_unknown" | "device_unavailable") => true,
                // Managed admission requires a live physical scope. An absent
                // inventory temporarily hides it even for a verified profile.
                Err("not_prepared") => missing_managed_scope,
                _ => false,
            },
        );
    waiting.then(|| Duration::from_millis(resources.policy().recovery_probe_cooldown_ms))
}

/// Record a committed attempt's accelerator reservation and the device's
/// pre-attempt free memory, the baseline post-exit reclamation returns to.
fn reserve<A: AttemptSource>(owned: &Owned, source: &A, record: &DispatchRecord) {
    let Some(profile) = LoadedProfile::of_resolution(&record.resolved_json) else {
        return;
    };
    let device_id = record
        .allocation
        .as_ref()
        .map(|grant| grant.device_id.clone())
        .or_else(|| source.device_id(record));
    let memory_bytes = record
        .allocation
        .as_ref()
        .and_then(|grant| grant.tracked_bytes)
        .unwrap_or_else(|| source.memory_bytes(record));
    let observed = match (&record.allocation, &owned.resources, &device_id) {
        (Some(grant), _, _) => Some((grant.baseline.map(|(_, free)| free), grant.memory_model)),
        (None, Some(resources), Some(device_id)) => {
            let tracked = owned
                .loaded
                .tracked_by_device()
                .get(device_id)
                .copied()
                .unwrap_or(0);
            match resources.device_state(device_id, tracked) {
                DeviceDispatchState::Available { descriptor, .. } => {
                    Some((descriptor.memory.driver_free_bytes, descriptor.memory_model))
                }
                _ => None,
            }
        }
        _ => None,
    };
    owned.loaded.reserve_active(
        &record.attempt_id,
        profile,
        record.resources.clone(),
        Reservation {
            allocation: record.allocation.clone(),
            device_id,
            memory_bytes,
            baseline_free_bytes: observed.and_then(|(free, _)| free),
            memory_model: observed.map(|(_, model)| model),
        },
    );
}

/// Finalize an attempt that ended without a candidate.
async fn finalize<S: ControllerStore>(
    store: Arc<S>,
    record: &DispatchRecord,
    end: AttemptEnd,
    cleanup: AttemptCleanup,
) -> PublishOutcome {
    let finalization = AttemptFinalization {
        attempt: AttemptRef::from(record),
        end,
        cleanup,
        validation_findings: crate::domain::adapter_platform::ValidationFindings::default(),
    };
    match tokio::task::spawn_blocking(move || store.finalize(finalization)).await {
        Ok(Ok(receipt)) => PublishOutcome::Ended(receipt),
        // Already terminal with another outcome, or not this attempt.
        Ok(Err(CoreError::Conflict)) => PublishOutcome::NotOwned,
        _ => PublishOutcome::Uncertain,
    }
}

/// Persist the latest coalesced observation until supervision ends.
/// Observations are progress only; a refused write changes no outcome. The
/// first `executing` phase (load acknowledged) records the worker as loaded.
async fn persist_observations<S: ControllerStore>(
    store: Arc<S>,
    record: DispatchRecord,
    loaded: Arc<LoadedWorkers>,
    mut updates: watch::Receiver<Option<ObservationUpdate>>,
) {
    let attempt = AttemptRef::from(&record);
    while updates.changed().await.is_ok() {
        let Some(update) = updates.borrow_and_update().clone() else {
            continue;
        };
        if update.phase == AttemptPhase::Executing
            && let Some(profile) = LoadedProfile::of_resolution(&record.resolved_json)
        {
            loaded.loaded(&record.attempt_id, profile, record.resources.clone());
        }
        let store = Arc::clone(&store);
        let observation = AttemptObservation {
            attempt: attempt.clone(),
            update,
        };
        let _ = tokio::task::spawn_blocking(move || store.observe(observation)).await;
    }
}

fn valid_attempt_inputs(
    inputs: &[VerifiedAttemptInput],
    worker: &[ExecuteInput],
    mode: PublicationLimitsMode,
) -> bool {
    let limit = attempt_inputs_max(mode);
    (1..=limit).contains(&inputs.len())
        && inputs.len() == worker.len()
        && inputs.iter().zip(worker).all(|(input, sent)| {
            input.role == sent.role
                && input.identity.sha256.as_str() == sent.sha256
                && input.identity.byte_length == sent.byte_length
        })
}

/// One committed attempt from preparation to exactly one routing step.
async fn run_attempt<S: ControllerStore, A: AttemptSource>(
    store: Arc<S>,
    root: Arc<OwnedRoot>,
    source: Arc<A>,
    record: DispatchRecord,
    stop: watch::Receiver<StopIntent>,
    owned: Arc<Owned>,
    part_set_validation_budget_ms: u32,
) -> PublishOutcome {
    let loaded = Arc::clone(&owned.loaded);
    // The stop handle is registered, so any cancellation committed from here
    // on is delivered to it. One committed before registration (between the
    // dispatch commit and now) is read here instead: nothing is launched.
    let reader = Arc::clone(&store);
    let attempt = AttemptRef::from(&record);
    let committed = tokio::task::spawn_blocking(move || reader.stop_intent(attempt)).await;
    match committed {
        Ok(Ok(StopIntent::Continue)) => {}
        Ok(Ok(intent)) => {
            let cleanup = AttemptCleanup::NeverLaunched(NeverLaunched::new(&record.attempt_id));
            loaded.cleaned(&record.attempt_id);
            return finalize(store, &record, AttemptEnd::Stopped(intent), cleanup).await;
        }
        // Ownership cannot be established: never launch on a guess.
        _ => {
            let cleanup = AttemptCleanup::NeverLaunched(NeverLaunched::new(&record.attempt_id));
            loaded.cleaned(&record.attempt_id);
            return finalize(store, &record, AttemptEnd::LaunchFailed, cleanup).await;
        }
    }
    let prepare_record = record.clone();
    let prepared = tokio::task::spawn_blocking(move || source.prepare_bound(&prepare_record)).await;
    let Ok(Ok((prepared, binding))) = prepared else {
        let cleanup = AttemptCleanup::NeverLaunched(NeverLaunched::new(&record.attempt_id));
        // No process existed: the dispatch-time reservation held nothing.
        loaded.cleaned(&record.attempt_id);
        let end = if record.timing.expired() {
            AttemptEnd::DeadlineExceeded
        } else {
            AttemptEnd::LaunchFailed
        };
        return finalize(store, &record, end, cleanup).await;
    };
    let PreparedAttempt {
        plan,
        launcher,
        staging,
        inputs,
        part_set,
    } = prepared;
    let mode = if part_set.is_some() {
        PublicationLimitsMode::PartSet10
    } else {
        PublicationLimitsMode::Rp01
    };
    if binding.policy() != mode
        || plan.publication_mode != mode
        || !valid_attempt_inputs(&inputs, &plan.inputs, mode)
    {
        loaded.cleaned(&record.attempt_id);
        return finalize(
            store,
            &record,
            AttemptEnd::LaunchFailed,
            AttemptCleanup::NeverLaunched(NeverLaunched::new(&record.attempt_id)),
        )
        .await;
    }
    let (observed, updates) = watch::channel(None);
    let persisting = tokio::spawn(persist_observations(
        Arc::clone(&store),
        record.clone(),
        Arc::clone(&loaded),
        updates,
    ));
    #[cfg(feature = "test-support")]
    let evidence = plan.evidence.clone();
    let mut occupied = None;
    let run = ManagedPython.launch(LaunchRequest {
        record: &record,
        plan,
        launcher,
        ledger: Arc::clone(&store),
        stop,
        observations: &observed,
        supervision: Supervision {
            shutdown: &owned.clock,
            occupied: owned
                .resources
                .as_ref()
                .map(|resources| (resources, &mut occupied)),
        },
    });
    let exit = ManagedPython.monitor(run).await;
    // The last observation lands before the outcome is written.
    drop(observed);
    let _ = persisting.await;
    // Reservations release only after post-exit reclamation. A declared
    // accelerator failure marks its device before the outcome is written.
    // A hold whose native cleanup is established but whose memory has not
    // converged goes to engine-owned recovery once its outcome is recorded.
    let mut unresolved = None;
    let exit = match (&owned.resources, loaded.reservation(&record.attempt_id)) {
        (Some(resources), Some(reservation)) => {
            if let (Some(grant), Some(sample)) = (&reservation.allocation, occupied.clone()) {
                let store = Arc::clone(&store);
                let id = grant.allocation_id.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || store.seal_occupied(id, sample)).await,
                    Ok(Ok(()))
                ) {
                    occupied = None;
                }
            }
            let (exit, established) = ManagedPython
                .health(
                    Reclamation {
                        resources,
                        reservation: &reservation,
                        occupied: occupied.as_ref(),
                        clock: &owned.clock,
                        timing: &record.timing,
                    },
                    exit,
                )
                .await;
            if let (
                Some(evidence),
                Some(grant),
                AttemptExit::Ended {
                    cleanup: AttemptCleanup::Fault(reason),
                    ..
                },
            ) = (established, reservation.allocation, &exit)
            {
                unresolved = Some(UnresolvedHold {
                    target: HoldTarget::Job(AttemptRef::from(&record)),
                    evidence,
                    grant,
                    occupied_free: occupied.as_ref().and_then(|sample| match sample.memory {
                        crate::domain::resources::SampledMemory::Discrete {
                            free_bytes, ..
                        } => Some(free_bytes),
                        _ => None,
                    }),
                    reason: Some((*reason).to_owned()),
                    profile: None,
                });
            }
            exit
        }
        _ => exit,
    };
    let held_idle =
        matches!(exit, AttemptExit::Candidate { .. }) && loaded.hold_idle(&record.attempt_id);
    match ManagedPython.cleanup(&exit) {
        CleanupConfirmation::Confirmed(evidence) => {
            debug_assert!(evidence.confirmed_at() <= Instant::now());
            if !held_idle {
                loaded.cleaned(&record.attempt_id);
            }
        }
        CleanupConfirmation::NeverLaunched(proof) => {
            debug_assert!(proof.covers(&record.attempt_id));
            loaded.cleaned(&record.attempt_id);
        }
        CleanupConfirmation::Fault(reason) => {
            debug_assert!(!reason.is_empty());
            loaded.cleanup_unconfirmed(&record.attempt_id);
        }
    }
    match exit {
        AttemptExit::Candidate {
            report, cleanup, ..
        } => {
            let attempt_id = record.attempt_id.clone();
            let request = PublishRequest {
                dispatch: record,
                report,
                cleanup,
                staging,
                inputs,
                part_set,
                part_set_validation_budget_ms,
                #[cfg(feature = "test-support")]
                evidence,
            };
            let publication = crate::publication::service::PinnedPublication { request, binding };
            let outcome = publish(store, root, publication).await;
            if held_idle && !matches!(outcome, PublishOutcome::Published(_)) {
                loaded.cleaned(&attempt_id);
            }
            outcome
        }
        AttemptExit::Ended { end, cleanup, .. } => {
            let outcome = finalize(store, &record, end, cleanup).await;
            // Only a recorded fault is recovered here; anything uncertain is
            // left to restart reconciliation.
            if let (PublishOutcome::Ended(_), Some(hold)) = (&outcome, unresolved) {
                owned.unresolved.register(hold);
            }
            outcome
        }
    }
}

#[cfg(test)]
#[path = "controller_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "inventory_recovery_regressions.rs"]
mod inventory_recovery_regressions;
