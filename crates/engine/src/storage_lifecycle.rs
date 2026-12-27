//! Engine-owned two-phase deletion service and bounded recovery drain for
//! `results.delete` and `storage.inputs.delete`.
//!
//! Phase 1 commits the `core_operations` row (`queued`/`accepted`) and marks
//! the target durably `deleting` inside the single SQLite `Store` actor before
//! returning a receipt. Phase 2 first takes an exclusive durable claim through
//! the Store actor — the same claim path for the live request worker and for
//! recovery — then durably removes only the committed external files outside
//! the Store actor using `OwnedRoot` (which confirms durable absence for a missing leaf).
//! Confirming removal, releasing the byte charge, settling the applicable live
//! operation receipt and dropping the claim happen in one Store transaction.
//!
//! The engine owns accepted work until the Store acknowledges settlement or a
//! durable handoff. A full Store queue is retried with bounded per-attempt
//! backoff while the claim stays held; a filesystem failure settles the
//! terminal `failed` receipt and releases the claim in one token-checked
//! transaction, so recovery can never observe a released claim without the
//! failed receipt (or rewrite it later).
//!
//! Unfinished `deleting` targets left by a crash or restart are drained in
//! bounded turns by [`StorageLifecycleService::run_recovery`] without
//! resurrecting deleted data or altering `interrupted`/`failed` operation
//! receipts. On shutdown the service closes new delete admission and recovery
//! claims, while the live owner of already-accepted work may still take its
//! single-target claim until the shared deadline; it drains active live and
//! recovery work before that deadline and keeps the authority lease alive
//! until no writer can still change the data root.

use crate::CoreError;
use crate::credentials::AuthContext;
use crate::store::Store;
use crate::store::storage_delete::{
    InputDeleteClaim, MAX_RECOVERY_CLAIM_BATCH, ResultDeleteClaim, StorageDeleteError,
};
use dissect3d_api::{IdempotencyKey, InputId, StorageDeleteOperationReceipt, StorageDeleteTarget};
use dissect3d_platform::{OwnedRoot, PlatformError, RelativePath};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore, oneshot};

const MAX_LIVE_DELETIONS: usize = 8;
const RECOVERY_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Bounded per-attempt backoff for a transient Store rejection. The owner keeps
/// its durable claim across attempts; only the wait between attempts is bounded.
const RETRY_INITIAL_DELAY: Duration = Duration::from_millis(20);
const RETRY_MAX_DELAY: Duration = Duration::from_millis(250);
const RETRY_SLEEP_STEP: Duration = Duration::from_millis(10);

/// Shared lifecycle state: active live/recovery work, and the shutdown gate.
///
/// `active` counts workers that may still touch the data root or settle a
/// claim. The shutdown coordinator waits for it to reach zero before it may
/// report clean quiescence. `shutdown` and `deadline` are set as soon as the
/// shared shutdown begins, so new claims stop before connection draining.
#[derive(Default)]
struct Activity {
    active: AtomicUsize,
    shutdown: AtomicBool,
    deadline: Mutex<Option<Instant>>,
    idle: Notify,
}

impl Activity {
    fn enter(self: &Arc<Self>) -> WorkGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        WorkGuard {
            activity: Arc::clone(self),
        }
    }

    fn begin_shutdown(&self, deadline: Instant) {
        if let Ok(mut guard) = self.deadline.lock() {
            match *guard {
                Some(existing) if existing <= deadline => {}
                _ => *guard = Some(deadline),
            }
        }
        self.shutdown.store(true, Ordering::Release);
        self.idle.notify_waiters();
    }

    fn shutdown_started(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn shutdown_deadline_passed(&self) -> bool {
        if !self.shutdown.load(Ordering::Acquire) {
            return false;
        }
        self.deadline
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    async fn wait_quiescent(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// Counts one active live worker or recovery turn until it is dropped.
struct WorkGuard {
    activity: Arc<Activity>,
}

impl Drop for WorkGuard {
    fn drop(&mut self) {
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub(crate) struct StorageLifecycleService {
    store: Arc<Store>,
    root: Arc<OwnedRoot>,
    result_cursor: Arc<Mutex<Option<String>>>,
    input_cursor: Arc<Mutex<Option<String>>>,
    activity: Arc<Activity>,
    live_slots: Arc<Semaphore>,
}

impl StorageLifecycleService {
    pub(crate) fn new(store: Arc<Store>, root: Arc<OwnedRoot>) -> Self {
        Self {
            store,
            root,
            result_cursor: Arc::new(Mutex::new(None)),
            input_cursor: Arc::new(Mutex::new(None)),
            activity: Arc::new(Activity::default()),
            live_slots: Arc::new(Semaphore::new(MAX_LIVE_DELETIONS)),
        }
    }

    /// Close storage-deletion admission for this service and share the
    /// coordinator's existing monotonic shutdown deadline. Subsequent recovery
    /// turns claim no new work; in-flight work drains under the same deadline.
    pub(crate) fn begin_shutdown(&self, deadline: Instant) {
        self.activity.begin_shutdown(deadline);
    }

    /// Wait until no live or recovery worker that could still mutate the data
    /// root or settle a claim remains. Callers keep the authority lease (an
    /// `Arc<Store>`) alive across this wait.
    pub(crate) async fn wait_quiescent(&self) {
        self.activity.wait_quiescent().await;
    }

    pub(crate) async fn submit_delete(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        target: StorageDeleteTarget,
    ) -> Result<StorageDeleteOperationReceipt, StorageDeleteError> {
        // The Store resolves bindings even when all native removal slots are
        // occupied. Only a fresh intent that needs Phase 2 requires a slot.
        let slot = self.live_slots.clone().try_acquire_owned().ok();
        let (reply, receipt) = oneshot::channel();
        let service = self.clone();
        let guard = self.activity.enter();
        // The engine owns the worker across the commit. Cancelling the HTTP
        // future drops only the receipt receiver.
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let accepted =
                service
                    .store
                    .begin_storage_delete(auth, key, target.clone(), slot.is_some());
            match accepted {
                Ok(accepted) => {
                    let _ = reply.send(Ok(accepted.receipt));
                    if accepted.execute_phase2 {
                        service.execute_delete(target);
                    }
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                }
            }
        });
        receipt
            .await
            .map_err(|_| StorageDeleteError::StoreUnavailable)?
    }

    fn execute_delete(&self, target: StorageDeleteTarget) {
        match target {
            StorageDeleteTarget::Result { result_id } => self.run_result_delete(result_id),
            StorageDeleteTarget::Input { input_id } => {
                // Store acceptance establishes that the input ID is valid.
                if let Ok(input_id) = InputId::parse(input_id) {
                    self.run_input_delete(input_id);
                }
            }
        }
    }

    fn run_result_delete(&self, result_id: String) {
        if let Ok(Some(claim)) =
            self.retry_store(|| self.store.claim_deleting_result(result_id.clone()))
            && !self.activity.shutdown_deadline_passed()
        {
            self.remove_result(&claim);
        }
    }

    fn run_input_delete(&self, input_id: InputId) {
        if let Ok(Some(claim)) =
            self.retry_store(|| self.store.claim_deleting_input(input_id.clone()))
            && !self.activity.shutdown_deadline_passed()
        {
            self.remove_input(&claim);
        }
    }

    fn remove_result(&self, claim: &ResultDeleteClaim) -> bool {
        match remove_result_objects(&self.root, &claim.objects) {
            Ok(()) => self.confirm_removal(RemovalKind::Result, || {
                self.store.confirm_deleting_result_removed(claim)
            }),
            Err(code) => {
                let _ = self.retry_store(|| {
                    #[cfg(all(test, feature = "test-support"))]
                    test_support::for_root(self.root.path())
                        .before_failure_settlement(RemovalKind::Result);
                    self.store.fail_result_delete_claim(claim, code)
                });
                false
            }
        }
    }

    fn remove_input(&self, claim: &InputDeleteClaim) -> bool {
        match remove_input_object(&self.root, &claim.input_id) {
            Ok(()) => self.confirm_removal(RemovalKind::Input, || {
                self.store.confirm_deleting_input_removed(claim)
            }),
            Err(code) => {
                let _ = self.retry_store(|| {
                    #[cfg(all(test, feature = "test-support"))]
                    test_support::for_root(self.root.path())
                        .before_failure_settlement(RemovalKind::Input);
                    self.store.fail_input_delete_claim(claim, code)
                });
                false
            }
        }
    }

    fn confirm_removal(
        &self,
        _kind: RemovalKind,
        mut confirm: impl FnMut() -> Result<(), CoreError>,
    ) -> bool {
        self.retry_store(|| {
            let result = confirm();
            #[cfg(all(test, feature = "test-support"))]
            if result == Err(CoreError::Busy) {
                test_support::for_root(self.root.path()).record_confirmation_rejection(_kind);
            }
            result
        })
        .is_ok()
    }

    /// Retry temporary Store pressure during normal service and within the
    /// shared drain budget. The first settlement attempt can record a native
    /// operation that just quiesced. If the Store still cannot settle after
    /// expiry, leave its claim intact so only startup reconciliation can take it.
    fn retry_store<T>(
        &self,
        mut operation: impl FnMut() -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut delay = RETRY_INITIAL_DELAY;
        loop {
            let error = match operation() {
                Err(error @ (CoreError::Busy | CoreError::StoreUnavailable)) => error,
                result => return result,
            };
            let until = Instant::now() + delay;
            loop {
                if self.activity.shutdown_deadline_passed() || self.store.actor_finished() {
                    return Err(error);
                }
                let remaining = until.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                std::thread::sleep(remaining.min(RETRY_SLEEP_STEP));
            }
            delay = delay.saturating_mul(2).min(RETRY_MAX_DELAY);
        }
    }

    /// Execute one bounded recovery turn draining any unclaimed `deleting`
    /// results and explicit `deleting` inputs (including accepted intents
    /// whose request went away before Phase 2 started). Claims are acquired
    /// inside the Store transaction, so a target owned by a live worker is
    /// never selected here. Once shutdown starts no new claim is admitted.
    pub(crate) fn drain_recovery_turn(&self) -> Result<bool, CoreError> {
        let _guard = self.activity.enter();
        if self.activity.shutdown_started() {
            return Ok(false);
        }
        let mut progressed = false;
        let result_after = self.result_cursor.lock().ok().and_then(|g| g.clone());
        let result_claims = self.store.claim_deleting_results(result_after)?;
        let next_result_cursor = if (result_claims.len() as i64) < MAX_RECOVERY_CLAIM_BATCH {
            None
        } else {
            result_claims.last().map(|c| c.result_id.clone())
        };
        if let Ok(mut guard) = self.result_cursor.lock() {
            *guard = next_result_cursor;
        }
        for claim in &result_claims {
            if self.activity.shutdown_started() {
                break;
            }
            progressed |= self.remove_result(claim);
        }

        if self.activity.shutdown_started() {
            return Ok(progressed);
        }
        let input_after = self.input_cursor.lock().ok().and_then(|g| g.clone());
        let input_claims = self.store.claim_deleting_inputs(input_after)?;
        let next_input_cursor = if (input_claims.len() as i64) < MAX_RECOVERY_CLAIM_BATCH {
            None
        } else {
            input_claims.last().map(|c| c.input_id.as_str().to_owned())
        };
        if let Ok(mut guard) = self.input_cursor.lock() {
            *guard = next_input_cursor;
        }
        for claim in &input_claims {
            if self.activity.shutdown_started() {
                break;
            }
            progressed |= self.remove_input(claim);
        }
        Ok(progressed)
    }

    /// Background recovery loop: drains interrupted `deleting` targets on
    /// startup and periodically until shutdown is signaled. An in-flight turn
    /// is always awaited: the blocking native removal cannot be cancelled, and
    /// the authority lease must stay held until it is quiescent.
    pub(crate) async fn run_recovery(self: Arc<Self>, mut shutdown: oneshot::Receiver<Instant>) {
        let mut last_failure = None;
        loop {
            if self.activity.shutdown_started() {
                break;
            }
            let service = self.clone();
            let mut turn = tokio::task::spawn_blocking(move || service.drain_recovery_turn());
            let outcome = tokio::select! {
                biased;
                deadline = &mut shutdown => {
                    self.activity
                        .begin_shutdown(deadline.unwrap_or_else(|_| Instant::now()));
                    let _ = (&mut turn).await;
                    break;
                }
                result = &mut turn => result,
            };
            let failure = match outcome {
                Ok(Ok(_)) => None,
                Ok(Err(CoreError::Busy)) => Some("busy"),
                Ok(Err(_)) => Some("store_unavailable"),
                Err(_) => Some("recovery_task_failed"),
            };
            if let Some(code) = failure.filter(|_| failure != last_failure) {
                let root = self.root.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::diagnostics::record_storage_recovery_failure(&root, code);
                })
                .await;
            }
            last_failure = failure;
            if self.activity.shutdown_started() {
                break;
            }
            tokio::select! {
                biased;
                deadline = &mut shutdown => {
                    self.activity
                        .begin_shutdown(deadline.unwrap_or_else(|_| Instant::now()));
                    break;
                }
                _ = tokio::time::sleep(RECOVERY_POLL_INTERVAL) => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemovalKind {
    Result,
    Input,
}

#[cfg(feature = "test-support")]
fn before_native_removal(_root: &OwnedRoot, kind: RemovalKind) {
    #[cfg(test)]
    test_support::for_root(_root.path()).before_removal(kind);
    test_removal_barrier::before_removal(kind);
}

#[cfg(not(feature = "test-support"))]
fn before_native_removal(_root: &OwnedRoot, _kind: RemovalKind) {}

/// Remove only the committed object paths of a result. Uncommitted
/// `results/staging/*` entries are not this deletion's property.
fn remove_result_objects(root: &OwnedRoot, objects: &[String]) -> Result<(), &'static str> {
    if objects.is_empty()
        || objects.iter().any(|name| {
            !crate::store::results::generated_name(name, "pub_")
                && !crate::store::results::generated_name(name, "art_")
        })
    {
        return Err("storage_integrity_fault");
    }
    for name in objects {
        let rel = RelativePath::parse(format!("results/objects/{name}"))
            .map_err(|_| "storage_integrity_fault")?;
        before_native_removal(root, RemovalKind::Result);
        match root.remove_durable(&rel) {
            Ok(()) => {}
            Err(PlatformError::InvalidPath | PlatformError::UnsafeRoot) => {
                return Err("storage_integrity_fault");
            }
            Err(_) => return Err("storage_unavailable"),
        }
    }
    Ok(())
}

/// Remove only the committed captured-input file. `inputs/staging/*.part`
/// entries belong to upload/publication recovery, not explicit deletion.
fn remove_input_object(root: &OwnedRoot, input_id: &InputId) -> Result<(), &'static str> {
    let published = RelativePath::parse(format!("inputs/data/{}.bin", input_id.as_str()))
        .map_err(|_| "storage_integrity_fault")?;
    before_native_removal(root, RemovalKind::Input);
    match root.remove_durable(&published) {
        Ok(()) => Ok(()),
        Err(PlatformError::InvalidPath | PlatformError::UnsafeRoot) => {
            Err("storage_integrity_fault")
        }
        Err(_) => Err("storage_unavailable"),
    }
}

/// Cross-process deterministic removal barrier for explicit test-support
/// builds. The driver writes `hold` in an absolute barrier directory named by
/// the environment; the engine writes `entered` before waiting for `release`.
#[cfg(feature = "test-support")]
mod test_removal_barrier {
    use super::RemovalKind;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    const BARRIER_DIR_ENV: &str = "DISSECT3D_TEST_STORAGE_REMOVAL_BARRIER";
    const WAIT: Duration = Duration::from_secs(120);
    const POLL: Duration = Duration::from_millis(10);

    pub(super) fn before_removal(kind: RemovalKind) {
        let Some(dir) = std::env::var_os(BARRIER_DIR_ENV)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        else {
            return;
        };
        if !dir.join("hold").is_file() || dir.join("release").is_file() {
            return;
        }
        let label = match kind {
            RemovalKind::Result => "result",
            RemovalKind::Input => "input",
        };
        let _ = std::fs::write(dir.join("entered"), label);
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline && !dir.join("release").is_file() {
            std::thread::sleep(POLL);
        }
    }
}

/// Per-root deterministic fault latches for lib unit tests only. Never
/// compiled into a product host or an integration-test build.
#[cfg(all(test, feature = "test-support"))]
pub(crate) mod test_support {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::{OnceLock, Weak};

    struct RemovalPause {
        kind: Option<RemovalKind>,
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    struct SettlementPause {
        kind: Option<RemovalKind>,
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    fn kind_index(kind: RemovalKind) -> usize {
        match kind {
            RemovalKind::Result => 0,
            RemovalKind::Input => 1,
        }
    }

    #[derive(Default)]
    pub(crate) struct Hooks {
        removals: Mutex<VecDeque<RemovalPause>>,
        settlements: Mutex<VecDeque<SettlementPause>>,
        removal_attempts: [AtomicUsize; 2],
        confirmation_rejections: [AtomicUsize; 2],
        settlement_attempts: [AtomicUsize; 2],
    }

    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    impl Hooks {
        /// Pause the next native removal (optionally only one target kind)
        /// before `remove_durable` touches the data root. Returns `(entered,
        /// release)` channels for the test driver.
        #[allow(clippy::type_complexity)]
        pub(crate) fn pause_next_removal(
            &self,
            kind: Option<RemovalKind>,
        ) -> (
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::SyncSender<()>,
        ) {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
            lock(&self.removals).push_back(RemovalPause {
                kind,
                entered: entered_tx,
                release: release_rx,
            });
            (entered_rx, release_tx)
        }

        /// Pause the next failed-removal settlement attempt (optionally only
        /// one target kind) before it sends its Store command.
        #[cfg(unix)]
        #[allow(clippy::type_complexity)]
        pub(crate) fn pause_next_failure_settlement(
            &self,
            kind: Option<RemovalKind>,
        ) -> (
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::SyncSender<()>,
        ) {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
            lock(&self.settlements).push_back(SettlementPause {
                kind,
                entered: entered_tx,
                release: release_rx,
            });
            (entered_rx, release_tx)
        }

        #[cfg(unix)]
        pub(crate) fn removal_attempts(&self, kind: RemovalKind) -> usize {
            self.removal_attempts[kind_index(kind)].load(AtomicOrdering::Acquire)
        }

        #[cfg(unix)]
        pub(crate) fn settlement_attempts(&self, kind: RemovalKind) -> usize {
            self.settlement_attempts[kind_index(kind)].load(AtomicOrdering::Acquire)
        }

        pub(crate) fn confirmation_rejections(&self, kind: RemovalKind) -> usize {
            self.confirmation_rejections[kind_index(kind)].load(AtomicOrdering::Acquire)
        }

        pub(super) fn record_confirmation_rejection(&self, kind: RemovalKind) {
            self.confirmation_rejections[kind_index(kind)].fetch_add(1, AtomicOrdering::AcqRel);
        }

        pub(crate) fn before_removal(&self, kind: RemovalKind) {
            self.removal_attempts[kind_index(kind)].fetch_add(1, AtomicOrdering::AcqRel);
            let pause = {
                let mut queue = lock(&self.removals);
                let index = queue
                    .iter()
                    .position(|pause| pause.kind.is_none() || pause.kind == Some(kind));
                index.and_then(|index| queue.remove(index))
            };
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                let _ = pause.release.recv_timeout(Duration::from_secs(120));
            }
        }

        pub(crate) fn before_failure_settlement(&self, kind: RemovalKind) {
            self.settlement_attempts[kind_index(kind)].fetch_add(1, AtomicOrdering::AcqRel);
            let pause = {
                let mut queue = lock(&self.settlements);
                let index = queue
                    .iter()
                    .position(|pause| pause.kind.is_none() || pause.kind == Some(kind));
                index.and_then(|index| queue.remove(index))
            };
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                let _ = pause.release.recv_timeout(Duration::from_secs(120));
            }
        }
    }

    static ROOTS: OnceLock<Mutex<BTreeMap<PathBuf, Weak<Hooks>>>> = OnceLock::new();

    pub(crate) fn register(path: &Path, hooks: &Arc<Hooks>) {
        let mut roots = lock(ROOTS.get_or_init(Default::default));
        roots.retain(|_, hooks| hooks.strong_count() != 0);
        roots.insert(path.to_owned(), Arc::downgrade(hooks));
    }

    pub(crate) fn for_root(path: &Path) -> Arc<Hooks> {
        lock(ROOTS.get_or_init(Default::default))
            .get(path)
            .and_then(Weak::upgrade)
            .unwrap_or_default()
    }
}

#[cfg(test)]
#[path = "storage_lifecycle_tests.rs"]
mod tests;

#[cfg(all(test, feature = "test-support"))]
#[path = "storage_lifecycle_recovery_tests.rs"]
mod recovery_tests;
