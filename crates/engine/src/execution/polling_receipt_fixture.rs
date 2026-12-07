//! Test-support receipt and worker gates for the FEAT-06a S-17 native
//! witness driver (`execution_test_host --native-witness-gates`).
//!
//! The receipt gate holds the HTTP reply of a successful `POST /v1/jobs`
//! after the durable commit until the driver writes
//! [`RECEIPT_GATE`] into the owner-checked engine data root. The worker gate
//! holds every attempt before its private files are prepared, so no worker
//! process starts, until the driver writes [`WORKER_GATE`]. Both gates are
//! released for good once their file exists, and every wait gives up at a
//! finite deadline so a vanished driver never wedges the host. Nothing here
//! changes a job row, a reply body or the controller's ordering.
use super::controller::{AttemptSource, PreparedAttempt};
use super::scheduler::Eligibility;
use super::shutdown::ShutdownClock;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Release file for the held submission reply, relative to the data root.
pub(crate) const RECEIPT_GATE: &str = "native-witness-receipt.release";
const RECEIPT_HELD: &str = "native-witness-receipt.held";
/// Release file for held attempts, relative to the data root.
pub(crate) const WORKER_GATE: &str = "native-witness-worker.release";
/// Bound on each wait; the driver's protected steps are far shorter.
const GATE_DEADLINE: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Whether `name` exists in `root`, waiting up to [`GATE_DEADLINE`].
fn wait_released(root: &OwnedRoot, name: &str) {
    let Ok(path) = RelativePath::parse(name) else {
        return;
    };
    let deadline = Instant::now() + GATE_DEADLINE;
    while root.file_metadata(&path).is_err() && Instant::now() < deadline {
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// The held submission reply.
pub(crate) struct ReceiptGate {
    root: Arc<OwnedRoot>,
}

impl ReceiptGate {
    pub(crate) fn new(root: Arc<OwnedRoot>) -> Self {
        Self { root }
    }

    /// Wait, off the async executor, until the receipt gate is released.
    pub(crate) async fn wait(&self) {
        let root = Arc::clone(&self.root);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(marker) = RelativePath::parse(RECEIPT_HELD)
                && root.write_atomic(&marker, b"held\n").is_ok()
            {
                wait_released(&root, RECEIPT_GATE);
            }
        })
        .await;
    }
}

/// An attempt source whose attempts wait for the worker gate before
/// preparing; without a gate it only delegates.
pub(crate) struct WorkerGated<A> {
    inner: A,
    gate: Option<Arc<OwnedRoot>>,
}

impl<A> WorkerGated<A> {
    pub(crate) fn new(inner: A, gate: Option<Arc<OwnedRoot>>) -> Self {
        Self { inner, gate }
    }
}

impl<A: AttemptSource> AttemptSource for WorkerGated<A> {
    type Launcher = A::Launcher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        self.inner.eligibility(candidate)
    }

    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        clock: &ShutdownClock,
    ) -> Eligibility {
        self.inner.dispatch_eligibility(candidate, clock)
    }

    /// Runs on a blocking thread (the controller's `spawn_blocking`).
    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        if let Some(root) = &self.gate {
            wait_released(root, WORKER_GATE);
        }
        self.inner.prepare(record)
    }

    fn device_id(&self, record: &DispatchRecord) -> Option<String> {
        self.inner.device_id(record)
    }

    fn memory_bytes(&self, record: &DispatchRecord) -> u64 {
        self.inner.memory_bytes(record)
    }
}
