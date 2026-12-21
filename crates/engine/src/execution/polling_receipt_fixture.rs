//! Test-support receipt and worker gates for the native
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
use super::controller::{AttemptSource, BoundAttempt, PreparedAttempt};
use super::scheduler::Eligibility;
use super::shutdown::ShutdownClock;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Release file for the held submission reply, relative to the data root.
pub(crate) const RECEIPT_GATE: &str = "native-witness-receipt.release";
const RECEIPT_HELD: &str = "native-witness-receipt.held";
const MUTATION_TRACE: &str = "native-witness-mutations.json";
const MUTATION_LIMIT: usize = 32;
const MUTATION_PATH_LIMIT: usize = 256;

#[derive(serde::Serialize)]
struct Mutation {
    method: String,
    path: String,
}
/// Release file for held attempts, relative to the data root.
pub(crate) const WORKER_GATE: &str = "native-witness-worker.release";
/// Bound on each wait; the driver's protected steps are far shorter.
const GATE_DEADLINE: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Whether `name` exists in `root`, waiting up to [`GATE_DEADLINE`].
fn wait_released(root: &OwnedRoot, name: &str) -> bool {
    let Ok(path) = RelativePath::parse(name) else {
        return false;
    };
    let deadline = Instant::now() + GATE_DEADLINE;
    while Instant::now() < deadline {
        if root.file_metadata(&path).is_ok() {
            return true;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    false
}

/// The held submission reply.
pub(crate) struct ReceiptGate {
    root: Arc<OwnedRoot>,
    mutations: Mutex<Vec<Mutation>>,
}

impl ReceiptGate {
    pub(crate) fn new(root: Arc<OwnedRoot>) -> Self {
        Self {
            root,
            mutations: Mutex::default(),
        }
    }

    /// Publish admitted mutations before routing them, so CLI exit is a trace fence.
    /// Paths are bounded and omit query strings, headers and bodies.
    pub(crate) async fn trace_mutation(self: Arc<Self>, method: &str, path: &str) -> bool {
        let mutation = Mutation {
            method: if method == "POST" { "POST" } else { "OTHER" }.to_owned(),
            path: if path.len() <= MUTATION_PATH_LIMIT {
                path
            } else {
                "<overlong path>"
            }
            .to_owned(),
        };
        tokio::task::spawn_blocking(move || {
            let Some(mut mutations) = self.mutations.lock().ok() else {
                return false;
            };
            if mutations.len() >= MUTATION_LIMIT {
                // The request cannot run if evidence could not be recorded.
                return false;
            }
            mutations.push(mutation);
            let Ok(name) = RelativePath::parse(MUTATION_TRACE) else {
                return false;
            };
            serde_json::to_vec(&*mutations)
                .is_ok_and(|body| self.root.write_atomic(&name, &body).is_ok())
        })
        .await
        .unwrap_or(false)
    }

    /// Wait, off the async executor, until the receipt gate is released.
    pub(crate) async fn wait(&self) {
        let root = Arc::clone(&self.root);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(marker) = RelativePath::parse(RECEIPT_HELD)
                && root.write_atomic(&marker, b"held\n").is_ok()
            {
                let _ = wait_released(&root, RECEIPT_GATE);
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

    fn dispatch_host(&self) -> Option<crate::preparation::HostSource> {
        self.inner.dispatch_host()
    }

    fn queued_eligibility(
        &self,
        candidate: &QueuedCandidate,
    ) -> crate::execution::scheduler::QueueEligibility {
        self.inner.queued_eligibility(candidate)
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
        self.prepare_bound(record).map(|(prepared, _)| prepared)
    }

    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        if let Some(root) = &self.gate
            && !wait_released(root, WORKER_GATE)
        {
            return Err(());
        }
        self.inner.prepare_bound(record)
    }

    fn device_id(&self, record: &DispatchRecord) -> Option<String> {
        self.inner.device_id(record)
    }

    fn memory_bytes(&self, record: &DispatchRecord) -> u64 {
        self.inner.memory_bytes(record)
    }
}
