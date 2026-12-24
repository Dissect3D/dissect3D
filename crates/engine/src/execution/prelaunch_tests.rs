//! The integrity reader has no authority to launch, even when it finishes late.
use super::*;
use crate::execution::fake_worker::{LedgerMode, TestLedger};
use crate::execution::shutdown::ShutdownClock;
use crate::execution::supervisor::{Supervision, WorkerSupervisor};
use crate::execution::supervisor_tests::{dispatch, limits, plan};
use crate::execution::types::{AttemptEnd, AttemptExit, StopIntent};
use crate::store::finalize::AttemptCleanup;
use tokio::sync::watch;

#[test]
fn cancelled_reader_cannot_verify_even_a_valid_host() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let installed = install_host(&root, "");
    assert_eq!(sealed_host_digest(&root, &installed).unwrap(), KNOWN);
    assert!(
        crate::preparation::worker_resolution::checked_host_digest(
            &root,
            &installed,
            &AtomicBool::new(true)
        )
        .is_err()
    );
}

#[derive(Default)]
struct ReadBarrier {
    entered: AtomicBool,
    release: AtomicBool,
    cancelled: AtomicBool,
    returned: AtomicBool,
}

impl ReadBarrier {
    fn block(&self, cancel: &AtomicBool) {
        self.entered.store(true, Ordering::Release);
        let until = Instant::now() + Duration::from_secs(5);
        while !self.release.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.cancelled
            .store(cancel.load(Ordering::Acquire), Ordering::Release);
        self.returned.store(true, Ordering::Release);
    }
}

struct StalledSource {
    inner: LaunchRaceSource,
    barrier: Arc<ReadBarrier>,
}

impl AttemptSource for StalledSource {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, job: &QueuedCandidate) -> Eligibility {
        self.inner.eligibility(job)
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        let mut attempt = self.inner.prepare(record)?;
        let root = Arc::clone(&self.inner.root);
        let barrier = Arc::clone(&self.barrier);
        attempt.plan.limits.launch = Duration::from_millis(400);
        attempt.launcher = attempt.launcher.with_prelaunch_check(move |cancel| {
            assert_eq!(read_lifecycle(&root).held, 1);
            barrier.block(cancel);
            Ok(())
        });
        Ok(attempt)
    }
}

#[tokio::test]
async fn stalled_read_releases_reservation_before_return_and_cannot_start_late() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("engine");
    let owned = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    drop(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    seed_queue(&path);
    let owned = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let root = store.preparation_root();
    let barrier = Arc::new(ReadBarrier::default());
    let handle = crate::execution::controller::start(ExecutionDependencies {
        store: Arc::clone(&store),
        root: Arc::clone(&root),
        source: Arc::new(StalledSource {
            inner: LaunchRaceSource {
                root: Arc::clone(&root),
                checked: Arc::default(),
                replace_host: false,
            },
            barrier: Arc::clone(&barrier),
        }),
        limits: ExecutionLimits::CONTROLLED,
    });
    let until = Instant::now() + Duration::from_secs(4);
    let facts = loop {
        let facts = read_lifecycle(&root);
        if facts.state == "failed" {
            break facts;
        }
        assert!(Instant::now() < until, "{facts:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(barrier.entered.load(Ordering::Acquire));
    assert_eq!(facts.outcome.as_deref(), Some("worker_launch_failed"));
    assert_eq!(facts.cleanup, "confirmed");
    assert_eq!(
        (facts.held, facts.attempts, facts.launches, facts.results),
        (0, 1, 0, 0)
    );
    assert!(store.queued_candidates(0, 32).unwrap().is_empty());
    assert_eq!(
        handle.shutdown(until).await,
        crate::execution::controller::ShutdownOutcome::Clean
    );
    assert!(!barrier.returned.load(Ordering::Acquire));
    barrier.release.store(true, Ordering::Release);
    while !barrier.returned.load(Ordering::Acquire) {
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(barrier.cancelled.load(Ordering::Acquire));
    assert!(!root.path().join("started").exists());
    assert_eq!(read_lifecycle(&root).launches, 0);
}

async fn interrupt(intent: Option<StopIntent>, expected: AttemptEnd) {
    let barrier = Arc::new(ReadBarrier::default());
    let reader = Arc::clone(&barrier);
    let (sent, cancelled) = tokio::sync::oneshot::channel();
    let launcher = PlatformLauncher::new(WorkerCommand::new(PathBuf::from("invalid")))
        .with_prelaunch_check(move |cancel| {
            reader.block(cancel);
            let _ = sent.send(cancel.load(Ordering::Acquire));
            Ok(())
        });
    let (tx, rx) = watch::channel(StopIntent::Continue);
    let (obs, _receiver) = watch::channel(None);
    let ledger = TestLedger::new(LedgerMode::Accept);
    let record = dispatch(intent.is_none().then_some(Duration::from_millis(400)));
    let shutdown = ShutdownClock::default();
    let run = WorkerSupervisor::run_until(
        &record,
        plan(limits()),
        launcher,
        Arc::clone(&ledger),
        rx,
        &obs,
        Supervision {
            shutdown: &shutdown,
            occupied: None,
        },
    );
    let signal = async {
        while !barrier.entered.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if intent == Some(StopIntent::EngineShutdown) {
            shutdown.begin(Instant::now() + Duration::from_secs(5));
        } else if let Some(intent) = intent {
            tx.send(intent).unwrap();
        }
    };
    let result = tokio::time::timeout(Duration::from_millis(1500), async {
        tokio::join!(run, signal).0
    })
    .await;
    barrier.release.store(true, Ordering::Release);
    assert!(matches!(result.unwrap(), AttemptExit::Ended {
        end, cleanup: AttemptCleanup::NeverLaunched(_), ..
    } if end == expected));
    assert!(cancelled.await.unwrap());
    assert!(ledger.identities().is_empty());
}

#[tokio::test]
async fn shutdown_revokes_active_preflight_without_waiting_for_io() {
    interrupt(
        Some(StopIntent::EngineShutdown),
        AttemptEnd::Stopped(StopIntent::EngineShutdown),
    )
    .await;
}

#[tokio::test]
async fn stop_revokes_preflight() {
    interrupt(
        Some(StopIntent::UserCancel),
        AttemptEnd::Stopped(StopIntent::UserCancel),
    )
    .await;
}

#[tokio::test]
async fn original_attempt_deadline_revokes_preflight() {
    interrupt(None, AttemptEnd::DeadlineExceeded).await;
}

#[path = "managed_verification_budget_tests.rs"]
mod managed_verification_budget_tests;
