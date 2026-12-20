use super::*;

#[tokio::test]
async fn managed_verification_finishes_after_the_native_launch_budget_without_revoking_launch() {
    let barrier = Arc::new(ReadBarrier::default());
    let reader = Arc::clone(&barrier);
    let launcher = PlatformLauncher::new(WorkerCommand::new(PathBuf::from("invalid")))
        .with_managed_installation_check(move |cancel| {
            reader.block(cancel);
            Ok(())
        });
    let (_stop, stop) = watch::channel(StopIntent::Continue);
    let (observation, _receiver) = watch::channel(None);
    let ledger = TestLedger::new(LedgerMode::Accept);
    let record = dispatch(Some(Duration::from_secs(4)));
    let shutdown = ShutdownClock::default();
    let mut limits = limits();
    limits.launch = Duration::from_millis(150);
    let run = WorkerSupervisor::run_until(
        &record,
        plan(limits),
        launcher,
        Arc::clone(&ledger),
        stop,
        &observation,
        Supervision {
            shutdown: &shutdown,
            occupied: None,
        },
    );
    let release = async {
        while !barrier.entered.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        barrier.release.store(true, Ordering::Release);
    };
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(run, release).0
    })
    .await
    .unwrap();
    assert!(barrier.returned.load(Ordering::Acquire));
    assert!(!barrier.cancelled.load(Ordering::Acquire));
    assert!(matches!(
        result,
        AttemptExit::Ended {
            end: AttemptEnd::LaunchFailed,
            cleanup: AttemptCleanup::NeverLaunched(_),
            ..
        }
    ));
    assert!(ledger.identities().is_empty());
}
