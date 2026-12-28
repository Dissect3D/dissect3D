//! Controller turn, shutdown and outcome-routing regressions.
use super::*;
use crate::execution::supervisor_tests::dispatch;

#[test]
fn a_registered_attempt_is_never_registered_twice() {
    let stops = StopRegistry::default();
    let record = dispatch(None);
    assert!(stops.register(&record).is_some());
    assert!(stops.register(&record).is_none(), "same attempt ID");
    stops.remove(&record.attempt_id);
    assert!(stops.register(&record).is_some(), "after it ended");
}

#[test]
fn the_first_stop_intent_stays() {
    let stops = StopRegistry::default();
    let record = dispatch(None);
    let stop = stops.register(&record).unwrap();
    assert!(stops.signal(&record.job_id, StopIntent::UserCancel));
    assert!(stops.signal(&record.job_id, StopIntent::EngineShutdown));
    assert_eq!(*stop.borrow(), StopIntent::UserCancel);
    let other = JobId::parse(format!("job_{}", "9".repeat(32))).unwrap();
    assert!(!stops.signal(&other, StopIntent::UserCancel));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn pre_receipt_hold_waits_and_aborts_on_shutdown() {
    let (wake, _wakes) = mpsc::channel(1);
    let owned = Arc::new(Owned {
        stops: StopRegistry::default(),
        report: Mutex::new(Report::default()),
        blocked: Mutex::new(HashMap::new()),
        preparation_host: None,
        loaded: Arc::new(LoadedWorkers::default()),
        resources: None,
        clock: Arc::default(),
        unresolved: Arc::default(),
        stopping: AtomicBool::new(false),
        active: watch::channel(0).0,
        holds: ExecutionTestHolds {
            pre_receipt_hold: Some(Duration::from_millis(80)),
            cancel_wait_hold: None,
            drop_authorization_acks: 0,
        },
        shutdown_signal: watch::channel(false).0,
    });
    let handle = ExecutionHandle {
        wake,
        worker_load_ceiling: SupervisionLimits::CONTRACT.load,
        owned,
    };
    let start = Instant::now();
    handle.wait_pre_receipt_hold().await;
    assert!(start.elapsed() >= Duration::from_millis(60));

    // Shutdown immediately cancels a long pre-receipt hold.
    let (wake2, _wakes2) = mpsc::channel(1);
    let owned2 = Arc::new(Owned {
        stops: StopRegistry::default(),
        report: Mutex::new(Report::default()),
        blocked: Mutex::new(HashMap::new()),
        preparation_host: None,
        loaded: Arc::new(LoadedWorkers::default()),
        resources: None,
        clock: Arc::default(),
        unresolved: Arc::default(),
        stopping: AtomicBool::new(false),
        active: watch::channel(0).0,
        holds: ExecutionTestHolds {
            pre_receipt_hold: Some(Duration::from_secs(10)),
            cancel_wait_hold: None,
            drop_authorization_acks: 0,
        },
        shutdown_signal: watch::channel(false).0,
    });
    let handle2 = Arc::new(ExecutionHandle {
        wake: wake2,
        worker_load_ceiling: SupervisionLimits::CONTRACT.load,
        owned: owned2,
    });
    let waiter_handle = Arc::clone(&handle2);
    let waiter = tokio::spawn(async move {
        waiter_handle.wait_pre_receipt_hold().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(
        handle2
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await,
        ShutdownOutcome::Clean
    );
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("shutdown should wake pre-receipt hold")
        .unwrap();
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn cancel_wait_hold_delays_user_cancel_only() {
    let (wake, _wakes) = mpsc::channel(1);
    let owned = Arc::new(Owned {
        stops: StopRegistry::default(),
        report: Mutex::new(Report::default()),
        blocked: Mutex::new(HashMap::new()),
        preparation_host: None,
        loaded: Arc::new(LoadedWorkers::default()),
        resources: None,
        clock: Arc::default(),
        unresolved: Arc::default(),
        stopping: AtomicBool::new(false),
        active: watch::channel(0).0,
        holds: ExecutionTestHolds {
            pre_receipt_hold: None,
            cancel_wait_hold: Some(Duration::from_millis(120)),
            drop_authorization_acks: 0,
        },
        shutdown_signal: watch::channel(false).0,
    });
    let record = dispatch(None);
    let mut stop = owned.stops.register(&record).unwrap();
    let handle = ExecutionHandle {
        wake,
        worker_load_ceiling: SupervisionLimits::CONTRACT.load,
        owned,
    };
    let start = Instant::now();
    assert!(handle.signal(&record.job_id, StopIntent::UserCancel));
    assert_eq!(
        *stop.borrow(),
        StopIntent::Continue,
        "cancel should stay held before delay elapses"
    );
    tokio::time::timeout(Duration::from_secs(2), stop.changed())
        .await
        .expect("delayed cancel should eventually fire")
        .unwrap();
    assert_eq!(*stop.borrow(), StopIntent::UserCancel);
    assert!(start.elapsed() >= Duration::from_millis(90));
}
