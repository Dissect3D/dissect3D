//! WE-P04 supervisor core with the in-memory fake worker. These establish
//! codec/legality/timer behavior only: not a provider, a real process or
//! process-tree cleanup (see `process_fixture_tests` for real processes).
use super::fake_worker::{
    Behavior, FakeLauncher, LaunchMode, LedgerMode, OnExecute, OnLoad, Record, TestLedger,
};
use super::legality_tests::expectation;
use super::progress::{AttemptPhase, ObservationUpdate};
use super::supervisor::{StartGateFailed, WorkerSupervisor};
use super::types::*;
use crate::store::execution::{AttemptTiming, DispatchRecord};
use crate::store::finalize::AttemptCleanup;
use crate::worker_protocol::{ExecuteInput, random_id};
use dissect3d_api::JobId;
use dissect3d_platform::CleanupFault;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub(crate) fn limits() -> SupervisionLimits {
    SupervisionLimits {
        launch: Duration::from_secs(2),
        handshake: Duration::from_secs(2),
        load: Duration::from_secs(2),
        cooperative_cancel: Duration::from_millis(300),
        termination: Duration::from_millis(500),
        shutdown: Duration::from_millis(300),
        ping_interval: Duration::from_millis(20),
        silence_warning: Duration::from_secs(5),
        progress_interval: Duration::from_millis(50),
    }
}
/// Limits for tests that start and end real native process trees. Launch and
/// whole-tree cleanup get the contract's bounds, since a loaded host (the
/// full suite in parallel) can take longer than the unit harness's values:
/// the launch bound also covers the durable identity write, which waits on
/// SQLite alongside every other test. Only headroom: the tests still require
/// a recorded launch and confirmed cleanup, and production bounds are
/// unchanged.
pub(crate) fn process_limits() -> SupervisionLimits {
    SupervisionLimits {
        launch: SupervisionLimits::CONTRACT.launch,
        termination: SupervisionLimits::CONTRACT.termination,
        ..limits()
    }
}
pub(crate) fn plan(limits: SupervisionLimits) -> AttemptPlan {
    AttemptPlan {
        expectation: expectation(),
        resolution_handle: "res:1".into(),
        inputs: vec![ExecuteInput {
            role: "mesh".into(),
            handle: "in:1".into(),
            sha256: "c".repeat(64),
            byte_length: 10,
        }],
        output_staging_handle: "out:1".into(),
        effective_parameters_handle: "par:1".into(),
        stage_policy: crate::execution::progress::StagePolicy::Fixed(&["copy"]),
        publication_mode: crate::domain::publication_policy::PublicationLimitsMode::Rp01,
        limits,
        device_grant: None,
        #[cfg(feature = "test-support")]
        evidence: None,
    }
}
pub(crate) fn dispatch(timeout: Option<Duration>) -> DispatchRecord {
    DispatchRecord {
        job_id: JobId::parse(random_id("job_")).unwrap(),
        attempt_id: random_id("att_"),
        session_id: random_id("ses_"),
        grant_id: random_id("grt_"),
        resolved_json: "{}".into(),
        resources: vec!["cpu:fixture".into()],
        timeout_ms: timeout.map(|t| t.as_millis() as u64),
        timing: Arc::new(AttemptTiming::for_supervision_test(timeout)),
        allocation: None,
    }
}

/// Harness bound: a regression fails instead of hanging the suite.
pub(crate) async fn bounded(run: impl std::future::Future<Output = AttemptExit>) -> AttemptExit {
    tokio::time::timeout(Duration::from_secs(15), run)
        .await
        .expect("supervision ended within the harness bound")
}

struct Run {
    exit: AttemptExit,
    record: Arc<Record>,
    ledger: Arc<TestLedger>,
    observations: Vec<ObservationUpdate>,
}
async fn run_with(
    dispatch: &DispatchRecord,
    launcher: FakeLauncher,
    record: Arc<Record>,
    limits: SupervisionLimits,
    stop_after: Option<(Duration, StopIntent)>,
) -> Run {
    let ledger = TestLedger::observing(LedgerMode::Accept, Some(Arc::clone(&record)));
    run_with_ledger(dispatch, launcher, record, ledger, limits, stop_after).await
}
async fn run_with_ledger(
    dispatch: &DispatchRecord,
    launcher: FakeLauncher,
    record: Arc<Record>,
    ledger: Arc<TestLedger>,
    limits: SupervisionLimits,
    stop_after: Option<(Duration, StopIntent)>,
) -> Run {
    let (stop_tx, stop_rx) = watch::channel(StopIntent::Continue);
    let (obs_tx, mut obs_rx) = watch::channel(None);
    let collector = tokio::spawn(async move {
        let mut seen = Vec::new();
        while obs_rx.changed().await.is_ok() {
            if let Some(update) = obs_rx.borrow_and_update().clone() {
                seen.push(update);
            }
        }
        seen
    });
    // The sender stays alive for the whole run: a dropped controller would
    // itself mean "stop" (tested separately).
    let stop_tx = Arc::new(stop_tx);
    let stopper = stop_after.map(|(after, intent)| {
        let stop_tx = Arc::clone(&stop_tx);
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = stop_tx.send(intent);
        })
    });
    let exit = bounded(WorkerSupervisor::run(
        dispatch,
        plan(limits),
        launcher,
        Arc::clone(&ledger),
        stop_rx,
        &obs_tx,
    ))
    .await;
    drop(obs_tx);
    drop(stop_tx);
    if let Some(stopper) = stopper {
        stopper.abort();
    }
    Run {
        exit,
        record,
        ledger,
        observations: collector.await.unwrap(),
    }
}
async fn run(behavior: Behavior, timeout: Option<Duration>) -> Run {
    let (launcher, record) = FakeLauncher::new(behavior);
    run_with(&dispatch(timeout), launcher, record, limits(), None).await
}
fn ended(exit: &AttemptExit) -> (AttemptEnd, &AttemptCleanup) {
    match exit {
        AttemptExit::Ended { end, cleanup, .. } => (*end, cleanup),
        AttemptExit::Candidate { .. } => panic!("unexpected candidate"),
    }
}

#[tokio::test]
async fn negotiated_candidate_requires_release_before_publication() {
    use super::fake_worker::ReleaseBehavior;
    for (release, expected) in [
        (ReleaseBehavior::Complete, None),
        (
            ReleaseBehavior::Denied,
            Some(AttemptEnd::ReleaseNetworkDenied),
        ),
        (ReleaseBehavior::Duplicate, Some(AttemptEnd::ProtocolError)),
        (ReleaseBehavior::Early, Some(AttemptEnd::ProtocolError)),
        (ReleaseBehavior::WrongGrant, Some(AttemptEnd::ProtocolError)),
        (
            ReleaseBehavior::LateGarbage,
            Some(AttemptEnd::ProtocolError),
        ),
        (
            ReleaseBehavior::AckWithoutRelease,
            Some(AttemptEnd::ProtocolError),
        ),
        (
            ReleaseBehavior::WrongSuccessReply,
            Some(AttemptEnd::ProtocolError),
        ),
        (
            ReleaseBehavior::OpenAfterAck,
            Some(AttemptEnd::DeadlineExceeded),
        ),
        (ReleaseBehavior::WrongReply, Some(AttemptEnd::ProtocolError)),
        (ReleaseBehavior::Missing, Some(AttemptEnd::WorkerFailed)),
        (ReleaseBehavior::Malformed, Some(AttemptEnd::ProtocolError)),
        (ReleaseBehavior::Hang, Some(AttemptEnd::DeadlineExceeded)),
    ] {
        let (launcher, record) = FakeLauncher::new(Behavior {
            release,
            ..Behavior::default()
        });
        let mut profile = plan(limits());
        profile
            .expectation
            .required_features
            .push("release_outcome".into());
        profile.limits.shutdown = Duration::from_secs(4);
        let ledger = TestLedger::observing(LedgerMode::Accept, Some(Arc::clone(&record)));
        let (_stop, receiver) = watch::channel(StopIntent::Continue);
        let (observations, _) = watch::channel(None);
        let exit = bounded(WorkerSupervisor::run(
            &dispatch(Some(Duration::from_secs(1))),
            profile,
            launcher,
            ledger,
            receiver,
            &observations,
        ))
        .await;
        if let Some(expected) = expected {
            assert_eq!(ended(&exit).0, expected, "{release:?}");
        } else {
            assert!(matches!(exit, AttemptExit::Candidate { .. }));
        }
        assert_eq!(Record::count(&record.executes), 1);
        if release == ReleaseBehavior::Early {
            // The peer can be terminated before it reads the shutdown command.
            assert_eq!(Record::count(&record.early_release_sent), 1);
        } else {
            assert_eq!(Record::count(&record.shutdowns), 1, "{release:?}");
        }
        assert_eq!(Record::count(&record.terminations), 1);
    }
}

#[tokio::test]
async fn negotiated_release_bounds_eof_and_records_cleanup_independently() {
    use super::fake_worker::ReleaseBehavior;

    for (release, expected) in [
        (ReleaseBehavior::OpenAfterAck, AttemptEnd::WorkerFailed),
        (ReleaseBehavior::Complete, AttemptEnd::CleanupUnconfirmed),
        (ReleaseBehavior::Denied, AttemptEnd::ReleaseNetworkDenied),
    ] {
        let (mut launcher, record) = FakeLauncher::new(Behavior {
            release,
            ..Behavior::default()
        });
        launcher.cleanup = Err(CleanupFault::OwnershipLost);
        let mut profile = plan(limits());
        profile
            .expectation
            .required_features
            .push("release_outcome".into());
        let ledger = TestLedger::observing(LedgerMode::Accept, Some(Arc::clone(&record)));
        let (_stop, receiver) = watch::channel(StopIntent::Continue);
        let (observations, _) = watch::channel(None);
        let exit = bounded(WorkerSupervisor::run(
            &dispatch(None),
            profile,
            launcher,
            ledger,
            receiver,
            &observations,
        ))
        .await;
        let (end, cleanup) = ended(&exit);
        assert_eq!(end, expected, "{release:?}");
        assert!(matches!(
            cleanup,
            AttemptCleanup::Fault("cleanup_ownership_lost")
        ));
        assert_eq!(Record::count(&record.terminations), 1);
    }
}

#[tokio::test]
async fn release_profile_refuses_matching_legacy_worker_before_execution_permission() {
    let (launcher, record) = FakeLauncher::new(Behavior::default());
    let mut profile = plan(limits());
    profile
        .expectation
        .required_features
        .push("release_outcome".into());
    let ledger = TestLedger::observing(LedgerMode::Accept, Some(Arc::clone(&record)));
    let (_stop, receiver) = watch::channel(StopIntent::Continue);
    let (observations, _) = watch::channel(None);
    let exit = bounded(WorkerSupervisor::run(
        &dispatch(None),
        profile,
        launcher,
        ledger,
        receiver,
        &observations,
    ))
    .await;
    assert_eq!(ended(&exit).0, AttemptEnd::ProtocolError);
    assert_eq!(Record::count(&record.executes), 0);
    assert_eq!(Record::count(&record.terminations), 1);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn cancellation_ack_and_native_cleanup_are_distinct_launcher_bound_facts() {
    use crate::domain::conformance::{AttemptFact, EvidenceObserver};
    for (ack, cleanup) in [
        (true, Ok(())),
        (false, Ok(())),
        (true, Err(CleanupFault::OwnershipLost)),
    ] {
        let mut attempt = plan(limits());
        let (sender, receiver) = std::sync::mpsc::sync_channel(3);
        let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
        attempt.evidence = Some(EvidenceObserver {
            sender,
            lost: lost.clone(),
        });
        let (mut launcher, _) = FakeLauncher::new(Behavior {
            on_execute: OnExecute::Hang,
            cancel_ack: ack,
            ..Behavior::default()
        });
        launcher.cleanup = cleanup;
        let dispatch = dispatch(Some(Duration::from_millis(100)));
        let ledger = TestLedger::observing(LedgerMode::Accept, None);
        let (_stop_tx, stop) = watch::channel(StopIntent::Continue);
        let (observations, _) = watch::channel(None);
        let exit = bounded(WorkerSupervisor::run(
            &dispatch,
            attempt,
            launcher,
            ledger,
            stop,
            &observations,
        ))
        .await;
        assert_eq!(ended(&exit).0, AttemptEnd::DeadlineExceeded);
        let evidence = receiver.try_iter().collect::<Vec<_>>();
        let mut expected = Vec::new();
        if ack {
            expected.push(AttemptFact::CancelAcknowledged);
        }
        expected.push(AttemptFact::NativeCleanup {
            confirmed: cleanup.is_ok(),
        });
        expected.push(AttemptFact::End);
        assert_eq!(
            evidence.iter().map(|entry| entry.fact).collect::<Vec<_>>(),
            expected
        );
        for entry in &evidence {
            assert_eq!(entry.job_id, dispatch.job_id);
            assert_eq!(entry.attempt_id, dispatch.attempt_id);
            assert_eq!(entry.launch_id, evidence[0].launch_id);
        }
        assert!(!lost.load(std::sync::atomic::Ordering::Acquire));
    }
}
/// The guard observation comes only from this attempt's own diagnostics, stays
/// separate from the cleanup verdict and never replaces the typed outcome.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn offline_guard_observation_is_attempt_bound_and_separate_from_cleanup() {
    use crate::domain::conformance::{AttemptFact, EvidenceObserver, OfflineGuard};
    const ONE: &str = concat!(
        "adapter noise\n",
        "dissect3d-offline-guard {\"hf_hub_offline\":true,\"transformers_offline\":true,",
        "\"offline_mode\":true,\"network_denied\":true,\"intercepted\":1}\n"
    );
    let observed = OfflineGuard {
        hf_hub_offline: true,
        transformers_offline: true,
        offline_mode: true,
        network_denied: true,
        intercepted: 1,
    };
    for (text, cleanup, expected) in [
        (ONE, Ok(()), Some(observed)),
        (ONE, Err(CleanupFault::OwnershipLost), Some(observed)),
        ("adapter noise\n", Ok(()), None),
    ] {
        let mut attempt = plan(limits());
        let (sender, receiver) = std::sync::mpsc::sync_channel(4);
        attempt.evidence = Some(EvidenceObserver {
            sender,
            lost: Arc::default(),
        });
        let (mut launcher, _) = FakeLauncher::new(Behavior {
            on_execute: OnExecute::FailWith("network_denied"),
            diagnostic_text: text,
            ..Behavior::default()
        });
        launcher.cleanup = cleanup;
        let dispatch = dispatch(None);
        let (_stop_tx, stop) = watch::channel(StopIntent::Continue);
        let (observations, _) = watch::channel(None);
        let exit = bounded(WorkerSupervisor::run(
            &dispatch,
            attempt,
            launcher,
            TestLedger::new(LedgerMode::Accept),
            stop,
            &observations,
        ))
        .await;
        assert_eq!(ended(&exit).0, AttemptEnd::NetworkDenied);
        let evidence = receiver.try_iter().collect::<Vec<_>>();
        let mut facts = vec![AttemptFact::NativeCleanup {
            confirmed: cleanup.is_ok(),
        }];
        facts.extend(expected.map(AttemptFact::OfflineGuard));
        facts.push(AttemptFact::End);
        assert_eq!(evidence.iter().map(|e| e.fact).collect::<Vec<_>>(), facts);
        for entry in &evidence {
            assert_eq!(entry.attempt_id, dispatch.attempt_id);
            assert_eq!(entry.launch_id, evidence[0].launch_id);
        }
    }
}
fn categories(exit: &AttemptExit) -> Vec<&'static str> {
    let diagnostics = match exit {
        AttemptExit::Candidate { diagnostics, .. } | AttemptExit::Ended { diagnostics, .. } => {
            diagnostics
        }
    };
    diagnostics.categories.iter().map(|(c, _)| *c).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_is_returned_only_after_shutdown_and_confirmed_tree_cleanup() {
    let r = run(Behavior::default(), None).await;
    match &r.exit {
        AttemptExit::Candidate { report, .. } => {
            assert_eq!(report.files.len(), 1);
            assert_eq!(report.files[0].relative_name, "mesh.obj");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(Record::count(&r.record.executes), 1);
    assert_eq!(Record::count(&r.record.shutdowns), 1);
    // External termination is always requested; a shutdown ack is not cleanup.
    assert_eq!(Record::count(&r.record.terminations), 1);
    // Latest-only delivery: the final snapshot is always observed.
    assert_eq!(
        r.observations.last().map(|o| o.phase),
        Some(AttemptPhase::Stopping)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_expiry_requests_external_cleanup_and_a_typed_failure_never_user_cancel() {
    // The worker answers every ping but never reports: pongs extend nothing.
    let behavior = Behavior {
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    };
    let dispatch = dispatch(Some(Duration::from_millis(400)));
    let (launcher, record) = FakeLauncher::new(behavior);
    let r = run_with(&dispatch, launcher, record, limits(), None).await;
    let (end, cleanup) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::DeadlineExceeded);
    assert!(matches!(cleanup, AttemptCleanup::Confirmed(_)));
    assert_eq!(r.record.cancel_reasons(), ["deadline"]);
    assert_eq!(Record::count(&r.record.terminations), 1);
    assert!(Record::count(&r.record.pings) >= 3, "pongs were answered");
    // Expiry follows the Store record's original start, not launch or pongs.
    let elapsed = dispatch.timing.started().elapsed();
    assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
    assert!(
        elapsed < Duration::from_millis(400) + Duration::from_secs(2),
        "{elapsed:?}"
    );
    assert!(categories(&r.exit).contains(&"execution_deadline_exceeded"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pong_never_extends_the_load_bound_and_silent_control_only_warns() {
    let behavior = Behavior {
        on_load: OnLoad::Hang,
        ..Behavior::default()
    };
    let mut fast = limits();
    fast.load = Duration::from_millis(300);
    let (launcher, record) = FakeLauncher::new(behavior);
    let started = Instant::now();
    let r = run_with(&dispatch(None), launcher, record, fast, None).await;
    let (end, _) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::WorkerFailed);
    assert!(started.elapsed() < Duration::from_millis(300) + Duration::from_secs(2));
    assert!(Record::count(&r.record.pings) >= 3);
    assert_eq!(Record::count(&r.record.executes), 0);
    // A worker that never pongs still is not failed for silence alone.
    let behavior = Behavior {
        pong: false,
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    };
    let (launcher, record) = FakeLauncher::new(behavior);
    let r = run_with(
        &dispatch(None),
        launcher,
        record,
        limits(),
        Some((Duration::from_millis(400), StopIntent::UserCancel)),
    )
    .await;
    assert_eq!(
        ended(&r.exit).0,
        AttemptEnd::Stopped(StopIntent::UserCancel)
    );
    assert!(categories(&r.exit).contains(&"control_unresponsive"));
}

/// WE-S09 (I level): a responsive worker that executes without reporting
/// progress, with no execution deadline. Silence repeats a safe `silent_stage`
/// warning while the attempt keeps running; it never fails the attempt or
/// fabricates progress. Only the explicit stop ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_stage_warns_while_running_without_failure_or_fabricated_progress() {
    let behavior = Behavior {
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    };
    let mut quick = limits();
    quick.silence_warning = Duration::from_millis(150);
    let (launcher, record) = FakeLauncher::new(behavior);
    let r = run_with(
        &dispatch(None),
        launcher,
        record,
        quick,
        Some((Duration::from_millis(1_000), StopIntent::UserCancel)),
    )
    .await;

    assert_eq!(
        ended(&r.exit).0,
        AttemptEnd::Stopped(StopIntent::UserCancel)
    );
    let diagnostics = match &r.exit {
        AttemptExit::Candidate { diagnostics, .. } | AttemptExit::Ended { diagnostics, .. } => {
            diagnostics
        }
    };
    let silent = diagnostics
        .categories
        .iter()
        .find(|(category, _)| *category == "silent_stage")
        .map(|(_, count)| *count);
    assert!(
        silent.is_some_and(|count| count >= 2),
        "silence warns repeatedly while running: {:?}",
        diagnostics.categories
    );
    assert!(
        !categories(&r.exit).contains(&"control_unresponsive"),
        "the worker answered every ping"
    );
    assert!(Record::count(&r.record.pings) >= 3, "pongs were answered");
    assert!(
        r.observations
            .iter()
            .any(|o| o.phase == AttemptPhase::Executing),
        "the attempt was observed running"
    );
    assert!(
        r.observations.iter().all(|o| o.progress.is_none()),
        "no progress is fabricated: {:?}",
        r.observations
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_violations_contain_the_worker_without_a_second_execute_or_candidate() {
    // Wrong session from the first frame.
    let behavior = Behavior {
        session_override: Some("ses_ffffffffffffffffffffffffffffffff"),
        ..Behavior::default()
    };
    let r = run(behavior, None).await;
    assert_eq!(ended(&r.exit).0, AttemptEnd::ProtocolError);
    assert_eq!(Record::count(&r.record.executes), 0);
    assert_eq!(Record::count(&r.record.terminations), 1);
    assert!(r.record.cancel_reasons().is_empty(), "no cooperation");
    // A stale duplicate `loaded`: execute was issued at most once.
    let behavior = Behavior {
        on_load: OnLoad::LoadedTwice,
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    };
    let r = run(behavior, None).await;
    assert_eq!(ended(&r.exit).0, AttemptEnd::ProtocolError);
    assert!(Record::count(&r.record.executes) <= 1);
    assert!(categories(&r.exit).contains(&"worker_protocol_violation"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_failures_and_early_exit_are_typed_worker_failures() {
    for (behavior, label) in [
        (
            Behavior {
                on_load: OnLoad::Fail,
                ..Behavior::default()
            },
            "load_failed",
        ),
        (
            Behavior {
                on_execute: OnExecute::Fail,
                ..Behavior::default()
            },
            "execution_failed",
        ),
        (
            Behavior {
                on_execute: OnExecute::Exit,
                ..Behavior::default()
            },
            "exit",
        ),
    ] {
        let r = run(behavior, None).await;
        let (end, cleanup) = ended(&r.exit);
        assert_eq!(end, AttemptEnd::WorkerFailed, "{label}");
        assert!(matches!(cleanup, AttemptCleanup::Confirmed(_)), "{label}");
        assert_eq!(Record::count(&r.record.terminations), 1, "{label}");
        // The worker's own `code` text never reaches diagnostics.
        let rendered = format!("{:?}", r.exit);
        assert!(!rendered.contains("secret") && !rendered.contains("models"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_accelerator_failures_keep_only_their_typed_end() {
    for (behavior, expected) in [
        (
            Behavior {
                on_load: OnLoad::FailWith("out_of_memory"),
                ..Behavior::default()
            },
            AttemptEnd::OutOfMemory,
        ),
        (
            Behavior {
                on_execute: OnExecute::FailWith("device_lost"),
                ..Behavior::default()
            },
            AttemptEnd::DeviceLost,
        ),
        (
            Behavior {
                on_execute: OnExecute::FailWith("out_of_memory"),
                ..Behavior::default()
            },
            AttemptEnd::OutOfMemory,
        ),
        (
            Behavior {
                on_execute: OnExecute::FailWith("custom_err"),
                ..Behavior::default()
            },
            AttemptEnd::WorkerFailed,
        ),
    ] {
        let r = run(behavior, None).await;
        let (end, cleanup) = ended(&r.exit);
        assert_eq!(end, expected);
        assert!(matches!(cleanup, AttemptCleanup::Confirmed(_)));
        assert!(!format!("{:?}", r.exit).contains("custom_err"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_cancel_discards_a_racing_candidate_and_cleanup_fault_blocks_a_candidate() {
    let behavior = Behavior {
        on_execute: OnExecute::Hang,
        candidate_after_cancel: true,
        ..Behavior::default()
    };
    let (launcher, record) = FakeLauncher::new(behavior);
    let r = run_with(
        &dispatch(None),
        launcher,
        record,
        limits(),
        Some((Duration::from_millis(200), StopIntent::UserCancel)),
    )
    .await;
    let (end, cleanup) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::Stopped(StopIntent::UserCancel));
    assert!(matches!(cleanup, AttemptCleanup::Confirmed(_)));
    assert_eq!(r.record.cancel_reasons(), ["user_cancel"]);
    // Engine shutdown sends its own reason.
    let (launcher, record) = FakeLauncher::new(Behavior {
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    });
    let r = run_with(
        &dispatch(None),
        launcher,
        record,
        limits(),
        Some((Duration::from_millis(200), StopIntent::EngineShutdown)),
    )
    .await;
    assert_eq!(
        ended(&r.exit).0,
        AttemptEnd::Stopped(StopIntent::EngineShutdown)
    );
    assert_eq!(r.record.cancel_reasons(), ["engine_shutdown"]);
    // A candidate without established termination is never a candidate.
    let (mut launcher, record) = FakeLauncher::new(Behavior::default());
    launcher.cleanup = Err(CleanupFault::OwnershipLost);
    let r = run_with(&dispatch(None), launcher, record, limits(), None).await;
    let (end, cleanup) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::CleanupUnconfirmed);
    assert!(matches!(
        cleanup,
        AttemptCleanup::Fault("cleanup_ownership_lost")
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_or_stopped_attempts_never_launch_and_launch_failures_are_typed() {
    // The Store's budget already expired: no launch and no new budget (AD-01).
    let late = dispatch(Some(Duration::from_millis(1)));
    while !late.timing.expired() {
        std::thread::yield_now();
    }
    let (launcher, record) = FakeLauncher::new(Behavior::default());
    let r = run_with(&late, launcher, record, limits(), None).await;
    let (end, cleanup) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::DeadlineExceeded);
    assert!(matches!(cleanup, AttemptCleanup::NeverLaunched(_)));
    assert_eq!(Record::count(&r.record.launches), 0);
    for (mode, never) in [
        (LaunchMode::NotStarted, true),
        (LaunchMode::Uncertain, false),
    ] {
        let (mut launcher, record) = FakeLauncher::new(Behavior::default());
        launcher.mode = mode;
        let r = run_with(&dispatch(None), launcher, record, limits(), None).await;
        let (end, cleanup) = ended(&r.exit);
        assert_eq!(end, AttemptEnd::LaunchFailed);
        if never {
            assert!(matches!(cleanup, AttemptCleanup::NeverLaunched(_)));
        } else {
            assert!(matches!(
                cleanup,
                AttemptCleanup::Fault("cleanup_launch_unverified")
            ));
        }
    }
    // Effective bounds never exceed the accepted ceilings.
    let mut raised = limits();
    raised.load = Duration::from_secs(31);
    let (launcher, record) = FakeLauncher::new(Behavior::default());
    let r = run_with(&dispatch(None), launcher, record, raised, None).await;
    assert_eq!(ended(&r.exit).0, AttemptEnd::LaunchFailed);
    assert_eq!(Record::count(&r.record.launches), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vanished_controller_stops_the_attempt_as_engine_shutdown() {
    let (launcher, record) = FakeLauncher::new(Behavior {
        on_execute: OnExecute::Hang,
        ..Behavior::default()
    });
    let (stop_tx, stop_rx) = watch::channel(StopIntent::Continue);
    let (obs_tx, _obs_rx) = watch::channel(None);
    let dispatch = dispatch(None);
    let dropper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(stop_tx);
    });
    let exit = bounded(WorkerSupervisor::run(
        &dispatch,
        plan(limits()),
        launcher,
        TestLedger::new(LedgerMode::Accept),
        stop_rx,
        &obs_tx,
    ))
    .await;
    dropper.await.unwrap();
    assert_eq!(
        ended(&exit).0,
        AttemptEnd::Stopped(StopIntent::EngineShutdown)
    );
    assert_eq!(record.cancel_reasons(), ["engine_shutdown"]);
    assert_eq!(Record::count(&record.terminations), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostics_are_drained_and_capped_and_progress_is_coalesced() {
    let behavior = Behavior {
        diagnostics: 2 * 1_048_576,
        on_execute: OnExecute::ProgressThenCandidate(200),
        ..Behavior::default()
    };
    let r = run(behavior, None).await;
    let AttemptExit::Candidate { diagnostics, .. } = &r.exit else {
        panic!("{:?}", r.exit);
    };
    assert_eq!(diagnostics.bytes_retained, 1_048_576);
    assert!(diagnostics.truncated);
    // 200 reports become a handful of offered snapshots (the coalescer's
    // exact rules are covered by its pure tests); every value is a listed stage.
    assert!(r.observations.len() < 20, "{}", r.observations.len());
    assert!(
        r.observations
            .iter()
            .filter_map(|o| o.progress.as_ref())
            .all(|p| p.stage == "copy")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_identity_is_recorded_once_before_any_command_and_matches_the_witness() {
    let dispatch = dispatch(None);
    let (launcher, record) = FakeLauncher::new(Behavior::default());
    let r = run_with(&dispatch, launcher, record, limits(), None).await;
    let AttemptExit::Candidate { cleanup, .. } = &r.exit else {
        panic!("{:?}", r.exit);
    };
    let records = r.ledger.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    // The exact attempt, and the identity the witness later confirms.
    assert_eq!(records[0].attempt.attempt_id, dispatch.attempt_id);
    assert_eq!(records[0].attempt.session_id, dispatch.session_id);
    assert_eq!(records[0].attempt.grant_id, dispatch.grant_id);
    assert_eq!(&records[0].identity, cleanup.identity());
    // Recorded before the worker could be given execute permission.
    assert_eq!(*r.ledger.executes_before_record.lock().unwrap(), [0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrecorded_launch_identity_terminates_the_worker_without_any_command_and_holds() {
    for mode in [LedgerMode::Reject, LedgerMode::Stall] {
        let mut short = limits();
        // The stalled ledger outlives the launch bound (it may still commit).
        short.launch = Duration::from_millis(500);
        let (launcher, record) = FakeLauncher::new(Behavior::default());
        let ledger = TestLedger::observing(mode, Some(Arc::clone(&record)));
        let r = run_with_ledger(&dispatch(None), launcher, record, ledger, short, None).await;
        let (end, cleanup) = ended(&r.exit);
        assert_eq!(end, AttemptEnd::LaunchFailed, "{mode:?}");
        // Confirmed native termination still cannot release: the Store has no
        // durable identity to bind it to, so holds stay.
        assert!(
            matches!(cleanup, AttemptCleanup::Fault(code) if *code == "cleanup_identity_unrecorded"),
            "{mode:?}: {cleanup:?}"
        );
        assert_eq!(Record::count(&r.record.terminations), 1, "{mode:?}");
        assert_eq!(Record::count(&r.record.executes), 0, "{mode:?}");
        assert_eq!(Record::count(&r.record.shutdowns), 0, "{mode:?}");
        let categories = categories(&r.exit);
        assert!(
            categories.contains(&"worker_launch_failed"),
            "{categories:?}"
        );
        assert!(categories.contains(&"cleanup_fault"), "{categories:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_gate_opens_only_after_a_recorded_identity() {
    // Recorded: opened exactly once, then the attempt runs.
    let (launcher, record) = FakeLauncher::new(Behavior::default());
    let r = run_with(&dispatch(None), launcher, record, limits(), None).await;
    assert_eq!(Record::count(&r.record.gate_opens), 1);
    assert_eq!(Record::count(&r.record.gate_abandons), 0);
    assert_eq!(Record::count(&r.record.executes), 1);
    // Unrecorded or still pending at the bound: abandoned, never opened.
    for mode in [LedgerMode::Reject, LedgerMode::Stall] {
        let mut short = limits();
        short.launch = Duration::from_millis(500);
        let (launcher, record) = FakeLauncher::new(Behavior::default());
        let ledger = TestLedger::observing(mode, Some(Arc::clone(&record)));
        let r = run_with_ledger(&dispatch(None), launcher, record, ledger, short, None).await;
        assert_eq!(Record::count(&r.record.gate_opens), 0, "{mode:?}");
        assert_eq!(Record::count(&r.record.gate_abandons), 1, "{mode:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_gate_write_ends_the_launch_with_normal_cleanup_and_no_command() {
    // Injected fault (the OS behavior is covered by the platform tests).
    for cleanup in [Ok(()), Err(CleanupFault::OwnershipLost)] {
        let (mut launcher, record) = FakeLauncher::new(Behavior::default());
        launcher.gate = Err(StartGateFailed);
        launcher.cleanup = cleanup;
        let r = run_with(&dispatch(None), launcher, record, limits(), None).await;
        let (end, attempt_cleanup) = ended(&r.exit);
        assert_eq!(end, AttemptEnd::LaunchFailed);
        // The identity was recorded, so confirmed termination releases; a
        // native fault keeps its own code.
        match cleanup {
            Ok(()) => assert!(
                matches!(attempt_cleanup, AttemptCleanup::Confirmed(_)),
                "{attempt_cleanup:?}"
            ),
            Err(_) => assert!(
                matches!(
                    attempt_cleanup,
                    AttemptCleanup::Fault("cleanup_ownership_lost")
                ),
                "{attempt_cleanup:?}"
            ),
        }
        assert_eq!(r.ledger.identities().len(), 1);
        assert_eq!(Record::count(&r.record.terminations), 1);
        assert_eq!(Record::count(&r.record.executes), 0);
        assert_eq!(Record::count(&r.record.shutdowns), 0);
        let categories = categories(&r.exit);
        assert!(
            categories.contains(&"worker_launch_failed"),
            "{categories:?}"
        );
        assert_eq!(
            categories.contains(&"cleanup_fault"),
            cleanup.is_err(),
            "{categories:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrecorded_identity_keeps_a_native_cleanup_fault_code() {
    let (mut launcher, record) = FakeLauncher::new(Behavior::default());
    launcher.cleanup = Err(CleanupFault::OwnershipLost);
    let ledger = TestLedger::observing(LedgerMode::Reject, Some(Arc::clone(&record)));
    let r = run_with_ledger(&dispatch(None), launcher, record, ledger, limits(), None).await;
    let (end, cleanup) = ended(&r.exit);
    assert_eq!(end, AttemptEnd::LaunchFailed);
    assert!(
        matches!(cleanup, AttemptCleanup::Fault("cleanup_ownership_lost")),
        "{cleanup:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_failures_record_no_identity() {
    for mode in [LaunchMode::NotStarted, LaunchMode::Uncertain] {
        let (mut launcher, record) = FakeLauncher::new(Behavior::default());
        launcher.mode = mode;
        let r = run_with(&dispatch(None), launcher, record, limits(), None).await;
        assert_eq!(ended(&r.exit).0, AttemptEnd::LaunchFailed);
        assert!(r.ledger.identities().is_empty(), "{mode:?}");
    }
}
