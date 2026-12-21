use super::*;
use crate::execution::{
    fake_worker::{FakeLauncher, LedgerMode, Record, TestLedger},
    supervisor_tests::{bounded, dispatch, limits, plan},
    types::AttemptEnd,
};
use dissect3d_platform::CleanupFault;

#[tokio::test]
async fn first_committed_stop_survives_repetition_and_shutdown_before_poll() {
    let record = dispatch(None);
    let (launcher, counts) = FakeLauncher::new(Default::default());
    let (handle, stop) = watch::channel(StopIntent::Continue);
    let (observations, _) = watch::channel(None);
    let clock = ShutdownClock::default();
    let run = ManagedPython.launch(LaunchRequest {
        record: &record,
        plan: plan(limits()),
        launcher,
        ledger: TestLedger::new(LedgerMode::Accept),
        stop,
        observations: &observations,
        supervision: Supervision {
            shutdown: &clock,
            occupied: None,
        },
    });

    for intent in [
        StopIntent::UserCancel,
        StopIntent::UserCancel,
        StopIntent::EngineShutdown,
    ] {
        ManagedPython.cancel(&handle, intent);
    }

    let exit = bounded(ManagedPython.monitor(run)).await;
    assert!(matches!(
        exit,
        AttemptExit::Ended {
            end: AttemptEnd::Stopped(StopIntent::UserCancel),
            ..
        }
    ));
    assert!(matches!(
        ManagedPython.cleanup(&exit),
        CleanupConfirmation::NeverLaunched(proof)
            if proof.covers(&record.attempt_id)
    ));
    assert_eq!(Record::count(&counts.launches), 0);
}

#[tokio::test]
async fn native_uncertainty_cannot_turn_into_a_confirmation() {
    let record = dispatch(None);
    let (mut launcher, counts) = FakeLauncher::new(Default::default());
    launcher.cleanup = Err(CleanupFault::OwnershipLost);
    let (_handle, stop) = watch::channel(StopIntent::Continue);
    let (observations, _) = watch::channel(None);
    let clock = ShutdownClock::default();
    let run = ManagedPython.launch(LaunchRequest {
        record: &record,
        plan: plan(limits()),
        launcher,
        ledger: TestLedger::new(LedgerMode::Accept),
        stop,
        observations: &observations,
        supervision: Supervision {
            shutdown: &clock,
            occupied: None,
        },
    });

    let exit = bounded(ManagedPython.monitor(run)).await;
    assert_eq!(Record::count(&counts.launches), 1);
    assert_eq!(Record::count(&counts.terminations), 1);
    assert!(matches!(
        ManagedPython.cleanup(&exit),
        CleanupConfirmation::Fault(reason)
            if reason == crate::store::cleanup::fault_code(CleanupFault::OwnershipLost)
    ));
}

#[tokio::test]
async fn missing_device_reading_keeps_a_non_durable_reservation() {
    use crate::store::cleanup::test_identity;
    use crate::worker_protocol::DiagnosticCapture;

    let clock = ShutdownClock::default();
    let record = dispatch(None);
    let exit = AttemptExit::Ended {
        end: AttemptEnd::Stopped(StopIntent::UserCancel),
        cleanup: AttemptCleanup::Confirmed(CleanupEvidence::for_test(test_identity(
            &record.session_id,
            "backend",
        ))),
        diagnostics: DiagnosticCapture::default().summary(),
    };
    let reservation = Reservation {
        allocation: None,
        device_id: Some("cuda:0".into()),
        memory_bytes: 4_000_000_000,
        baseline_free_bytes: Some(12_000_000_000),
        memory_model: Some(dissect3d_api::MemoryModel::DiscreteVram),
    };
    let resources = ResourceMonitor::disabled();

    let (exit, evidence) = ManagedPython
        .health(
            Reclamation {
                resources: &resources,
                reservation: &reservation,
                occupied: None,
                clock: &clock,
                timing: &record.timing,
            },
            exit,
        )
        .await;
    assert!(evidence.is_none());
    assert!(matches!(
        ManagedPython.cleanup(&exit),
        CleanupConfirmation::Fault(_)
    ));
}
