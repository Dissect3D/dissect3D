use super::fake_worker::{Behavior, FakeLauncher, LedgerMode, OnLoad, Record, TestLedger};
use super::progress::AttemptPhase;
use super::supervisor::WorkerSupervisor;
use super::supervisor_tests::{bounded, dispatch, limits, plan};
use super::types::{AttemptEnd, AttemptExit, AttemptPlan, StopIntent, SupervisionLimits};
use crate::domain::resources::DeviceGrant;
use crate::store::finalize::AttemptCleanup;
use dissect3d_api::AcceleratorKind;
use std::time::Duration;
use tokio::sync::watch;

fn managed_plan() -> AttemptPlan {
    let mut plan = plan(limits());
    plan.limits.load = SupervisionLimits::managed(Some(AcceleratorKind::Cuda)).load;
    plan.device_grant = Some(DeviceGrant {
        device_id: "cuda:0".into(),
        accelerator_kind: AcceleratorKind::Cuda,
        memory_budget_bytes: None,
    });
    plan
}

#[tokio::test]
async fn managed_cuda_load_is_admitted_and_still_subject_to_the_request_deadline() {
    let (mut launcher, record) = FakeLauncher::new(Behavior {
        on_load: OnLoad::Hang,
        ..Behavior::default()
    });
    launcher.managed_installation = true;
    let plan = managed_plan();
    let dispatch = dispatch(Some(Duration::from_secs(1)));
    let (_stop, stop) = watch::channel(StopIntent::Continue);
    let (observations, _) = watch::channel(None);
    let exit = bounded(WorkerSupervisor::run(
        &dispatch,
        plan,
        launcher,
        TestLedger::new(LedgerMode::Accept),
        stop,
        &observations,
    ))
    .await;
    assert!(
        matches!(
            exit,
            AttemptExit::Ended {
                end: AttemptEnd::DeadlineExceeded,
                cleanup: AttemptCleanup::Confirmed(_),
                ..
            }
        ),
        "{exit:?}"
    );
    assert_eq!(Record::count(&record.executes), 0);
    assert_eq!(Record::count(&record.terminations), 1);
    assert!(Record::count(&record.pings) > 0);
}

#[tokio::test]
async fn managed_load_can_finish_after_thirty_seconds() {
    let (exit, record) =
        run_managed_load_with_virtual_time(OnLoad::LoadedAfterPing, Duration::from_secs(35)).await;
    assert!(matches!(exit, AttemptExit::Candidate { .. }), "{exit:?}");
    assert_eq!(Record::count(&record.executes), 1);
    assert_eq!(Record::count(&record.terminations), 1);
}

#[tokio::test]
async fn pongs_do_not_renew_the_managed_load_bound() {
    let (exit, record) =
        run_managed_load_with_virtual_time(OnLoad::Hang, Duration::from_secs(119)).await;
    assert!(
        matches!(
            exit,
            AttemptExit::Ended {
                end: AttemptEnd::WorkerFailed,
                cleanup: AttemptCleanup::Confirmed(_),
                ..
            }
        ),
        "{exit:?}"
    );
    assert_eq!(Record::count(&record.executes), 0);
    assert_eq!(Record::count(&record.terminations), 1);
}

async fn run_managed_load_with_virtual_time(
    on_load: OnLoad,
    first_ping: Duration,
) -> (AttemptExit, std::sync::Arc<Record>) {
    let (mut launcher, record) = FakeLauncher::new(Behavior {
        on_load,
        ..Behavior::default()
    });
    launcher.managed_installation = true;
    let mut plan = managed_plan();
    plan.limits.ping_interval = first_ping;
    let dispatch = dispatch(None);
    let (_stop, stop) = watch::channel(StopIntent::Continue);
    let (observations, mut updates) = watch::channel(None);
    let attempt = tokio::spawn(async move {
        WorkerSupervisor::run(
            &dispatch,
            plan,
            launcher,
            TestLedger::new(LedgerMode::Accept),
            stop,
            &observations,
        )
        .await
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        updates.wait_for(|update| {
            update
                .as_ref()
                .is_some_and(|update| update.phase == AttemptPhase::Loading)
        }),
    )
    .await
    .unwrap_or_else(|error| panic!("attempt did not enter loading: {error}"))
    .unwrap_or_else(|error| panic!("supervision stopped before loading: {error}"));

    // Pause only after the native-launch and handshake stages have completed.
    tokio::time::pause();
    tokio::time::advance(first_ping + Duration::from_millis(25)).await;
    if on_load == OnLoad::Hang {
        for _ in 0..100 {
            if Record::count(&record.pings) > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(Record::count(&record.pings) > 0);
        assert!(!attempt.is_finished(), "load should still have time");
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    let exit = bounded(async {
        attempt
            .await
            .unwrap_or_else(|error| panic!("supervision task failed: {error}"))
    })
    .await;
    (exit, record)
}

#[test]
fn execution_capability_reports_the_load_ceiling_of_its_dispatch_source() {
    let limits = super::control::capability(managed_plan().limits.load).limits;
    assert_eq!(limits["worker_load_ms"], 120_000);
    let limits = super::control::capability(SupervisionLimits::CONTRACT.load).limits;
    assert_eq!(limits["worker_load_ms"], 30_000);
}
