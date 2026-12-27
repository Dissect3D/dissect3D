use super::*;
use dissect3d_api::decode_execution_json;

fn snapshot(state: ExecutionJobState, cleanup: CleanupStatus) -> ExecutionJobSnapshot {
    let mut snapshot: ExecutionJobSnapshot = decode_execution_json(
        include_bytes!("../../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap();
    snapshot.summary.state = state;
    snapshot.summary.cleanup.status = cleanup;
    snapshot
}

#[test]
fn first_terminal_snapshot_gives_cleanup_guidance_instead_of_live_controls() {
    let renderer = ObservationRenderer::new(ControlAnnouncement::ForegroundEscActive);
    for cleanup in [CleanupStatus::Pending, CleanupStatus::Fault] {
        let snapshot = snapshot(ExecutionJobState::Failed, cleanup);
        let line = renderer.readiness_line(&snapshot);
        let job_id = snapshot.summary.job_id.as_str();
        assert!(line.starts_with(&format!("job {job_id}: state=failed ")));
        assert!(line.contains("cleanup remains unconfirmed"), "{line}");
        assert!(line.contains(&format!("`dissect3d jobs show {job_id}`")));
        assert!(!line.contains("press Esc"), "{line}");
        assert!(!line.contains("Ctrl+C"), "{line}");
    }

    let confirmed = renderer.readiness_line(&snapshot(
        ExecutionJobState::Canceled,
        CleanupStatus::Confirmed,
    ));
    assert!(confirmed.contains("cleanup=confirmed"), "{confirmed}");
    assert!(!confirmed.contains("Recheck"), "{confirmed}");

    let unavailable =
        ObservationRenderer::new(ControlAnnouncement::ForegroundEscUnavailable).readiness_line(
            &snapshot(ExecutionJobState::Succeeded, CleanupStatus::Confirmed),
        );
    assert!(unavailable.contains("run --detach"), "{unavailable}");
    assert!(!unavailable.contains("Ctrl+C"), "{unavailable}");
}

#[test]
fn cancel_wait_announces_that_ctrl_c_stops_waiting() {
    let renderer = ObservationRenderer::new(ControlAnnouncement::ForegroundCancelWait);
    let line = renderer.readiness_line(&snapshot(
        ExecutionJobState::CancelRequested,
        CleanupStatus::Pending,
    ));
    assert!(
        line.contains("press Ctrl+C again to stop waiting"),
        "{line}"
    );
    assert!(!line.contains("request cancellation"), "{line}");
    assert!(!line.contains("run --detach"), "{line}");
}
