use super::*;
use dissect3d_api::{
    CleanupStatus, ExecutionJobSnapshot, ExecutionJobState, ExecutionProgress, JobId,
    decode_execution_json,
};

fn snapshot() -> ExecutionJobSnapshot {
    let mut snap: ExecutionJobSnapshot = decode_execution_json(
        include_bytes!("../../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap();
    snap.summary.state = ExecutionJobState::Running;
    snap.summary.phase = "executing".to_owned();
    snap.summary.cleanup.status = CleanupStatus::Pending;
    snap
}

fn progress(stage: &str, fraction: f64) -> Option<ExecutionProgress> {
    Some(ExecutionProgress {
        fraction,
        stage: stage.to_owned(),
    })
}

/// Renders `snapshots` in order and returns every emitted line.
fn render_all(controls: ControlAnnouncement, snapshots: &[ExecutionJobSnapshot]) -> Vec<String> {
    let mut renderer = ObservationRenderer::new(controls);
    snapshots
        .iter()
        .filter_map(|snap| renderer.render_event(ObservationEvent::Snapshot(snap)))
        .collect()
}

#[test]
fn readiness_lines_advertise_controls_for_each_mode() {
    let snap = snapshot();
    let active =
        ObservationRenderer::new(ControlAnnouncement::ForegroundEscActive).readiness_line(&snap);
    assert!(active.contains(snap.summary.job_id.as_str()), "{active}");
    assert!(active.contains("Esc to detach"), "{active}");
    assert!(active.contains("request cancellation"), "{active}");
    assert!(!active.contains("job keeps running"), "{active}");

    let unavailable = ObservationRenderer::new(ControlAnnouncement::ForegroundEscUnavailable)
        .readiness_line(&snap);
    assert!(
        unavailable.contains("Esc detach is unavailable"),
        "{unavailable}"
    );
    assert!(unavailable.contains("run --detach"), "{unavailable}");
    assert!(
        unavailable.contains("request cancellation"),
        "{unavailable}"
    );
    assert!(!unavailable.contains("job keeps running"), "{unavailable}");

    let observe =
        ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snap);
    assert!(observe.contains("job keeps running"), "{observe}");
    assert!(!observe.contains("request cancellation"), "{observe}");
    assert!(!observe.contains("Esc"), "{observe}");
}

#[test]
fn readiness_line_includes_every_status_field() {
    let line =
        ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snapshot());
    for field in [
        "state=running",
        "phase=executing(inference)",
        "progress=unknown",
        "cancel_requested=false",
        "cleanup=pending",
    ] {
        assert!(line.contains(field), "missing {field}: {line}");
    }
}

#[test]
fn loading_phases_are_never_labelled_as_inference() {
    for (phase, label) in [
        ("handshake", "phase=handshake(loading)"),
        ("loading", "phase=loading(model-load)"),
        ("executing", "phase=executing(inference)"),
        ("stopping", "phase=stopping"),
        ("queued", "phase=queued"),
    ] {
        let mut snap = snapshot();
        snap.summary.phase = phase.to_owned();
        let line =
            ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snap);
        assert!(line.contains(label), "{phase}: {line}");
        if phase != "executing" {
            assert!(!line.contains("inference"), "{phase}: {line}");
        }
    }
}

#[test]
fn unknown_progress_is_never_fabricated_across_polls() {
    let snap = snapshot();
    let lines = render_all(
        ControlAnnouncement::ObservationOnly,
        &[snap.clone(), snap.clone(), snap],
    );
    assert_eq!(
        lines.len(),
        1,
        "unchanged snapshots must deduplicate: {lines:?}"
    );
    for line in &lines {
        assert!(line.contains("progress=unknown"), "{line}");
        assert!(!line.contains("0%"), "{line}");
        assert!(!line.contains("unresponsive"), "{line}");
        assert!(!line.contains("hung"), "{line}");
    }
}

#[test]
fn known_progress_renders_stage_and_updates_on_change() {
    let mut first = snapshot();
    first.summary.progress = progress("copy", 0.0);
    let mut same = first.clone();
    same.summary.progress = progress("copy", 0.001);
    let mut half = first.clone();
    half.summary.progress = progress("copy", 0.5);
    let mut next_stage = first.clone();
    next_stage.summary.progress = progress("mesh", 0.5);
    let lines = render_all(
        ControlAnnouncement::ObservationOnly,
        &[first, same, half, next_stage],
    );
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].contains("progress=copy:0%"), "{}", lines[0]);
    assert!(lines[1].contains("progress=copy:50%"), "{}", lines[1]);
    assert!(lines[2].contains("progress=mesh:50%"), "{}", lines[2]);
}

#[test]
fn out_of_range_progress_is_reported_unknown() {
    for fraction in [f64::NAN, -0.1, 1.5] {
        let mut snap = snapshot();
        snap.summary.progress = progress("copy", fraction);
        let line =
            ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snap);
        assert!(line.contains("progress=unknown"), "{fraction}: {line}");
    }
}

#[test]
fn blockers_render_and_clear_once() {
    let plain = snapshot();
    let mut blocked = snapshot();
    blocked.summary.blockers = vec!["gpu_busy".to_owned(), "queue\nforged".to_owned()];
    let lines = render_all(
        ControlAnnouncement::ObservationOnly,
        &[plain.clone(), blocked, plain.clone(), plain],
    );
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(!lines[0].contains("blockers="), "{}", lines[0]);
    assert!(
        lines[1].contains("blockers=[gpu_busy,queue\\u000Aforged]"),
        "{}",
        lines[1]
    );
    assert!(lines[2].contains("blockers=none"), "{}", lines[2]);
}

#[test]
fn cancellation_and_cleanup_stay_separate_and_escaped() {
    let mut snap = snapshot();
    snap.summary.cancellation.requested = true;
    snap.summary.cleanup.status = CleanupStatus::Pending;
    snap.summary.cleanup.reason = Some("line1\nforged\u{202E}".to_owned());
    let line = ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snap);
    assert!(line.contains("cancel_requested=true"), "{line}");
    assert!(
        line.contains("cleanup=pending(line1\\u000Aforged\\u202E)"),
        "{line}"
    );
    assert!(!line.contains('\n'), "{line}");
}

#[test]
fn state_change_lines_include_outcome_and_escape_engine_strings() {
    let first = snapshot();
    let mut ended = snapshot();
    ended.summary.state = ExecutionJobState::Failed;
    ended.summary.phase = "done\r\nforged".to_owned();
    ended.summary.outcome = Some(dissect3d_api::ExecutionOutcome {
        code: "worker\u{1b}[31mfailed".to_owned(),
        retryable: false,
    });
    let lines = render_all(ControlAnnouncement::ObservationOnly, &[first, ended]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    let update = &lines[1];
    assert!(update.starts_with("job job_"), "{update}");
    assert!(update.contains("state=failed"), "{update}");
    assert!(
        update.contains("phase=done\\u000D\\u000Aforged"),
        "{update}"
    );
    assert!(
        update.contains("outcome=worker\\u001B[31mfailed"),
        "{update}"
    );
}

#[test]
fn reconnect_notices_disclose_attempts_and_staleness() {
    let id = JobId::parse("job_0123456789abcdef0123456789abcdef").unwrap();
    let mut renderer = ObservationRenderer::new(ControlAnnouncement::ObservationOnly);
    let reconnecting = renderer
        .render_event(ObservationEvent::Reconnecting {
            job_id: &id,
            attempt: 2,
            max_attempts: 5,
        })
        .unwrap();
    assert!(reconnecting.contains(id.as_str()), "{reconnecting}");
    assert!(
        reconnecting.contains("reconnecting (attempt 2/5)"),
        "{reconnecting}"
    );
    assert!(reconnecting.contains("may be stale"), "{reconnecting}");
    let reconnected = renderer
        .render_event(ObservationEvent::Reconnected { job_id: &id })
        .unwrap();
    assert!(reconnected.contains("reconnected"), "{reconnected}");
    let gap = renderer
        .render_event(ObservationEvent::ReplayGap { job_id: &id })
        .unwrap();
    assert!(gap.contains(id.as_str()), "{gap}");
    for line in [reconnecting, reconnected, gap] {
        assert!(!line.contains('\n'), "{line}");
    }
}
