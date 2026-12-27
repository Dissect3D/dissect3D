use super::*;
use dissect3d_api::JobId;

fn job_id() -> JobId {
    JobId::parse("job_0123456789abcdef0123456789abcdef").unwrap()
}

#[test]
fn before_send_interrupt_stops_without_sending() {
    let mut sm = InterruptStateMachine::new();
    assert_eq!(sm.on_interrupt(), InterruptAction::StopNotSent);
}

#[test]
fn esc_can_detach_only_after_receipt_before_cancel_wait() {
    let mut state = InterruptStateMachine::new();
    assert!(!state.can_esc_detach());
    state.enter_in_flight();
    assert!(!state.can_esc_detach());
    assert_eq!(state.on_interrupt(), InterruptAction::AckAndKeepWaiting);
    assert!(!state.can_esc_detach());
    assert_eq!(
        state.on_accepted(job_id()),
        Some(InterruptAction::SendCancel(job_id()))
    );
    assert!(!state.can_esc_detach());

    let mut state = InterruptStateMachine::new();
    state.enter_in_flight();
    assert_eq!(state.on_accepted(job_id()), None);
    assert!(state.can_esc_detach());
    assert_eq!(state.on_interrupt(), InterruptAction::SendCancel(job_id()));
    assert!(!state.can_esc_detach());
}

#[test]
fn in_flight_first_interrupt_acks_and_second_exits_uncertain() {
    let mut sm = InterruptStateMachine::new();
    sm.enter_in_flight();
    assert_eq!(sm.on_interrupt(), InterruptAction::AckAndKeepWaiting);
    assert_eq!(sm.on_interrupt(), InterruptAction::ExitUncertain);
}

#[test]
fn in_flight_first_interrupt_then_receipt_sends_cancel_once_then_second_exits_detached() {
    let mut sm = InterruptStateMachine::new();
    let id = job_id();
    sm.enter_in_flight();
    assert_eq!(sm.on_interrupt(), InterruptAction::AckAndKeepWaiting);
    assert_eq!(
        sm.on_accepted(id.clone()),
        Some(InterruptAction::SendCancel(id))
    );
    // Second Ctrl+C during cancel wait exits 17 without sending another cancel.
    assert_eq!(sm.on_interrupt(), InterruptAction::ExitDetached);
    assert_eq!(sm.on_interrupt(), InterruptAction::ExitDetached);
}

#[test]
fn accepted_first_interrupt_sends_cancel_once_and_second_exits_detached() {
    let mut sm = InterruptStateMachine::new();
    let id = job_id();
    sm.enter_in_flight();
    assert_eq!(sm.on_accepted(id.clone()), None);
    assert_eq!(sm.on_interrupt(), InterruptAction::SendCancel(id));
    assert_eq!(sm.on_interrupt(), InterruptAction::ExitDetached);
}

#[test]
fn readiness_lines_describe_accurate_controls_in_every_mode() {
    use crate::commands::observe::renderer::{ControlAnnouncement, ObservationRenderer};
    let mut snap: dissect3d_api::ExecutionJobSnapshot = dissect3d_api::decode_execution_json(
        include_bytes!("../../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap();
    snap.summary.state = dissect3d_api::ExecutionJobState::Running;
    let active =
        ObservationRenderer::new(ControlAnnouncement::ForegroundEscActive).readiness_line(&snap);
    assert!(active.contains("request cancellation"), "active={active}");
    assert!(active.contains("Esc to detach"), "active={active}");
    assert!(!active.contains("job keeps running"), "active={active}");

    let unavailable = ObservationRenderer::new(ControlAnnouncement::ForegroundEscUnavailable)
        .readiness_line(&snap);
    assert!(
        unavailable.contains("request cancellation"),
        "unavailable={unavailable}"
    );
    assert!(
        unavailable.contains("run --detach"),
        "unavailable={unavailable}"
    );
    assert!(
        !unavailable.contains("job keeps running"),
        "unavailable={unavailable}"
    );

    let obs = ObservationRenderer::new(ControlAnnouncement::ObservationOnly).readiness_line(&snap);
    assert!(obs.contains("job keeps running"), "obs={obs}");
    assert!(!obs.contains("request cancellation"), "obs={obs}");
}
