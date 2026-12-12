use super::*;
use dissect3d_api::{ClientId, IdempotencyKey, InstallationId, decode_execution_json};

const RESULT_ID: &str = "res_11111111111111111111111111111111";

#[test]
fn a_pre_receipt_escape_classified_during_observation_cannot_detach() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let mut controls = ForegroundControls::install(true, None)
            .map_err(|err| err.message)
            .unwrap();
        let job_id = successful_snapshot().summary.job_id;
        controls.state.enter_in_flight();
        let before_receipt = std::time::Instant::now() - Duration::from_millis(10);
        controls.on_accepted(job_id);
        let boundary = std::time::Instant::now();
        controls.armed_at = Some(boundary);
        assert!(!controls.can_esc_detach(before_receipt));
        assert!(controls.can_esc_detach(boundary + Duration::from_millis(10)));
    });
}

/// An accepted foreground run whose reader must be armed before `Esc` counts.
fn accepted_controls() -> ForegroundControls {
    let mut controls = ForegroundControls::install(true, None)
        .map_err(|err| err.message)
        .unwrap();
    controls.state.enter_in_flight();
    controls.on_accepted(successful_snapshot().summary.job_id);
    controls
}

#[test]
fn an_accepted_run_cannot_detach_before_its_reader_is_armed() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let controls = accepted_controls();
        assert!(!controls.can_esc_detach(std::time::Instant::now()));
        assert_eq!(
            controls.announcement(),
            ControlAnnouncement::ForegroundEscUnavailable
        );
    });
}

#[test]
fn only_escape_read_after_the_arm_boundary_detaches() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let mut controls = accepted_controls();
        let accepted_at = std::time::Instant::now();
        let boundary = accepted_at + Duration::from_millis(20);
        controls.armed_at = Some(boundary);
        // Read after acceptance but before the reader's boundary: a delayed
        // classification of retired input never detaches.
        assert!(!controls.can_esc_detach(accepted_at + Duration::from_millis(10)));
        assert!(!controls.can_esc_detach(boundary));
        assert!(controls.can_esc_detach(boundary + Duration::from_millis(1)));
    });
}

#[test]
fn fresh_escape_queued_with_arm_acknowledgment_stays_pending() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let mut controls = accepted_controls();
        let boundary = std::time::Instant::now();
        let observed_at = boundary + Duration::from_millis(1);
        let (keys, receiver) = mpsc::channel(1);
        controls.esc = receiver;
        let (sender, acknowledgment) = tokio::sync::oneshot::channel();
        sender.send(Ok(boundary)).unwrap();
        keys.try_send(TerminalKey::Esc { observed_at }).unwrap();

        assert!(
            controls
                .finish_arming(acknowledgment, Instant::now() + Duration::from_secs(1))
                .await
                .is_ok()
        );
        assert!(controls.can_esc_detach(observed_at));
        assert!(matches!(
            controls.esc.try_recv(),
            Ok(TerminalKey::Esc { observed_at: retained }) if retained == observed_at
        ));
    });
}

#[test]
fn an_expired_observation_budget_does_not_arm() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let mut controls = accepted_controls();
        let now = Instant::now();
        let (sender, acknowledgment) = tokio::sync::oneshot::channel();
        sender.send(Ok(now.into_std())).unwrap();

        assert!(
            controls
                .finish_arming(acknowledgment, now - Duration::from_secs(1))
                .await
                .is_ok()
        );
        assert!(!controls.can_esc_detach(now.into_std() + Duration::from_millis(1)));
    });
}

#[test]
fn cancel_wait_ignores_an_armed_escape_and_never_announces_detach() {
    let runtime = tokio_runtime();
    runtime.block_on(async {
        let mut controls = accepted_controls();
        let boundary = std::time::Instant::now();
        controls.armed_at = Some(boundary);
        assert!(matches!(
            controls.state.on_interrupt(),
            InterruptAction::SendCancel(_)
        ));
        assert!(!controls.can_esc_detach(boundary + Duration::from_millis(10)));
        assert_eq!(
            controls.announcement(),
            ControlAnnouncement::ForegroundEscUnavailable
        );
    });
}

fn successful_snapshot() -> ExecutionJobSnapshot {
    let mut snapshot: ExecutionJobSnapshot = decode_execution_json(
        include_bytes!("../../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap();
    snapshot.summary.state = ExecutionJobState::Succeeded;
    snapshot.summary.result_ids = vec![RESULT_ID.to_owned()];
    snapshot
}

#[test]
fn local_download_failure_retains_authoritative_terminal_observation() {
    let snapshot = successful_snapshot();
    let result = download_failed_with_succeeded_job(
        &snapshot,
        "destination_exists",
        "Destination already exists",
        None,
        3,
    );
    let envelope = serde_json::to_value(result.outcome).unwrap();
    assert_eq!(result.exit_code, 16);
    assert_eq!(envelope["job_id"], snapshot.summary.job_id.as_str());
    assert_eq!(envelope["data"]["state"], "succeeded");
    assert_eq!(
        envelope["data"]["result_ids"],
        serde_json::json!([RESULT_ID])
    );
    assert_eq!(
        envelope["observation"],
        serde_json::json!({
            "transport": "polling",
            "stale": false,
            "end_reason": "terminal",
            "reconnect_attempts": 3,
        })
    );
}

#[test]
fn completed_download_preserves_result_identity_and_reconnect_count() {
    let snapshot = successful_snapshot();
    let job_id = snapshot.summary.job_id.as_str();
    let report = DownloadReport {
        result_id: RESULT_ID.to_owned(),
        job_id: job_id.to_owned(),
        attempt_id: "attempt".to_owned(),
        publication_id: "publication".to_owned(),
        complete: true,
        files: Vec::new(),
    };
    let result = download_succeeded(&snapshot, &[report], 2);
    let envelope = serde_json::to_value(result.outcome).unwrap();
    assert_eq!(result.exit_code, 0);
    assert_eq!(envelope["job_id"], job_id);
    assert_eq!(
        envelope["data"]["result_ids"],
        serde_json::json!([RESULT_ID])
    );
    assert_eq!(envelope["data"]["downloads"][0]["result_id"], RESULT_ID);
    assert_eq!(
        envelope["observation"],
        serde_json::json!({
            "transport": "polling",
            "stale": false,
            "end_reason": "terminal",
            "reconnect_attempts": 2,
        })
    );
}

#[test]
fn exit_before_submission_has_no_observation() {
    let result = before_send_interrupted();
    let envelope = serde_json::to_value(result.outcome).unwrap();
    assert_eq!(result.exit_code, 18);
    assert_eq!(envelope["accepted"], false);
    assert!(envelope.get("observation").is_none());
}

#[test]
fn uncertain_acceptance_has_no_observation() {
    let record = PendingExecutionRecord {
        record_version: "1.1".into(),
        sub_id: SubmissionId::parse("sub_11111111111111111111111111111111").unwrap(),
        installation_id: InstallationId::parse("ins_11111111111111111111111111111111").unwrap(),
        client_id: ClientId::parse("cli_11111111111111111111111111111111").unwrap(),
        operation: "jobs.submit".into(),
        key: IdempotencyKey::parse("esc-regression-key").unwrap(),
        job_contract: JOB_CONTRACT.into(),
        request_body_utf8: None,
        source_job_id: None,
        input_identities: Vec::new(),
        receipt: None,
    };
    let result = pre_receipt_uncertain(&record);
    let envelope = serde_json::to_value(result.outcome).unwrap();
    assert_eq!(result.exit_code, 15);
    assert_eq!(envelope["error"]["category"], "submission_uncertain");
    assert_eq!(envelope["data"]["sub_id"], record.sub_id.as_str());
    assert!(envelope.get("observation").is_none());
}
