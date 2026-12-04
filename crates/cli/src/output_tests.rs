use super::*;

#[test]
fn model_and_task_show_render_task_shape_and_keep_raw_json() {
    let binding = serde_json::json!({
        "task": {"id": "fixture.parts", "version": "1.0"},
        "task_shape": "image_part_count",
        "input_schema": {"id": "fixture.input"}
    });
    for (command, data) in [
        (
            "models show",
            serde_json::json!({"item":{"declaration":{"tasks":[binding]}}}),
        ),
        (
            "tasks show",
            serde_json::json!({"item":{"bindings":[{"binding":binding}]}}),
        ),
    ] {
        let raw = serde_json::value::to_raw_value(&data).unwrap();
        let report = CommandOutcome::success_raw(command, raw);
        let rendered = human_success(&report);
        assert!(rendered.starts_with("fixture.parts@1.0  task_shape: image_part_count\n"));
        assert!(rendered.contains("fixture.input"));
        assert_eq!(serde_json::to_value(&report).unwrap()["data"], data);
    }
}
#[test]
fn inspection_output_preserves_exact_decimal_tokens() {
    let raw = serde_json::value::RawValue::from_string(
        r#"{"effective_parameters":{"scale":1.000000000000000000000001}}"#.into(),
    )
    .unwrap();
    let outcome = CommandOutcome::success_raw("jobs show", raw);
    let encoded = serde_json::to_string(&outcome).unwrap();
    assert!(encoded.contains("1.000000000000000000000001"));
    assert!(encoded.contains("\"accepted\":null"));
}
#[test]
fn human_shutdown_timeout_keeps_known_acceptance_and_operation() {
    let outcome = CommandOutcome::failure_with_context(
        "engine stop",
        ErrorInfo::new("shutdown_unconfirmed", "Engine exit not confirmed"),
        Some(serde_json::json!(true)),
        Some("op_0123456789abcdef0123456789abcdef".to_owned()),
        Some(serde_json::json!({"process_exit_confirmed":false})),
    );
    let rendered = human_failure(&outcome);
    assert!(rendered.contains("accepted: true"));
    assert!(rendered.contains("op_0123456789abcdef0123456789abcdef"));
    assert!(rendered.contains("\"process_exit_confirmed\": false"));
}
#[test]
fn job_id_is_lifted_to_top_level_envelope_when_present_in_data() {
    let outcome = CommandOutcome::success(
        "run",
        serde_json::json!({
            "job_id": "job_0123456789abcdef0123456789abcdef",
            "state": "succeeded"
        }),
    )
    .with_accepted(serde_json::json!(true));
    let encoded: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&outcome).unwrap()).unwrap();
    assert_eq!(
        encoded["job_id"],
        serde_json::json!("job_0123456789abcdef0123456789abcdef")
    );
    assert_eq!(encoded["accepted"], serde_json::json!(true));
    let plain = CommandOutcome::success("engine status", serde_json::json!({"running": true}));
    let plain_encoded: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&plain).unwrap()).unwrap();
    assert!(plain_encoded.get("job_id").is_none());
}

fn observation(end_reason: ObservationEndReason, stale: bool) -> ObservationMetadata {
    ObservationMetadata {
        transport: ObservationTransport::Polling,
        stale,
        end_reason,
        reconnect_attempts: 2,
    }
}

#[test]
fn observation_metadata_serializes_closed_cr_cs_05_values() {
    let transports = [
        (ObservationTransport::Polling, "polling"),
        (ObservationTransport::Sse, "sse"),
        (
            ObservationTransport::SseFallbackPolling,
            "sse_fallback_polling",
        ),
    ];
    for (transport, expected) in transports {
        assert_eq!(serde_json::to_value(transport).unwrap(), expected);
    }
    let reasons = [
        (ObservationEndReason::Terminal, "terminal"),
        (ObservationEndReason::EscDetached, "esc_detached"),
        (
            ObservationEndReason::CancelWaitDetached,
            "cancel_wait_detached",
        ),
        (
            ObservationEndReason::ObservationTimeout,
            "observation_timeout",
        ),
        (ObservationEndReason::Interrupted, "interrupted"),
        (
            ObservationEndReason::ReconnectExhausted,
            "reconnect_exhausted",
        ),
        (ObservationEndReason::Unauthorized, "unauthorized"),
        (ObservationEndReason::Incompatible, "incompatible"),
        (ObservationEndReason::NotFound, "not_found"),
        (
            ObservationEndReason::ObservationFailed,
            "observation_failed",
        ),
    ];
    for (reason, expected) in reasons {
        assert_eq!(serde_json::to_value(reason).unwrap(), expected);
    }
    let encoded =
        serde_json::to_value(observation(ObservationEndReason::EscDetached, true)).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({
            "transport": "polling",
            "stale": true,
            "end_reason": "esc_detached",
            "reconnect_attempts": 2
        })
    );
}

#[test]
fn observation_is_omitted_unless_attached() {
    let plain = CommandOutcome::success("jobs show", serde_json::json!({"state": "running"}));
    let value = serde_json::to_value(&plain).unwrap();
    assert!(value.get("observation").is_none());
    let observed = CommandOutcome::success("jobs watch", serde_json::json!({"state": "succeeded"}))
        .with_observation(observation(ObservationEndReason::Terminal, false));
    let value = serde_json::to_value(&observed).unwrap();
    assert_eq!(value["observation"]["end_reason"], "terminal");
    assert_eq!(value["observation"]["stale"], false);
}

#[test]
fn raw_failure_data_lifts_top_level_job_id_losslessly() {
    let raw = serde_json::value::RawValue::from_string(
        r#"{"job_id":"job_0123456789abcdef0123456789abcdef","scale":1.000000000000000000000001}"#
            .into(),
    )
    .unwrap();
    let outcome = CommandOutcome::failure_with_context(
        "jobs watch",
        ErrorInfo::new("engine_unavailable", "Engine unavailable"),
        None,
        None,
        None,
    )
    .with_raw_data(Some(raw));
    let encoded = serde_json::to_string(&outcome).unwrap();
    assert!(encoded.contains("1.000000000000000000000001"));
    let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(value["job_id"], "job_0123456789abcdef0123456789abcdef");
}

#[test]
fn explicit_job_id_is_not_overwritten_by_raw_data() {
    let raw = serde_json::value::RawValue::from_string(r#"{"job_id":"job_other"}"#.into()).unwrap();
    let outcome = CommandOutcome::failure("run", ErrorInfo::new("foreground_detached", "Detached"))
        .with_job_id("job_0123456789abcdef0123456789abcdef")
        .with_raw_data(Some(raw));
    let value = serde_json::to_value(&outcome).unwrap();
    assert_eq!(value["job_id"], "job_0123456789abcdef0123456789abcdef");
}

#[test]
fn human_failure_renders_every_warning() {
    let outcome = CommandOutcome::failure(
        "jobs wait",
        ErrorInfo::new("observation_timeout", "Observation timed out"),
    )
    .with_warnings(vec![
        "last_known_state_may_be_stale".to_owned(),
        "second\nforged".to_owned(),
    ]);
    let rendered = human_failure(&outcome);
    assert!(rendered.contains("warning: last_known_state_may_be_stale"));
    assert!(rendered.contains("warning: second\\u000Aforged"));
    assert!(!rendered.contains("second\nforged"));
}

#[test]
fn escape_terminal_field_escapes_newlines_controls_and_bidi() {
    assert_eq!(escape_terminal_field("a\nb"), "a\\u000Ab");
    assert_eq!(escape_terminal_field("a\rb"), "a\\u000Db");
    assert_eq!(escape_terminal_field("\x1b[31m"), "\\u001B[31m");
    assert_eq!(escape_terminal_field("\x7f"), "\\u007F");
    assert_eq!(escape_terminal_field("\u{0085}"), "\\u0085");
    assert_eq!(
        escape_terminal_field("\u{202E}x\u{2066}"),
        "\\u202Ex\\u2066"
    );
    assert_eq!(
        escape_terminal_field("plain job_01 état"),
        "plain job_01 état"
    );
}

#[test]
fn human_failure_escapes_each_field_before_joining_lines() {
    let outcome = CommandOutcome::failure_with_context(
        "engine stop",
        ErrorInfo::new("shutdown_unconfirmed", "line1\nforged: true"),
        None,
        Some("op_1\r\nforged".to_owned()),
        None,
    );
    let rendered = human_failure(&outcome);
    assert_eq!(rendered.lines().count(), 2, "{rendered}");
    assert!(rendered.contains("line1\\u000Aforged: true"));
    assert!(rendered.contains("op_1\\u000D\\u000Aforged"));
}

#[test]
fn human_success_escapes_warnings_and_effective_values() {
    let outcome = CommandOutcome::success_with_warnings(
        "config show",
        serde_json::json!({
            "effective": {
                "key\nx": {"value": "v\u{202E}", "source": "file\rforged"}
            }
        }),
        vec!["w\nforged".to_owned()],
    );
    let rendered = human_success(&outcome);
    assert_eq!(rendered.lines().count(), 2, "{rendered}");
    assert!(rendered.contains("key\\u000Ax=v\\u202E source=file\\u000Dforged"));
    assert!(rendered.contains("warning: w\\u000Aforged"));
}

#[test]
fn human_success_escapes_next_cursor() {
    let outcome = CommandOutcome::success(
        "jobs list",
        serde_json::json!({"items": [], "truncated": true, "next_cursor": "c1\nforged"}),
    );
    let rendered = human_success(&outcome);
    assert!(
        rendered.contains("Next page cursor: c1\\u000Aforged"),
        "{rendered}"
    );
    assert!(!rendered.contains("c1\nforged"));
}
