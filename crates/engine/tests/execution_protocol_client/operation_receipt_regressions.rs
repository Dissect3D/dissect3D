use super::*;

const OPERATION: &str = "op_0123456789abcdef0123456789abcdef";
const INPUT: &str = "inp_22222222222222222222222222222222";

fn snapshot(kind: &str, target: Value, state: &str, phase: &str) -> Value {
    json!({
        "api_version":"1.0", "operation_id":OPERATION, "kind":kind, "target":target,
        "state":state, "phase":phase, "created_at_ms":1, "updated_at_ms":2, "error":null,
    })
}

fn operation_reply(snapshot: &Value) -> Reply {
    Reply {
        path: format!("/v1/operations/{OPERATION}"),
        body: serde_json::to_vec(snapshot).unwrap(),
        media: "application/json",
        digest: String::new(),
        filename: None,
    }
}

#[tokio::test]
async fn show_returns_both_deletion_kinds_with_one_read() {
    for (kind, target) in [
        (
            "results.delete",
            json!({"kind":"result","result_id":RESULT}),
        ),
        (
            "storage.inputs.delete",
            json!({"kind":"input","input_id":INPUT}),
        ),
    ] {
        let receipt = snapshot(kind, target, "succeeded", "delete_committed");
        let output = command(
            &["--json", "operations", "show", OPERATION],
            vec![operation_reply(&receipt)],
        )
        .await;
        let envelope: Value = serde_json::from_str(&checked(output, 0)).unwrap();
        assert_eq!(envelope["operation_id"], OPERATION);
        assert_eq!(envelope["data"], receipt);
    }
}

#[tokio::test]
async fn show_preserves_shutdown_and_unload_snapshots() {
    for receipt in [
        snapshot(
            "engine.shutdown",
            json!({"kind":"engine","instance_id":"eng_22222222222222222222222222222222"}),
            "succeeded",
            "shutdown_committed",
        ),
        snapshot(
            "models.unload",
            json!({"kind":"all_loaded"}),
            "succeeded",
            "unload_committed",
        ),
    ] {
        let output = command(
            &["--json", "operations", "show", OPERATION],
            vec![operation_reply(&receipt)],
        )
        .await;
        let envelope: Value = serde_json::from_str(&checked(output, 0)).unwrap();
        assert_eq!(envelope["data"], receipt);
    }
}

#[tokio::test]
async fn show_rejects_a_mismatched_deletion_receipt() {
    let matching = snapshot(
        "storage.inputs.delete",
        json!({"kind":"input","input_id":INPUT}),
        "succeeded",
        "delete_committed",
    );
    for (field, value) in [
        ("operation_id", json!("op_99999999999999999999999999999999")),
        ("kind", json!("results.delete")),
    ] {
        let mut mismatched = matching.clone();
        mismatched[field] = value;
        let output = command(
            &["--json", "operations", "show", OPERATION],
            vec![operation_reply(&mismatched)],
        )
        .await;
        let envelope: Value = serde_json::from_str(&checked(output, 5)).unwrap();
        assert_eq!(envelope["error"]["category"], "incompatible");
    }
}

#[tokio::test]
async fn watch_polls_a_deletion_receipt_until_it_is_terminal() {
    let kind = "storage.inputs.delete";
    let target = json!({"kind":"input","input_id":INPUT});
    let running = snapshot(kind, target.clone(), "running", "deleting");
    let succeeded = snapshot(kind, target, "succeeded", "delete_committed");
    let output = command(
        &[
            "--json",
            "operations",
            "watch",
            OPERATION,
            "--observe-timeout-ms",
            "3000",
        ],
        vec![operation_reply(&running), operation_reply(&succeeded)],
    )
    .await;
    let envelope: Value = serde_json::from_str(&checked(output, 0)).unwrap();
    assert_eq!(envelope["operation_id"], OPERATION);
    assert_eq!(envelope["data"], succeeded);
}

#[tokio::test]
async fn watch_keeps_authoritative_deletion_failure_details() {
    let mut failed = snapshot(
        "results.delete",
        json!({"kind":"result","result_id":RESULT}),
        "failed",
        "failed",
    );
    failed["error"] = json!("storage_unavailable");
    let output = command(
        &["--json", "operations", "watch", OPERATION],
        vec![operation_reply(&failed)],
    )
    .await;
    let envelope: Value = serde_json::from_str(&checked(output, 19)).unwrap();
    assert_eq!(envelope["operation_id"], OPERATION);
    assert_eq!(envelope["accepted"], true);
    assert_eq!(envelope["error"]["category"], "delete_failed");
    assert_eq!(envelope["observation"]["end_reason"], "terminal");
    assert_eq!(envelope["observation"]["stale"], false);
    assert_eq!(envelope["data"], failed);
}

#[tokio::test]
async fn watch_still_returns_preparation_snapshots() {
    let mut prepared = snapshot(
        "models.verify",
        json!({"kind":"model","selector":"copy"}),
        "succeeded",
        "verified",
    );
    prepared["findings"] = json!([]);
    prepared["active_realization_id"] = Value::Null;
    prepared["progress"] = Value::Null;
    let output = command(
        &["--json", "operations", "watch", OPERATION],
        vec![operation_reply(&prepared)],
    )
    .await;
    let envelope: Value = serde_json::from_str(&checked(output, 0)).unwrap();
    assert_eq!(envelope["operation_id"], OPERATION);
    assert_eq!(envelope["data"], prepared);
}
