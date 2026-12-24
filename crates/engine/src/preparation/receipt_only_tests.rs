use super::evidence_tests::{
    assert_gate_matrix_on_host, load_profiles, load_profiles_with_receipt, windows_host,
};
use serde_json::{Value, json};

const TASK: (&str, &str) = ("dissect3d.test.mesh-copy", "1.0");

fn without_legacy_records(model: &mut Value) {
    model["tested_profiles"] = json!([]);
    model["evidence"] = json!([]);
}

fn host() -> super::HostFacts {
    let mut host = windows_host("552.0");
    let receipt: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    host.hardware_class = Some(serde_json::from_value(receipt["host_scope"].clone()).unwrap());
    host
}

#[test]
fn pinned_receipt_alone_covers_model_and_exact_task_but_never_standalone_runtime() {
    let catalog =
        load_profiles_with_receipt(without_legacy_records, Some(|_: &mut Value| {})).unwrap();
    assert_gate_matrix_on_host("exact receipt", &catalog, TASK, [true, false, true], host());
    assert_gate_matrix_on_host(
        "other task version",
        &catalog,
        (TASK.0, "2.0"),
        [true, false, false],
        host(),
    );
}

#[test]
fn empty_legacy_lists_cannot_replace_missing_or_inapplicable_receipts() {
    let absent = load_profiles(without_legacy_records).unwrap();
    assert_gate_matrix_on_host("no receipt", &absent, TASK, [false; 3], host());
    for (field, value) in [
        ("/conformance_kit_version", "1.3"),
        ("/host_scope/driver_version", "552.1"),
    ] {
        let catalog = load_profiles_with_receipt(
            without_legacy_records,
            Some(|receipt: &mut Value| *receipt.pointer_mut(field).unwrap() = json!(value)),
        )
        .unwrap();
        assert_gate_matrix_on_host(field, &catalog, TASK, [false; 3], host());
    }
}
