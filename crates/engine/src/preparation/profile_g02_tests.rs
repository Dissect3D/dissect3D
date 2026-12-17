use super::evidence_tests::{assert_gate_matrix, load_profiles};

#[test]
fn s_g02_02_legacy_evidence_does_not_authorize_ordinary_use() {
    let catalog = load_profiles(|_| {}).expect("readable legacy catalog");
    let mut host = windows_host("552.0");
    host.hardware_class = Some(hardware());
    assert_gate_matrix_on_host(
        "legacy profile with textual passing evidence",
        &catalog,
        ("dissect3d.test.mesh-copy", "1.0"),
        [false; 3],
        host,
    );
}

use super::evidence_tests::{assert_gate_matrix_on_host, load_profiles_with_receipt, windows_host};
use crate::support::evidence::{ConformanceValidityEffect, HardwareClass, evaluate_kit_validity};
use serde_json::{Value, json};

const TASK: (&str, &str) = ("dissect3d.test.mesh-copy", "1.0");

fn hardware() -> HardwareClass {
    serde_json::from_value(
        serde_json::from_slice::<Value>(include_bytes!(
            "../../tests/fixtures/evidence_attachment_v1.json"
        ))
        .unwrap()["host_scope"]
            .clone(),
    )
    .unwrap()
}

#[test]
fn s_g02_02_only_matching_receipt_authorizes_preparation_and_its_exact_task() {
    let cases = [
        ("/host_scope/os_build", json!("19044")),
        ("/host_scope/pci_vendor_id", json!("0x1002")),
        ("/host_scope/pci_device_id", json!("0x2685")),
        ("/host_scope/pci_subsystem_id", json!("0x168110de")),
        ("/host_scope/driver_version", json!("552.1")),
        ("/conformance_kit_version", json!("1.2")),
        ("/conformance_kit_version", json!("2.0")),
    ];
    let mut host = windows_host("552.0");
    host.hardware_class = Some(hardware());
    let catalog = load_profiles_with_receipt(|_| {}, Some(|_: &mut Value| {})).unwrap();
    assert_gate_matrix_on_host(
        "matching receipt",
        &catalog,
        TASK,
        [true, false, true],
        host.clone(),
    );
    assert_gate_matrix_on_host(
        "unmatched task version",
        &catalog,
        (TASK.0, "2.0"),
        [true, false, false],
        host.clone(),
    );
    assert_gate_matrix_on_host(
        "unmatched task ID",
        &catalog,
        ("test.other", "1.0"),
        [true, false, false],
        host.clone(),
    );
    assert_gate_matrix("missing hardware class", &catalog, TASK, [false; 3]);
    for (path, value) in cases {
        let catalog = load_profiles_with_receipt(
            |_| {},
            Some(|receipt: &mut Value| {
                *receipt.pointer_mut(path).unwrap() = value;
            }),
        )
        .unwrap();
        assert_gate_matrix_on_host(path, &catalog, TASK, [false; 3], host.clone());
    }
    let catalog = load_profiles_with_receipt(
        |model| model["tested_profiles"][0]["evidence_ids"] = json!([]),
        Some(|_: &mut Value| {}),
    )
    .unwrap();
    assert_gate_matrix_on_host(
        "no evidence IDs in tested row",
        &catalog,
        TASK,
        [false; 3],
        host,
    );
}

#[test]
fn s_g02_02_receipt_intake_refuses_mismatched_bindings_and_failed_checks() {
    for (path, value) in [
        ("/support_doc_sha256", json!("a".repeat(64))),
        ("/runtime_doc_sha256", json!("b".repeat(64))),
        ("/variant", json!("other")),
        ("/task_version", json!("2.0")),
        ("/task_id", json!("test.other")),
        ("/adapter/sha256", json!("a".repeat(64))),
        ("/runtime_component_digests/0", json!("a".repeat(64))),
        ("/required_checks/cancellation_and_cleanup", json!("fail")),
    ] {
        let catalog = load_profiles_with_receipt(
            |_| {},
            Some(|receipt: &mut Value| {
                *receipt.pointer_mut(path).unwrap() = value;
            }),
        );
        assert!(catalog.is_err(), "accepted {path}");
    }
}

#[test]
fn kit_version_uses_strict_major_and_minor_fields() {
    use ConformanceValidityEffect::*;
    for (recorded, expected) in [
        ("1.3", Valid),
        ("1.2", RevalidationRequired),
        ("1.30", RevalidationRequired),
        ("2.0", Invalidated),
        ("1.03", Invalidated),
        ("1.3.0", Invalidated),
        (" 1.3", Invalidated),
        ("1.3\n", Invalidated),
    ] {
        assert_eq!(
            evaluate_kit_validity(recorded, "1.3"),
            expected,
            "{recorded:?}"
        );
    }
}
