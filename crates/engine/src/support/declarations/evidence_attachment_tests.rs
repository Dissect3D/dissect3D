//! Catalog evidence attachment checks in the default engine test graph.

use super::*;
use serde_json::{Value as Json, json};

const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/evidence_attachment_v1.json");
const SUPPORT: &str = "test.mesh-copy@fixture-r1";
const RUNTIME: &str = "test.cpu@fixture-r1";

fn receipt() -> Json {
    serde_json::from_slice(FIXTURE).unwrap()
}

fn package(receipts: &[&[u8]]) -> ControlledPackage {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/support-discovery");
    let mut index: Json =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).unwrap()).unwrap();
    let entries = index["documents"].as_array_mut().unwrap();
    let mut document_bytes = Vec::new();
    for (position, entry) in entries.iter_mut().enumerate() {
        let kind = entry["kind"].as_str().unwrap();
        let mut bytes = std::fs::read(root.join(format!("{kind}-{position}.json"))).unwrap();
        if kind == "runtime" && entry["ref"] == RUNTIME {
            let mut runtime: Json = serde_json::from_slice(&bytes).unwrap();
            let component = "3".repeat(64);
            runtime["realization"] = json!({
                "kind":"curated_bundle",
                "python_spec":{
                    "version":"3.11.9", "abi":"cp311",
                    "architecture":"x86_64-pc-windows-msvc", "sha256":component
                },
                "components":[{
                    "role":"bundle", "name":"bundle", "provider_id":"maintainers",
                    "source_uri":"https://example.invalid/b.zip", "filename":"b.zip",
                    "version":"1.0.0", "sha256":component, "byte_length":1,
                    "license_id":"mit", "provenance":"controlled fixture"
                }],
                "accelerator_target":{
                    "kind":"nvidia_cuda", "os":"windows", "arch":"x86_64",
                    "min_driver_version":"550.54"
                },
                "verify_probes":[]
            });
            bytes = serde_json::to_vec(&runtime).unwrap();
            bytes.push(b'\n');
            entry["sha256"] = json!(super::super::digest(&bytes));
            entry["byte_length"] = json!(bytes.len());
        }
        document_bytes.push(bytes);
    }
    for (position, bytes) in receipts.iter().enumerate() {
        entries.push(json!({
            "kind":"evidence_attachment", "ref":format!("evidence@{position}"),
            "sha256":super::super::digest(bytes), "byte_length":bytes.len()
        }));
        document_bytes.push(bytes.to_vec());
    }
    ControlledPackage {
        index_bytes: serde_json::to_vec(&index).unwrap(),
        document_bytes,
    }
}

#[test]
fn pinned_receipt_bytes_attach_without_changing_the_support_digest() {
    let baseline = build_catalog(vec![package(&[])], DiscoveryLimits::default()).unwrap();
    let attached = build_catalog(vec![package(&[FIXTURE])], DiscoveryLimits::default()).unwrap();
    assert_ne!(baseline.revision, attached.revision);
    assert_eq!(attached.evidence_attachments().len(), 1);
    assert_eq!(
        attached.models[SUPPORT].document_sha256,
        baseline.models[SUPPORT].document_sha256
    );
    assert_eq!(
        attached.models[SUPPORT].document_sha256,
        receipt()["support_doc_sha256"]
    );
}

#[test]
fn receipt_refuses_an_open_shape_or_a_mismatched_declaration() {
    for (path, replacement) in [
        ("/receipt_version", json!("99.0")),
        ("/support_ref", json!("missing@r1")),
        ("/runtime_ref", json!("missing@r1")),
        ("/support_doc_sha256", json!("1".repeat(64))),
        ("/runtime_doc_sha256", json!("1".repeat(64))),
        ("/variant", json!("missing")),
        ("/task_version", json!("2.0")),
        ("/adapter/id", json!("different.adapter")),
        (
            "/adapter",
            json!(["test.adapter", "1", "0".repeat(64), "1.0"]),
        ),
        ("/asset_digests", json!(["1".repeat(64)])),
        ("/runtime_component_digests", json!([])),
        ("/host_scope/os", json!("macos")),
        ("/host_scope/pci_device_id", json!("0x0")),
        ("/conformance_kit_version", json!("01.3")),
        ("/observed_at", json!("2026-02-30T00:00:00Z")),
        ("/required_checks/declaration_validity", json!("fail")),
    ] {
        let mut invalid = receipt();
        *invalid.pointer_mut(path).unwrap() = replacement;
        assert_invalid(&invalid);
    }
    let mut missing = receipt();
    missing["required_checks"]
        .as_object_mut()
        .unwrap()
        .remove("declaration_validity");
    assert_invalid(&missing);
    let mut extra = receipt();
    extra["host_scope"]["physical_uuid"] = json!("private");
    assert_invalid(&extra);
    let mut unknown_check = receipt();
    unknown_check["required_checks"]["unknown_check"] = json!("pass");
    assert_invalid(&unknown_check);
    let mut extra = receipt();
    extra["conformance_report_version"] = json!("1.0");
    assert_invalid(&extra);
}

fn assert_invalid(receipt: &Json) {
    let bytes = serde_json::to_vec(receipt).unwrap();
    assert!(
        matches!(
            build_catalog(vec![package(&[&bytes])], DiscoveryLimits::default()),
            Err(CatalogError::InvalidPackage)
        ),
        "accepted {receipt}"
    );
}

#[test]
fn duplicate_association_and_existing_limits_refuse_intake() {
    let mut newer = receipt();
    newer["observed_at"] = json!("2026-12-15T00:00:00Z");
    newer["host_scope"]["pci_vendor_id"] = json!("0x10DE");
    let bytes = serde_json::to_vec(&newer).unwrap();
    assert!(matches!(
        build_catalog(
            vec![package(&[FIXTURE, &bytes])],
            DiscoveryLimits::default()
        ),
        Err(CatalogError::ConflictingIdentity)
    ));
    let attached = package(&[FIXTURE]);
    let total =
        attached.index_bytes.len() + attached.document_bytes.iter().map(Vec::len).sum::<usize>();
    let limits = DiscoveryLimits {
        catalog_bytes_max: total - 1,
        ..DiscoveryLimits::default()
    };
    assert!(matches!(
        build_catalog(vec![attached], limits),
        Err(CatalogError::LimitExceeded)
    ));
}
