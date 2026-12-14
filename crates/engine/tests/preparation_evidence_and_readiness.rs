//! Catalog evidence intake, preparation authorization, and readiness for a specific physical device.

#![expect(
    clippy::expect_used,
    reason = "Outside-in integration test creates disposable catalog fixtures"
)]

use dissect3d_engine::check_controlled_packages;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const RUNTIME_REF: &str = "test.cpu@fixture-r1";
const SUPPORT_REF: &str = "test.mesh-copy@fixture-r1";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture_documents() -> Vec<(String, String, Vec<u8>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/support-discovery");
    let index: Value =
        serde_json::from_slice(&fs::read(root.join("index.json")).expect("fixture index"))
            .expect("index json");
    index["documents"]
        .as_array()
        .expect("documents array")
        .iter()
        .enumerate()
        .map(|(position, entry)| {
            let kind = entry["kind"].as_str().expect("kind").to_owned();
            let reference = entry["ref"].as_str().expect("ref").to_owned();
            let bytes = fs::read(root.join(format!("{kind}-{position}.json")))
                .unwrap_or_else(|_| panic!("fixture for {reference}"));
            (kind, reference, bytes)
        })
        .collect()
}

fn build_package(documents: &[(String, String, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut entries = Vec::new();
    let mut bytes = Vec::new();
    for (kind, reference, encoded) in documents {
        entries.push(json!({
            "kind": kind,
            "ref": reference,
            "sha256": hex(&Sha256::digest(encoded)),
            "byte_length": encoded.len(),
        }));
        bytes.push(encoded.clone());
    }
    let index = json!({
        "schema_version": "1.0",
        "required_features": [],
        "documents": entries,
        "aliases": [],
    });
    vec![(serde_json::to_vec(&index).expect("index json"), bytes)]
}

fn find_doc_mut<'a>(
    docs: &'a mut [(String, String, Vec<u8>)],
    kind: &str,
    reference: &str,
) -> &'a mut Vec<u8> {
    docs.iter_mut()
        .find(|(k, r, _)| k == kind && r == reference)
        .map(|(_, _, bytes)| bytes)
        .unwrap_or_else(|| panic!("missing fixture document {kind}:{reference}"))
}

#[test]
#[ignore = "Requires catalog intake support for external conformance receipts"]
fn catalog_intake_accepts_valid_conformance_receipt() {
    let mut docs = fixture_documents();
    let component_digest = "3".repeat(64);
    {
        let runtime_bytes = find_doc_mut(&mut docs, "runtime", RUNTIME_REF);
        let mut runtime: Value = serde_json::from_slice(runtime_bytes).expect("runtime json");
        runtime["realization"] = json!({
            "kind": "curated_bundle",
            "python_spec": {
                "version": "3.11.9",
                "abi": "cp311",
                "architecture": "x86_64-pc-windows-msvc",
                "sha256": component_digest
            },
            "components": [{
                "role": "bundle",
                "name": "bundle",
                "provider_id": "maintainers",
                "source_uri": "https://example.invalid/b.zip",
                "filename": "b.zip",
                "version": "1.0.0",
                "sha256": component_digest,
                "byte_length": 1,
                "license_id": "mit",
                "provenance": "controlled fixture"
            }],
            "accelerator_target": {
                "kind": "nvidia_cuda",
                "os": "windows",
                "arch": "x86_64",
                "min_driver_version": "550.54"
            },
            "verify_probes": []
        });
        let mut encoded = serde_json::to_vec(&runtime).expect("encode runtime");
        encoded.push(b'\n');
        *runtime_bytes = encoded;
    }

    let runtime_sha = hex(&Sha256::digest(
        find_doc_mut(&mut docs, "runtime", RUNTIME_REF).as_slice(),
    ));
    let support_bytes = find_doc_mut(&mut docs, "support", SUPPORT_REF).clone();
    let support_sha = hex(&Sha256::digest(&support_bytes));
    let support_json: Value = serde_json::from_slice(&support_bytes).expect("support json");
    let adapter = &support_json["adapter"];

    let attachment = json!({
        "receipt_version": "1.0",
        "support_ref": SUPPORT_REF,
        "support_doc_sha256": support_sha,
        "runtime_ref": RUNTIME_REF,
        "runtime_doc_sha256": runtime_sha,
        "variant": "fixture",
        "task_id": "dissect3d.test.mesh-copy",
        "task_version": "1.0",
        "adapter": {
            "id": adapter["id"],
            "revision": adapter["revision"],
            "sha256": adapter["sha256"],
            "interface_version": adapter["interface_version"]
        },
        "asset_digests": [],
        "runtime_component_digests": [component_digest],
        "host_scope": {
            "accelerator_kind": "nvidia_cuda",
            "os": "windows",
            "os_build": "19045",
            "arch": "x86_64",
            "pci_vendor_id": "0x10de",
            "pci_device_id": "0x2684",
            "pci_subsystem_id": "0x168010de",
            "driver_version": "552.0"
        },
        "conformance_kit_version": "1.3",
        "required_checks": {
            "protocol_legality_and_wire_fixtures": "pass",
            "declaration_validity": "pass",
            "admission_rejection": "pass",
            "offline_network_denied": "pass",
            "cancellation_and_cleanup": "pass",
            "part_set_validation": "pass",
            "undeclared_fallback_disabled": "pass",
            "provenance_completeness": "pass"
        },
        "observed_at": "2026-12-14T00:00:00Z"
    });
    let mut encoded = serde_json::to_vec(&attachment).expect("attachment json");
    encoded.push(b'\n');
    docs.push((
        "evidence_attachment".to_owned(),
        "evidence.test.mesh-copy@fixture-r1".to_owned(),
        encoded,
    ));

    let checked = check_controlled_packages(build_package(&docs));
    assert!(
        checked.is_ok(),
        "Catalog intake must accept a valid external conformance receipt; got {checked:?}"
    );
}

#[test]
fn catalog_intake_rejects_malformed_evidence_attachment() {
    let mut docs = fixture_documents();
    let malformed = json!({
        "receipt_version": "99.0",
        "support_ref": "nonexistent.support@1.0"
    });
    let mut encoded = serde_json::to_vec(&malformed).expect("malformed json");
    encoded.push(b'\n');
    docs.push((
        "evidence_attachment".to_owned(),
        "evidence.malformed@1.0".to_owned(),
        encoded,
    ));

    let checked = check_controlled_packages(build_package(&docs));
    assert!(
        checked.is_err(),
        "Unknown attachment version or dangling support_ref must fail catalog intake closed"
    );
}

#[test]
#[ignore = "Requires authorization to match trusted receipts to the live hardware class and requested task"]
fn ordinary_authority_and_discovery_require_matching_trusted_receipt() {}

#[test]
#[ignore = "Requires preparation authorization with explicit evaluation consent and retained replay"]
fn qualification_gate_hard_refusals_and_exact_replay() {}

#[test]
#[ignore = "Requires receipt generation through the installed engine and CLI"]
fn production_conformance_emits_versioned_receipt() {}

#[test]
#[ignore = "Requires readiness to track the verified physical device"]
fn readiness_scope_v2_distinguishes_telemetry_replacement_and_ordinal_move() {}

#[test]
#[ignore = "Requires launch-time verification of the selected device and a native CUDA fixture"]
fn verify_dispatch_and_store_bind_reject_physical_device_swap() {}

#[test]
#[ignore = "Requires a Store that can read both historical and current readiness records"]
fn v3_store_reads_historical_v1_readiness_and_preserves_prior_job_binding() {}
