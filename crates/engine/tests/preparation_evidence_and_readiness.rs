//! Catalog evidence intake, preparation authorization, and readiness for a specific physical device.

#![expect(
    clippy::expect_used,
    reason = "Outside-in integration test creates disposable catalog fixtures"
)]

use dissect3d_engine::{CorePolicy, Store, check_controlled_packages};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const RUNTIME_REF: &str = "test.cpu@fixture-r1";
const SUPPORT_REF: &str = "test.mesh-copy@fixture-r1";
const GOLDEN_RECEIPT: &[u8] = include_bytes!("fixtures/evidence_attachment_v1.json");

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

fn fixture_docs_with_cuda_realization() -> (Vec<(String, String, Vec<u8>)>, Value) {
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
        "conformance_kit_version": "1.4",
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
    (docs, attachment)
}

#[test]
fn catalog_intake_accepts_valid_conformance_receipt() {
    let (mut docs, attachment) = fixture_docs_with_cuda_realization();
    let support_sha_before = hex(&Sha256::digest(
        find_doc_mut(&mut docs, "support", SUPPORT_REF).as_slice(),
    ));
    let mut encoded = serde_json::to_vec(&attachment).expect("attachment json");
    encoded.push(b'\n');
    docs.push((
        "evidence_attachment".to_owned(),
        "evidence.test.mesh-copy@fixture-r1".to_owned(),
        encoded,
    ));

    let checked = check_controlled_packages(build_package(&docs))
        .expect("Catalog intake must accept a valid external conformance receipt");
    let support_sha_after = hex(&Sha256::digest(
        find_doc_mut(&mut docs, "support", SUPPORT_REF).as_slice(),
    ));
    assert_eq!(
        support_sha_before, support_sha_after,
        "external evidence_attachment must not mutate support_doc_sha256"
    );
    assert!(
        checked.models.iter().any(|m| m.support_ref == SUPPORT_REF),
        "validated catalog must retain the support declaration"
    );
}

#[test]
fn catalog_intake_rejects_malformed_evidence_attachment() {
    // 1. Unknown attachment version and dangling support_ref.
    {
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
        assert!(
            check_controlled_packages(build_package(&docs)).is_err(),
            "Unknown attachment version or dangling support_ref must fail catalog intake closed"
        );
    }

    // 2. Duplicate attachment association fails intake closed.
    {
        let (mut docs, attachment) = fixture_docs_with_cuda_realization();
        let mut encoded = serde_json::to_vec(&attachment).expect("attachment json");
        encoded.push(b'\n');
        docs.push((
            "evidence_attachment".to_owned(),
            "evidence.dup.a@1.0".to_owned(),
            encoded.clone(),
        ));
        docs.push((
            "evidence_attachment".to_owned(),
            "evidence.dup.b@1.0".to_owned(),
            encoded,
        ));
        assert!(
            check_controlled_packages(build_package(&docs)).is_err(),
            "Duplicate evidence_attachment association must fail catalog intake closed"
        );
    }

    // 3. Mismatched support_doc_sha256, mismatched runtime_doc_sha256, or non-passing check.
    for (label, pointer, mutated) in [
        (
            "support_doc_sha256",
            "/support_doc_sha256",
            json!("a".repeat(64)),
        ),
        (
            "runtime_doc_sha256",
            "/runtime_doc_sha256",
            json!("b".repeat(64)),
        ),
        (
            "non_passing_check",
            "/required_checks/cancellation_and_cleanup",
            json!("fail"),
        ),
    ] {
        let (mut docs, mut attachment) = fixture_docs_with_cuda_realization();
        *attachment.pointer_mut(pointer).expect("valid pointer") = mutated;
        let mut encoded = serde_json::to_vec(&attachment).expect("attachment json");
        encoded.push(b'\n');
        docs.push((
            "evidence_attachment".to_owned(),
            format!("evidence.bad.{label}@1.0"),
            encoded,
        ));
        assert!(
            check_controlled_packages(build_package(&docs)).is_err(),
            "Invalid attachment ({label}) must fail catalog intake closed"
        );
    }
}

/// Verifies the golden `evidence_attachment_v1.json` receipt structure against
/// Rust catalog intake and confirms refusal of subset, failed, extra-field,
/// malformed-kit, and mismatched-digest receipts. Kit-version applicability for
/// ordinary authority is covered by `ordinary_authority_and_discovery_require_matching_trusted_receipt`.
///
/// End-to-end receipt emission through an installed engine and CLI on a real
/// hardware profile is covered separately during hardware-profile qualification.
#[test]
fn production_conformance_emits_versioned_receipt() {
    let golden: Value = serde_json::from_slice(GOLDEN_RECEIPT).expect("golden receipt json");
    assert_eq!(golden["receipt_version"], "1.0");
    assert_eq!(golden["conformance_kit_version"], "1.3");
    assert_eq!(
        golden["required_checks"]
            .as_object()
            .expect("required_checks object")
            .len(),
        8
    );

    // Rebind golden receipt to our live fixture document hashes and confirm Rust intake accepts it.
    let (mut docs, expected) = fixture_docs_with_cuda_realization();
    let mut rebound = golden.clone();
    rebound["support_doc_sha256"] = expected["support_doc_sha256"].clone();
    rebound["runtime_doc_sha256"] = expected["runtime_doc_sha256"].clone();
    rebound["adapter"] = expected["adapter"].clone();
    let mut encoded = serde_json::to_vec(&rebound).expect("rebound receipt json");
    encoded.push(b'\n');
    docs.push((
        "evidence_attachment".to_owned(),
        "evidence.golden.parity@1.0".to_owned(),
        encoded,
    ));
    assert!(
        check_controlled_packages(build_package(&docs)).is_ok(),
        "Golden receipt rebound to exact fixture digests must pass catalog intake"
    );

    // Negative controls: subset checks, failed check, unknown field, mismatched adapter/component digest.
    for (label, mutate) in [
        (
            "subset_checks",
            Box::new(|v: &mut Value| {
                v["required_checks"]
                    .as_object_mut()
                    .expect("checks")
                    .remove("provenance_completeness");
            }) as Box<dyn FnOnce(&mut Value)>,
        ),
        (
            "failed_check",
            Box::new(|v: &mut Value| {
                v["required_checks"]["offline_network_denied"] = json!("fail");
            }),
        ),
        (
            "extra_field",
            Box::new(|v: &mut Value| {
                v["detached_report"] = json!(true);
            }),
        ),
        (
            "mismatched_adapter_digest",
            Box::new(|v: &mut Value| {
                v["adapter"]["sha256"] = json!("f".repeat(64));
            }),
        ),
        (
            "mismatched_component_digest",
            Box::new(|v: &mut Value| {
                v["runtime_component_digests"] = json!(["e".repeat(64)]);
            }),
        ),
        (
            "malformed_kit_version",
            Box::new(|v: &mut Value| {
                v["conformance_kit_version"] = json!("not-a-kit-version");
            }),
        ),
    ] {
        let (mut docs, expected) = fixture_docs_with_cuda_realization();
        let mut mutated = golden.clone();
        mutated["support_doc_sha256"] = expected["support_doc_sha256"].clone();
        mutated["runtime_doc_sha256"] = expected["runtime_doc_sha256"].clone();
        mutated["adapter"] = expected["adapter"].clone();
        mutate(&mut mutated);
        let mut encoded = serde_json::to_vec(&mutated).expect("mutated receipt json");
        encoded.push(b'\n');
        docs.push((
            "evidence_attachment".to_owned(),
            format!("evidence.refuse.{label}@1.0"),
            encoded,
        ));
        assert!(
            check_controlled_packages(build_package(&docs)).is_err(),
            "Refusal control ({label}) must fail catalog intake"
        );
    }
}

// Build the engine library test host with `cargo test -p dissect3d-engine --lib --locked --no-run`.
// Set DISSECT3D_EVIDENCE_READINESS_TEST_HOST to the emitted executable and run this
// integration target with `--include-ignored --test-threads=1 --nocapture`.
fn run_controlled_scenario(scenario: &str) -> Result<(), Box<dyn std::error::Error>> {
    let provider = std::env::var_os("DISSECT3D_EVIDENCE_READINESS_TEST_HOST")
        .ok_or("set DISSECT3D_EVIDENCE_READINESS_TEST_HOST to the engine library test binary")?;
    let log = tempfile::NamedTempFile::new()?;
    let output = log.reopen()?;
    let mut child = Command::new(provider)
        .args([
            "--ignored",
            "--exact",
            "preparation::tests::evidence_and_readiness_scenarios::run_evidence_and_readiness_scenario",
            "--nocapture",
        ])
        .env("DISSECT3D_EVIDENCE_READINESS_SCENARIO", scenario)
        .stderr(Stdio::from(output.try_clone()?))
        .stdout(Stdio::from(output))
        .spawn()?;
    let limit = Instant::now() + Duration::from_secs(180);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }
        if Instant::now() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(
                format!("{scenario} timed out: {}", fs::read_to_string(log.path())?).into(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = fs::read_to_string(log.path())?;
    assert!(
        status.success() && output.contains(&format!("{scenario} completed")),
        "{scenario}: {status}\n{output}"
    );
    eprintln!("{output}");
    Ok(())
}

macro_rules! evidence_readiness_scenario {
    ($name:ident, $scenario:literal) => {
        #[test]
        #[ignore = "requires DISSECT3D_EVIDENCE_READINESS_TEST_HOST (engine library test binary)"]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            run_controlled_scenario($scenario)
        }
    };
}

// Ordinary catalog authority and authenticated discovery.
evidence_readiness_scenario!(
    ordinary_authority_and_discovery_require_matching_trusted_receipt,
    "ordinary-catalog-authority"
);

// Evaluation refusal, hard compatibility/integrity refusals, and exact replay.
evidence_readiness_scenario!(
    qualification_gate_hard_refusals_and_exact_replay,
    "evaluation-refusal-and-replay"
);

// Physical-device-bound readiness scope v2.
evidence_readiness_scenario!(
    readiness_scope_v2_distinguishes_telemetry_replacement_and_ordinal_move,
    "readiness-scope-v2"
);

// Verify, queued dispatch, and Store launch-bind refusal on physical device swap.
// Live NVML PCI/UUID probing and CUDA worker start-gate device checks require NVIDIA hardware.
evidence_readiness_scenario!(
    verify_dispatch_and_store_bind_reject_physical_device_swap,
    "verify-dispatch-and-bind-refusal"
);

// Store v3 dual-version v1/v2 readiness reading, reverify/prior-job preservation,
// and expected-v2 pre-RW zero-write preflight refusal.
#[test]
#[ignore = "requires DISSECT3D_EVIDENCE_READINESS_TEST_HOST (engine library test binary)"]
fn v3_store_reads_historical_v1_readiness_and_preserves_prior_job_binding()
-> Result<(), Box<dyn std::error::Error>> {
    let provider = std::env::var_os("DISSECT3D_EVIDENCE_READINESS_TEST_HOST")
        .ok_or("set DISSECT3D_EVIDENCE_READINESS_TEST_HOST to the engine library test binary")?;
    let preflight = Command::new(&provider)
        .args([
            "--exact",
            "store::preparation_v3_tests::expected_v2_preflight_refuses_a_real_v3_without_changing_database_or_sidecars",
            "--nocapture",
        ])
        .output()?;
    let preflight_stdout = String::from_utf8_lossy(&preflight.stdout);
    assert!(
        preflight.status.success() && preflight_stdout.contains("1 passed"),
        "expected-v2 preflight witness must run and pass 1 test: {preflight_stdout}\n{}",
        String::from_utf8_lossy(&preflight.stderr)
    );
    run_controlled_scenario("v3-store-v1-v2-readiness-and-downgrade")
}

/// Native Windows pinned-v2 downgrade check:
/// initializes a real `SCHEMA_VERSION = 3` Store root, snapshots `metadata.sqlite3`,
/// `-wal`, and `-shm`, launches a pinned `SCHEMA_VERSION = 2` `dissect3d-engine.exe`
/// outside a Windows Job Object (`DISSECT3D_PINNED_V2_ENGINE_BIN`), and asserts
/// non-zero refusal, absence of `run/endpoint.json`, and byte-identical Store files.
#[test]
#[ignore = "requires DISSECT3D_PINNED_V2_ENGINE_BIN pointing to a pinned schema-v2 engine binary outside a Windows Job Object"]
fn native_windows_pinned_v2_binary_refuses_v3_store_without_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let v2_binary = std::env::var_os("DISSECT3D_PINNED_V2_ENGINE_BIN").ok_or(
        "set DISSECT3D_PINNED_V2_ENGINE_BIN to a pinned SCHEMA_VERSION=2 engine executable",
    )?;
    let temp = tempfile::tempdir()?;
    let data_root = temp.path().join("engine");

    // Initialize a real v3 Store root and close it cleanly before invoking the pinned v2 binary.
    {
        let owned = OwnedRoot::create_private(&data_root, RootPurpose::EngineData)
            .expect("create private data root");
        let lease = AuthorityLease::acquire(&owned).expect("acquire initial authority lease");
        let store = Store::open(owned, lease, &CorePolicy::default()).expect("open v3 store");
        let _identity = store.identity().expect("read v3 store identity");
    }

    let protected = [
        "metadata.sqlite3",
        "metadata.sqlite3-wal",
        "metadata.sqlite3-shm",
    ];
    let snapshot = || {
        protected.map(|name| {
            let path = data_root.join(name);
            fs::read(path).ok()
        })
    };
    let before = snapshot();
    assert!(
        before[0].is_some(),
        "v3 Store must initialize metadata.sqlite3 before pinned-v2 downgrade check"
    );

    let output = Command::new(&v2_binary)
        .args(["--data-root"])
        .arg(&data_root)
        .output()?;
    assert!(
        !output.status.success(),
        "Pinned schema-v2 binary must refuse a v3 Store; exited with {}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let diagnostics =
        fs::read_to_string(data_root.join("run/diagnostics.json")).unwrap_or_default();
    assert!(
        stderr.contains("persistence_unavailable")
            || diagnostics.contains("persistence_unavailable"),
        "Refusal must record persistence_unavailable (store incompatibility), not an unrelated launch failure.\nstderr: {stderr}\ndiagnostics: {diagnostics}"
    );
    assert!(
        !data_root.join("run/endpoint.json").exists(),
        "Refused v2 binary must not publish run/endpoint.json"
    );
    assert_eq!(
        snapshot(),
        before,
        "Pinned schema-v2 binary must not mutate metadata.sqlite3, -wal, or -shm on refusal"
    );
    Ok(())
}
