//! Worker resolution limits, interpreter identity, and fallback declarations.

#![expect(
    clippy::expect_used,
    reason = "Outside-in integration test helpers build disposable catalog packages"
)]

use dissect3d_engine::{CatalogCheckError, check_controlled_packages};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const RUNTIME_REF: &str = "test.cpu@fixture-r1";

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

fn mutate_runtime(docs: &mut [(String, String, Vec<u8>)], mutate: impl FnOnce(&mut Value)) {
    let runtime_bytes = docs
        .iter_mut()
        .find(|(kind, reference, _)| kind == "runtime" && reference == RUNTIME_REF)
        .map(|(_, _, bytes)| bytes)
        .expect("fixture runtime document");
    let mut runtime: Value = serde_json::from_slice(runtime_bytes).expect("runtime json");
    mutate(&mut runtime);
    let mut encoded = serde_json::to_vec(&runtime).expect("encode runtime");
    encoded.push(b'\n');
    *runtime_bytes = encoded;
}

fn managed_runtime_realization(version: &str, python_sha: &str, archive_sha: &str) -> Value {
    json!({
        "kind": "hybrid",
        "python_spec": {
            "version": version,
            "abi": "cp311",
            "architecture": "x86_64-pc-windows-msvc",
            "sha256": python_sha
        },
        "components": [
            {
                "role": "interpreter_archive",
                "name": "cpython",
                "provider_id": "maintainers",
                "source_uri": "https://example.invalid/python.tar.gz",
                "filename": "python.tar.gz",
                "version": version,
                "sha256": archive_sha,
                "byte_length": 1,
                "license_id": "psf-2.0",
                "provenance": "controlled fixture"
            },
            {
                "role": "wheel",
                "name": "example_pkg",
                "provider_id": "maintainers",
                "source_uri": "https://example.invalid/example_pkg-1.0.0-py3-none-any.whl",
                "filename": "example_pkg-1.0.0-py3-none-any.whl",
                "version": "1.0.0",
                "sha256": "4".repeat(64),
                "byte_length": 1,
                "license_id": "mit",
                "provenance": "controlled fixture"
            }
        ],
        "accelerator_target": {
            "kind": "nvidia_cuda",
            "os": "windows",
            "arch": "x86_64",
            "min_driver_version": "550.54"
        },
        "verify_probes": []
    })
}

fn set_managed_python_base(runtime: &mut Value, version: &str, sha: &str) {
    runtime["execution_kind"] = json!("managed_python");
    runtime["interpreter"] = json!({ "version": version, "sha256": sha });
    runtime["dependencies"] = json!([{
        "id": "dep_pkg",
        "version": "1.0.0",
        "build": "py3",
        "sha256": "4".repeat(64),
        "source": "https://example.invalid/dep_pkg-1.0.0-py3-none-any.whl",
        "rights_id": "mit_rights"
    }]);
    runtime["rights"] = json!([{
        "id": "mit_rights",
        "component_ids": ["dep_pkg"],
        "license": "MIT",
        "notices": [],
        "source": "https://example.invalid/LICENSE",
        "access_prerequisites": [],
        "distribution": "allowed",
        "unresolved": []
    }]);
}

#[test]
fn contradictory_interpreter_fields_remain_structurally_inspectable_while_hybrid_archive_mismatch_rejects()
 {
    let sha_a = "1".repeat(64);
    let sha_b = "2".repeat(64);

    // C1 structural control: contradictory top-level interpreter vs realization.python_spec
    // stays structurally inspectable (compatibility blocker is surfaced at observation/op layer).
    let mut contradictory = fixture_documents();
    mutate_runtime(&mut contradictory, |runtime| {
        set_managed_python_base(runtime, "3.11.8", &sha_b);
        runtime["realization"] = managed_runtime_realization("3.11.9", &sha_a, &sha_a);
    });
    let report = check_controlled_packages(build_package(&contradictory))
        .expect("contradictory interpreter metadata must stay structurally inspectable");
    assert!(
        report
            .runtimes
            .iter()
            .any(|runtime| runtime.runtime_ref == RUNTIME_REF),
        "expected runtime {RUNTIME_REF} to remain discoverable"
    );

    // C1 structural refusal control: hybrid interpreter_archive SHA-256 mismatch fails intake.
    let mut bad_hybrid = fixture_documents();
    mutate_runtime(&mut bad_hybrid, |runtime| {
        set_managed_python_base(runtime, "3.11.9", &sha_a);
        runtime["realization"] = managed_runtime_realization("3.11.9", &sha_a, &sha_b);
    });
    let error = check_controlled_packages(build_package(&bad_hybrid))
        .expect_err("hybrid interpreter_archive digest mismatch must fail structural intake");
    assert_eq!(error, CatalogCheckError::InvalidPackage);
}

#[test]
fn managed_interpreter_without_realization_remains_inspectable() {
    let sha = "1".repeat(64);
    let mut documents = fixture_documents();
    mutate_runtime(&mut documents, |runtime| {
        set_managed_python_base(runtime, "3.11.9", &sha);
    });
    let packages = check_controlled_packages(build_package(&documents))
        .expect("legacy managed interpreter remains inspectable");
    assert!(packages.runtimes.iter().any(|runtime| {
        runtime.runtime_ref == RUNTIME_REF && runtime.realization_kind.is_none()
    }));

    mutate_runtime(&mut documents, |runtime| {
        runtime["interpreter"]
            .as_object_mut()
            .expect("interpreter")
            .remove("sha256");
    });
    let error = check_controlled_packages(build_package(&documents))
        .expect_err("missing required interpreter digest must fail structural intake");
    assert_eq!(error, CatalogCheckError::InvalidPackage);
}

#[test]
fn conflicting_nonempty_declared_cpu_fallbacks_reject_at_intake() {
    let sha = "1".repeat(64);
    let mut conflicting = fixture_documents();
    mutate_runtime(&mut conflicting, |runtime| {
        set_managed_python_base(runtime, "3.11.9", &sha);
        runtime["declared_cpu_fallbacks"] = json!(["op_a", "op_b"]);
        let mut realization = managed_runtime_realization("3.11.9", &sha, &sha);
        realization["declared_cpu_fallbacks"] = json!(["op_b", "op_a"]);
        runtime["realization"] = realization;
    });
    let error = check_controlled_packages(build_package(&conflicting))
        .expect_err("conflicting nonempty fallback lists must fail structural intake");
    assert_eq!(error, CatalogCheckError::InvalidPackage);
}

#[test]
fn part_set_schemas_enforce_128_scalar_and_64_entry_fallback_bounds() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root");
    let schemas = [
        (
            "dissect3d_conformance/schemas/adapter-platform/part-set-description.schema.json",
            "provenance_notes",
        ),
        (
            "dissect3d_conformance/schemas/adapter-platform/part-set-manifest.schema.json",
            "provenance",
        ),
    ];
    for (relative_path, section) in schemas {
        let raw = fs::read(repo_root.join(relative_path)).expect("read part-set schema");
        let schema: Value = serde_json::from_slice(&raw).expect("parse part-set schema");
        let fallbacks = &schema["properties"][section]["properties"]["declared_cpu_fallbacks"];
        assert_eq!(
            fallbacks["maxItems"],
            json!(64),
            "{relative_path} must cap declared_cpu_fallbacks at 64 entries"
        );
        assert_eq!(
            fallbacks["items"]["minLength"],
            json!(1),
            "{relative_path} must require non-empty fallback entries"
        );
        assert_eq!(
            fallbacks["items"]["maxLength"],
            json!(128),
            "{relative_path} must cap fallback entries at 128 Unicode scalar values"
        );
    }
}

#[path = "fixtures/worker_resolution/provider.rs"]
mod provider;

#[test]
#[ignore = "requires DISSECT3D_RESOLUTION_TEST_HOST and controlled resolution fixtures"]
fn rust_producer_pair_matrix_and_exact_byte_bounds() {
    provider::run("rust_producer_pair_matrix_and_exact_byte_bounds");
}

#[test]
#[ignore = "requires DISSECT3D_PROFILE_COMPATIBILITY_TEST_HOST (default engine library test binary)"]
fn incompatible_profile_discovery_prepare_verify_and_replay() {
    run_profile_scenario("interpreter");
}

#[test]
#[ignore = "requires DISSECT3D_PROFILE_COMPATIBILITY_TEST_HOST (default engine library test binary)"]
fn profile_fallback_scalar_limits_in_discovery_and_operations() {
    run_profile_scenario("fallback");
}

fn run_profile_scenario(scenario: &str) {
    let provider = std::env::var_os("DISSECT3D_PROFILE_COMPATIBILITY_TEST_HOST").expect(
        "set DISSECT3D_PROFILE_COMPATIBILITY_TEST_HOST to the default engine library test binary",
    );
    let output = std::process::Command::new(provider)
        .args([
            "--ignored",
            "--exact",
            "preparation::tests::activation_tests::profile_compatibility_scenarios::run_profile_compatibility_scenario",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("DISSECT3D_PROFILE_COMPATIBILITY_SCENARIO", scenario)
        .output()
        .expect("start the profile compatibility provider");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(&format!("{scenario} completed")),
        "{scenario}: {}\n{stdout}\n{stderr}",
        output.status,
    );
    print!("{stdout}");
}

#[test]
#[ignore = "requires DISSECT3D_RESOLUTION_TEST_HOST and controlled resolution fixtures"]
fn effective_fallback_129_scalar_admission_refusal_and_publication() {
    provider::run("effective_fallback_129_scalar_admission_refusal_and_publication");
}

#[test]
#[ignore = "requires DISSECT3D_RESOLUTION_TEST_HOST and controlled resolution fixtures"]
fn task_scoped_resolution_refusal_preserves_task_free_readiness() {
    provider::run("task_scoped_resolution_refusal_preserves_task_free_readiness");
}

#[test]
#[ignore = "requires DISSECT3D_RESOLUTION_TEST_HOST and controlled resolution fixtures"]
fn legacy_queued_incompatible_job_restart_cancel_replay_and_launch_race() {
    provider::run("legacy_queued_incompatible_job_restart_cancel_replay_and_launch_race");
}
