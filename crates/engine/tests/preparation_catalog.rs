//! FEAT-08a T-05 (CR-CAT-04) through the public catalog check: optional
//! runtime `realization` and support asset closures load beside the existing
//! FEAT-02 fixture declarations, and every unsafe or unpinned declaration is
//! refused before a catalog exists.
#![expect(
    clippy::expect_used,
    reason = "integration test setup; engineering.md Rule 9 allows expect in tests"
)]

use dissect3d_engine::{CatalogCheckError, check_controlled_packages};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

type Mutation = fn(&mut Value);

const DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const COMMIT: &str = "89abcdef0123456789abcdef0123456789abcdef";
const RUNTIME: &str = "test.cpu@fixture-r1";
const SUPPORT: &str = "test.mesh-copy@fixture-r1";
const PROHIBITED_MANIFEST_PATHS: [&str; 8] = [
    "../escape.safetensors",
    "transformer/../../escape.safetensors",
    "/etc/passwd",
    "\\Windows\\System32\\evil.dll",
    "C:\\Windows\\evil.dll",
    "\\\\server\\share\\evil.bin",
    "model.safetensors:hidden_ads",
    "./model.safetensors",
];

/// The discovery fixture set as `(kind, ref, document)` in index order; each
/// document is stored as `<kind>-<position>.json`.
fn fixture_documents() -> Vec<(String, String, Vec<u8>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/support-discovery");
    let index: Value =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).expect("index"))
            .expect("index json");
    index["documents"]
        .as_array()
        .expect("documents")
        .iter()
        .enumerate()
        .map(|(position, entry)| {
            let kind = entry["kind"].as_str().expect("kind").to_owned();
            let reference = entry["ref"].as_str().expect("ref").to_owned();
            let bytes = std::fs::read(root.join(format!("{kind}-{position}.json")))
                .unwrap_or_else(|_| panic!("fixture for {reference}"));
            (kind, reference, bytes)
        })
        .collect()
}

/// Untouched documents keep their exact bytes: declarations reference schema
/// documents by the digest of those bytes.
fn package(documents: &[(String, String, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut entries = Vec::new();
    let mut bytes = Vec::new();
    for (kind, reference, encoded) in documents {
        let encoded = encoded.clone();
        entries.push(json!({
            "kind": kind,
            "ref": reference,
            "sha256": hex(&Sha256::digest(&encoded)),
            "byte_length": encoded.len(),
        }));
        bytes.push(encoded);
    }
    let index = json!({
        "schema_version": "1.0",
        "required_features": [],
        "documents": entries,
        "aliases": [],
    });
    vec![(serde_json::to_vec(&index).expect("index"), bytes)]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn edit(
    documents: &mut [(String, String, Vec<u8>)],
    reference: &str,
    change: impl FnOnce(&mut Value),
) {
    let (_, _, bytes) = documents
        .iter_mut()
        .find(|(_, r, _)| r == reference)
        .expect("document to edit");
    let mut document: Value = serde_json::from_slice(bytes).expect("document json");
    change(&mut document);
    *bytes = serde_json::to_vec(&document).expect("encode");
}

fn realization() -> Value {
    json!({
        "kind": "curated_bundle",
        "python_spec": {
            "version": "3.11.9", "abi": "cp311",
            "architecture": "x86_64-pc-windows-msvc", "sha256": DIGEST
        },
        "components": [{
            "role": "bundle",
            "name": "runtime-bundle",
            "provider_id": "dissect3d-maintainers",
            "source_uri": "https://example.invalid/bundles/runtime-win64.tar.zst",
            "filename": "runtime-win64.tar.zst",
            "version": "1.0.0",
            "sha256": DIGEST,
            "byte_length": 1024,
            "license_id": "mit",
            "provenance": "maintainer-built bundle"
        }],
        "accelerator_target": {"kind": "nvidia_cuda", "os": "windows", "arch": "x86_64"},
        "verify_probes": [
            {"kind": "python_version", "exact": "3.11.9"},
            {"kind": "import_module", "module": "torch"},
            {"kind": "fallback_guard_check"}
        ]
    })
}

fn add_closure_asset(support: &mut Value, closure: Value) {
    let mut asset = json!({
        "id": "weights", "kind": "weights", "source": "https://huggingface.co/org/model",
        "revision": "r1", "sha256": DIGEST, "byte_length": 10, "prerequisites": [],
        "rights_id": "weights-rights"
    });
    for (key, value) in closure.as_object().expect("closure") {
        asset[key] = value.clone();
    }
    support["assets"] = json!([asset]);
    support["rights"] = json!([{
        "id": "weights-rights", "component_ids": ["weights"], "license": "mit",
        "notices": [], "source": "https://huggingface.co/org/model",
        "access_prerequisites": [], "distribution": "allowed", "unresolved": []
    }]);
}

fn closure() -> Value {
    json!({
        "provider_id": "huggingface",
        "immutable_revision": COMMIT,
        "access_prerequisite": "token_required",
        "files": [
            {"relative_path": "transformer/diffusion_pytorch_model.safetensors", "sha256": DIGEST, "byte_length": 6},
            {"relative_path": "model_index.json", "sha256": DIGEST, "byte_length": 4}
        ]
    })
}

#[test]
fn existing_declarations_load_without_preparation_fields() {
    let check = check_controlled_packages(package(&fixture_documents())).expect("fixture catalog");
    assert!(check.runtimes.iter().all(|r| r.realization_kind.is_none()));
    assert!(check.runtimes.iter().all(|r| r.release_stage == "released"));
    assert!(check.models.iter().all(|m| m.closures.is_empty()));
}

#[test]
fn a_realization_and_a_pinned_closure_load_together() {
    let mut documents = fixture_documents();
    edit(&mut documents, RUNTIME, |runtime| {
        runtime["realization"] = realization()
    });
    edit(&mut documents, SUPPORT, |support| {
        add_closure_asset(support, closure())
    });
    let check = check_controlled_packages(package(&documents)).expect("catalog");
    let runtime = check
        .runtimes
        .iter()
        .find(|r| r.runtime_ref == RUNTIME)
        .expect("runtime");
    assert_eq!(runtime.realization_kind, Some("curated_bundle"));
    assert_eq!(runtime.verify_probes, 3);
    let model = check
        .models
        .iter()
        .find(|m| m.support_ref == SUPPORT)
        .expect("model");
    assert_eq!(model.closures.len(), 1);
    let closure = &model.closures[0];
    assert_eq!(closure.provider_id, "huggingface");
    assert!(closure.token_required);
    assert_eq!(closure.immutable_revision.as_deref(), Some(COMMIT));
    assert_eq!(
        closure.files,
        [
            "transformer/diffusion_pytorch_model.safetensors",
            "model_index.json"
        ]
    );
}

#[test]
fn shard_paths_outside_the_staging_root_refuse_the_whole_catalog() {
    for raw in PROHIBITED_MANIFEST_PATHS {
        let mut documents = fixture_documents();
        let mut fields = closure();
        fields["files"][0]["relative_path"] = raw.into();
        edit(&mut documents, SUPPORT, |support| {
            add_closure_asset(support, fields)
        });
        assert_eq!(
            check_controlled_packages(package(&documents)).err(),
            Some(CatalogCheckError::InvalidPackage),
            "{raw}"
        );
    }
}

#[test]
fn only_development_declarations_may_name_a_mutable_ref() {
    let mut fields = closure();
    fields
        .as_object_mut()
        .expect("closure")
        .remove("immutable_revision");
    fields["mutable_ref"] = "main".into();
    let mut released = fixture_documents();
    let unpinned = fields.clone();
    edit(&mut released, SUPPORT, |support| {
        add_closure_asset(support, unpinned)
    });
    assert_eq!(
        check_controlled_packages(package(&released)).err(),
        Some(CatalogCheckError::InvalidPackage)
    );
    let mut development = fixture_documents();
    edit(&mut development, SUPPORT, |support| {
        add_closure_asset(support, fields);
        support["release_stage"] = "development".into();
    });
    let check = check_controlled_packages(package(&development)).expect("development catalog");
    let model = check
        .models
        .iter()
        .find(|m| m.support_ref == SUPPORT)
        .expect("model");
    assert_eq!(model.release_stage, "development");
    assert_eq!(model.closures[0].mutable_ref.as_deref(), Some("main"));
}

#[test]
fn unsafe_realizations_refuse_the_whole_catalog() {
    let mutations: [(&str, Mutation); 4] = [
        ("sdist wheel", |r| {
            r["kind"] = "wheel_closure".into();
            r["components"][0]["filename"] = "torch-2.4.1.tar.gz".into();
        }),
        ("shell probe", |r| {
            r["verify_probes"][0] = json!({"kind": "run_command", "command": "python -c 1"});
        }),
        ("vcs source", |r| {
            r["components"][0]["source_uri"] = "git+https://github.com/org/repo@main".into();
        }),
        ("unknown field", |r| r["post_install"] = "x".into()),
    ];
    for (label, mutate) in mutations {
        let mut documents = fixture_documents();
        let mut value = realization();
        mutate(&mut value);
        edit(&mut documents, RUNTIME, |runtime| {
            runtime["realization"] = value
        });
        assert_eq!(
            check_controlled_packages(package(&documents)).err(),
            Some(CatalogCheckError::InvalidPackage),
            "{label}"
        );
    }
}
