//! Gate facts derive from the declared realization and asset closures.

use super::*;
use crate::preparation::gate::HostAccelerator;
use crate::support::{ControlledPackage, DiscoveryLimits};
use dissect3d_api::PreparationTarget;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MODEL: &str = "test.mesh-copy@fixture-r1";
const DIGEST: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const DOCUMENTS: [&[u8]; 12] = [
    include_bytes!("../../tests/fixtures/support-discovery/schema-0.json"),
    include_bytes!("../../tests/fixtures/support-discovery/schema-1.json"),
    include_bytes!("../../tests/fixtures/support-discovery/schema-2.json"),
    include_bytes!("../../tests/fixtures/support-discovery/schema-3.json"),
    include_bytes!("../../tests/fixtures/support-discovery/schema-4.json"),
    include_bytes!("../../tests/fixtures/support-discovery/schema-5.json"),
    include_bytes!("../../tests/fixtures/support-discovery/runtime-6.json"),
    include_bytes!("../../tests/fixtures/support-discovery/support-7.json"),
    include_bytes!("../../tests/fixtures/support-discovery/support-8.json"),
    include_bytes!("../../tests/fixtures/support-discovery/support-9.json"),
    include_bytes!("../../tests/fixtures/support-discovery/support-10.json"),
    include_bytes!("../../tests/fixtures/support-discovery/support-11.json"),
];

fn catalog(runtime: impl FnOnce(&mut Value), support: impl FnOnce(&mut Value)) -> Catalog {
    try_catalog(runtime, support).expect("edited fixture catalog")
}

fn try_catalog(
    runtime: impl FnOnce(&mut Value),
    support: impl FnOnce(&mut Value),
) -> Option<Catalog> {
    let mut index: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/support-discovery/index.json"
    ))
    .unwrap();
    let mut documents: Vec<Vec<u8>> = DOCUMENTS.iter().map(|bytes| bytes.to_vec()).collect();
    for (position, change) in [
        (6, Box::new(runtime) as Box<dyn FnOnce(&mut Value)>),
        (7, Box::new(support)),
    ] {
        let mut document: Value = serde_json::from_slice(&documents[position]).unwrap();
        change(&mut document);
        let bytes = serde_json::to_vec(&document).unwrap();
        index["documents"][position]["sha256"] = Value::String(
            Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
        index["documents"][position]["byte_length"] = Value::from(bytes.len() as u64);
        documents[position] = bytes;
    }
    Catalog::from_packages(
        vec![ControlledPackage {
            index_bytes: serde_json::to_vec(&index).unwrap(),
            document_bytes: documents,
        }],
        DiscoveryLimits::default(),
    )
    .ok()
}

fn realization(target: Value) -> Value {
    json!({
        "kind": "curated_bundle",
        "python_spec": {
            "version": "3.11.9", "abi": "cp311",
            "architecture": "x86_64-pc-windows-msvc", "sha256": DIGEST
        },
        "components": [{
            "role": "bundle", "name": "bundle", "provider_id": "maintainers",
            "source_uri": "https://example.invalid/b.tar.zst", "filename": "b.tar.zst",
            "version": "1.0.0", "sha256": DIGEST, "byte_length": 1,
            "license_id": "mit", "provenance": "maintainer-built"
        }],
        "accelerator_target": target,
        "verify_probes": []
    })
}

#[test]
fn compatibility_preserves_verbatim_identity_and_unicode_scalar_bounds() {
    let catalog = catalog(
        |runtime| {
            runtime["realization"] = realization(json!({
                "kind": "nvidia_cuda", "os": "windows", "arch": "x86_64"
            }));
        },
        |_| {},
    );
    let mut runtime = catalog.runtimes.values().next().unwrap().clone();
    runtime.declaration["interpreter"] = json!({"version": "3.11.9", "sha256": DIGEST}).into();
    assert!(runtime.realized_interpreter_matches_declaration());
    runtime.declaration["interpreter"]["version"] = json!("3.11.9 ").into();
    assert!(!runtime.realized_interpreter_matches_declaration());
    runtime.declaration["interpreter"]["version"] = json!("3.11.9").into();
    runtime.declaration["interpreter"]["sha256"] = json!("0".repeat(64)).into();
    assert!(!runtime.realized_interpreter_matches_declaration());
    runtime.realization = None;
    assert!(runtime.realized_interpreter_matches_declaration());

    for character in ["a", "🙂"] {
        for (count, valid) in [(0, false), (1, true), (128, true), (129, false)] {
            runtime.declared_cpu_fallbacks = vec![character.repeat(count)];
            assert_eq!(runtime.has_part_set_fallback_lengths(), valid);
        }
    }
}

fn closures(providers: &[(&str, &str)]) -> impl FnOnce(&mut Value) {
    let providers: Vec<(String, String)> = providers
        .iter()
        .map(|(p, a)| ((*p).to_owned(), (*a).to_owned()))
        .collect();
    move |support| {
        let mut assets = Vec::new();
        let mut ids = Vec::new();
        for (position, (provider, access)) in providers.iter().enumerate() {
            let id = format!("asset{position}");
            assets.push(json!({
                "id": id, "kind": "weights", "source": "https://example.invalid/m",
                "revision": "r1", "sha256": DIGEST, "byte_length": 1, "prerequisites": [],
                "rights_id": "rights", "provider_id": provider,
                "immutable_revision": "0123456789abcdef0123456789abcdef01234567",
                "access_prerequisite": access,
                "files": [{"relative_path": format!("{id}/model.safetensors"), "sha256": DIGEST, "byte_length": 1}]
            }));
            ids.push(id);
        }
        support["assets"] = Value::Array(assets);
        support["rights"] = json!([{
            "id": "rights", "component_ids": ids, "license": "mit", "notices": [],
            "source": "https://example.invalid/m", "access_prerequisites": [],
            "distribution": "allowed", "unresolved": []
        }]);
    }
}

fn host() -> HostFacts {
    HostFacts {
        hardware_class: None,
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some("552.0".into()),
        },
    }
}

fn model_facts(catalog: &Catalog) -> ProfileFacts {
    resolve(
        catalog,
        &PreparationTarget::Model {
            selector: MODEL.into(),
            runtime_selector: None,
            variant: None,
        },
        &host(),
    )
    .ok()
    .unwrap()
    .facts
}

#[test]
fn a_cuda_realization_and_one_token_provider_become_gate_facts() {
    let catalog = catalog(
        |runtime| {
            runtime["realization"] = realization(json!({
                "kind": "nvidia_cuda", "os": "windows", "arch": "x86_64",
                "min_driver_version": "550.54"
            }));
        },
        closures(&[("huggingface", "token_required"), ("mirror", "none")]),
    );
    let facts = model_facts(&catalog);
    assert_eq!(
        facts.target,
        Some(ProfileTarget {
            accelerator: TargetAccelerator::NvidiaCuda,
            os: HostOs::Windows,
            arch: HostArch::X86_64,
            min_driver_version: Some("550.54".into()),
        })
    );
    assert_eq!(
        facts.access,
        AccessPrerequisite::TokenRequired {
            provider_id: "huggingface".into()
        }
    );
    assert!(facts.declaration_valid);
    assert!(!facts.known_incompatibility);
}

#[test]
fn undeclared_realizations_are_cpu_only_and_cpu_targets_never_load() {
    let undeclared = catalog(|_| {}, |_| {});
    assert_eq!(model_facts(&undeclared).target, None);
    assert!(
        try_catalog(
            |runtime| {
                runtime["realization"] =
                    realization(json!({"kind": "cpu", "os": "windows", "arch": "x86_64"}));
            },
            |_| {},
        )
        .is_none()
    );
}

#[test]
fn mps_profiles_stay_unassessed_and_split_providers_never_load() {
    let catalog = catalog(
        |runtime| {
            let mut value =
                realization(json!({"kind": "apple_mps", "os": "macos", "arch": "aarch64"}));
            value["python_spec"]["architecture"] = "aarch64-apple-darwin".into();
            runtime["realization"] = value;
        },
        |_| {},
    );
    let facts = model_facts(&catalog);
    assert_eq!(
        facts.target.map(|target| target.accelerator),
        Some(TargetAccelerator::AppleMps)
    );
    // Without a compatibility assessment, admission must refuse MPS.
    assert!(!facts.mps_assessment_permits);
    assert!(!facts.known_incompatibility);
    assert!(
        try_catalog(
            |_| {},
            closures(&[
                ("huggingface", "token_required"),
                ("civitai", "token_required"),
            ]),
        )
        .is_none()
    );
}
