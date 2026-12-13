//! Characterize how catalog evidence reaches the preparation and job gates.

use super::*;
use crate::preparation::gate::{
    AdmissionContext, GateDecision, GateError, GateRequest, evaluate_admission,
};
use crate::support::{CatalogError, ControlledPackage, DiscoveryLimits};
use dissect3d_api::SubmittedTask;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MODEL: &str = "test.mesh-copy@fixture-r1";
const RUNTIME: &str = "test.cpu@fixture-r1";
const TASK: &str = "dissect3d.test.mesh-copy";

fn load_profiles(change: impl FnOnce(&mut Value)) -> Result<Catalog, CatalogError> {
    let mut index: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/support-discovery/index.json"
    ))
    .unwrap();
    let mut documents = [
        include_bytes!("../../tests/fixtures/support-discovery/schema-0.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/schema-1.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/schema-2.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/schema-3.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/schema-4.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/schema-5.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/runtime-6.json").to_vec(),
        include_bytes!("../../tests/fixtures/support-discovery/support-7.json").to_vec(),
    ];
    index["documents"]
        .as_array_mut()
        .unwrap()
        .truncate(documents.len());
    index["aliases"] = json!([]);
    let mut runtime: Value = serde_json::from_slice(&documents[6]).unwrap();
    let digest = "3".repeat(64);
    let evidence = json!({
        "id":"verification", "scope":"fixture Windows x86_64 build 19045",
        "procedure":"controlled check", "observed_result":"pass",
        "observed_at":"2026-12-12T12:00:00Z", "build":"fixture-r1",
        "hardware":"fixture GPU A, driver 552.0", "workload":"fixture mesh",
        "limitations":[], "invalidated_by":[], "conformance_kit_version":"1.3",
        "runtime_ref":RUNTIME, "conformance_validity_effect":"valid"
    });
    runtime["evidence"] = json!([evidence]);
    runtime["realization"] = json!({
        "kind":"curated_bundle",
        "python_spec":{"version":"3.11.9", "abi":"cp311", "architecture":"x86_64-pc-windows-msvc", "sha256":digest},
        "components":[{
            "role":"bundle", "name":"bundle", "provider_id":"maintainers",
            "source_uri":"https://example.invalid/b.zip", "filename":"b.zip",
            "version":"1.0.0", "sha256":digest, "byte_length":1,
            "license_id":"mit", "provenance":"controlled fixture"
        }],
        "accelerator_target":{"kind":"nvidia_cuda", "os":"windows", "arch":"x86_64", "min_driver_version":"550.54"},
        "verify_probes":[]
    });
    let mut support: Value = serde_json::from_slice(&documents[7]).unwrap();
    support["evidence"] = json!([evidence]);
    support["tested_profiles"] = json!([{
        "id":"controlled", "task":{"id":TASK, "version":"1.0"},
        "runtime_ref":RUNTIME, "variant":"fixture", "platform":"windows-x86_64-nvidia_cuda",
        "evidence_ids":["verification"]
    }]);
    change(&mut support);
    for (position, document) in [(6, runtime), (7, support)] {
        let bytes = serde_json::to_vec(&document).unwrap();
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        index["documents"][position]["sha256"] = json!(
            sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        index["documents"][position]["byte_length"] = json!(bytes.len());
        documents[position] = bytes;
    }
    Catalog::load_controlled_packages(
        vec![ControlledPackage {
            index_bytes: serde_json::to_vec(&index).unwrap(),
            document_bytes: documents.into(),
        }],
        DiscoveryLimits::default(),
    )
}

fn windows_host(driver: &str) -> HostFacts {
    HostFacts {
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some(driver.into()),
        },
    }
}

fn model_target() -> PreparationTarget {
    PreparationTarget::Model {
        selector: MODEL.into(),
        runtime_selector: None,
        variant: None,
    }
}

fn assert_gate_matrix(scenario: &str, catalog: &Catalog, task: (&str, &str), ordinary: [bool; 3]) {
    let ctx = AdmissionContext {
        host: windows_host("552.0"),
    };
    let model = model_target();
    let runtime = PreparationTarget::Runtime {
        selector: RUNTIME.into(),
    };
    let task = SubmittedTask {
        id: task.0.into(),
        version: task.1.into(),
    };
    let cases = [
        ("models.prepare", &model, None),
        ("runtimes.prepare", &runtime, None),
        ("jobs.submit", &model, Some(&task)),
    ];
    for ((operation, target, task), ordinary) in cases.into_iter().zip(ordinary) {
        let profile = resolve_for_task(catalog, target, &ctx.host, task)
            .ok()
            .unwrap();
        for (grant, consent, evaluation) in [
            (false, false, Err(GateError::Forbidden)),
            (false, true, Err(GateError::Forbidden)),
            (true, false, Err(GateError::EvaluationConsentRequired)),
            (true, true, Ok(GateDecision::Qualification)),
        ] {
            let observed = evaluate_admission(
                &ctx,
                &GateRequest {
                    profile: &profile.facts,
                    needs_acquisition: task.is_none(),
                    acquisition_provider: None,
                    holds_qualify_grant: grant,
                    evaluation_consent: consent,
                },
            );
            let expected = if ordinary {
                Ok(GateDecision::TestedSupport)
            } else {
                evaluation
            };
            assert_eq!(
                observed, expected,
                "{scenario}, {operation}, grant {grant}, consent {consent}"
            );
        }
    }
}

#[test]
fn admission_characterizes_missing_legacy_and_mismatched_profile_evidence() {
    type Case = (&'static str, fn(&mut Value), [bool; 3]);
    let cases: [Case; 11] = [
        ("matching fixture", |_| {}, [true, false, true]),
        (
            "no tested profile",
            |support| support["tested_profiles"] = json!([]),
            [false; 3],
        ),
        (
            "no evidence reference",
            |support| support["tested_profiles"][0]["evidence_ids"] = json!([]),
            [true, false, false],
        ),
        (
            "legacy missing optional fields",
            |support| {
                let evidence = support["evidence"][0].as_object_mut().unwrap();
                for key in [
                    "runtime_ref",
                    "conformance_validity_effect",
                    "conformance_kit_version",
                ] {
                    evidence.remove(key).unwrap();
                }
            },
            [true, false, true],
        ),
        (
            "other runtime",
            |support| support["evidence"][0]["runtime_ref"] = json!("other.cuda@1.0"),
            [true, false, false],
        ),
        (
            "other device",
            |support| support["evidence"][0]["hardware"] = json!("fixture GPU B, driver 552.0"),
            [true, false, true],
        ),
        (
            "other driver",
            |support| support["evidence"][0]["hardware"] = json!("fixture GPU A, driver 551.0"),
            [true, false, true],
        ),
        (
            "other OS build",
            |support| support["evidence"][0]["scope"] = json!("fixture Windows x86_64 build 19044"),
            [true, false, true],
        ),
        (
            "other kit",
            |support| support["evidence"][0]["conformance_kit_version"] = json!("1.2"),
            [true, false, true],
        ),
        (
            "old timestamp",
            |support| support["evidence"][0]["observed_at"] = json!("2000-01-01T00:00:00Z"),
            [true, false, true],
        ),
        (
            "failed result text",
            |support| support["evidence"][0]["observed_result"] = json!("failed"),
            [true, false, true],
        ),
    ];
    for (scenario, change, expected) in cases {
        let catalog = load_profiles(change).unwrap_or_else(|error| panic!("{scenario}: {error:?}"));
        assert_gate_matrix(scenario, &catalog, (TASK, "1.0"), expected);
    }
    for effect in ["revalidation_required", "invalidated"] {
        let catalog = load_profiles(|support| {
            support["evidence"][0]["conformance_validity_effect"] = json!(effect)
        })
        .unwrap();
        assert_gate_matrix(effect, &catalog, (TASK, "1.0"), [true, false, false]);
    }
    let catalog = load_profiles(|_| {}).unwrap();
    assert_gate_matrix(
        "other task",
        &catalog,
        ("dissect3d.test.other", "1.0"),
        [true, false, false],
    );
    assert_gate_matrix(
        "other version",
        &catalog,
        (TASK, "2.0"),
        [true, false, false],
    );
}

#[test]
fn catalog_rejects_dangling_evidence_references() {
    let result = load_profiles(|support| support["evidence"] = json!([]));
    assert!(
        matches!(result, Err(CatalogError::InvalidPackage)),
        "{result:?}"
    );
}

#[test]
fn tested_profile_and_qualification_do_not_override_the_driver_minimum() {
    let ctx = AdmissionContext {
        host: windows_host("549.0"),
    };
    let catalog = load_profiles(|_| {}).unwrap();
    let model = resolve(&catalog, &model_target(), &ctx.host).ok().unwrap();
    assert!(model.facts.tested_support);
    assert_eq!(
        evaluate_admission(
            &ctx,
            &GateRequest {
                profile: &model.facts,
                needs_acquisition: true,
                acquisition_provider: None,
                holds_qualify_grant: true,
                evaluation_consent: true,
            }
        ),
        Err(GateError::IncompatibleProfile)
    );
}

#[test]
fn qualification_requires_acquisition_credentials_for_gated_model_assets() {
    let catalog = load_profiles(|support| {
        let digest = "4".repeat(64);
        support["tested_profiles"] = json!([]);
        support["assets"] = json!([{
            "id":"weights", "kind":"weights", "source":"https://example.invalid/model",
            "revision":"r1", "sha256":digest, "byte_length":1, "prerequisites":[],
            "rights_id":"rights", "provider_id":"fixture", "access_prerequisite":"token_required",
            "immutable_revision":"0123456789abcdef0123456789abcdef01234567",
            "files":[{"relative_path":"model.safetensors","sha256":digest,"byte_length":1}]
        }]);
        support["rights"] = json!([{
            "id":"rights", "component_ids":["weights"], "license":"mit", "notices":[],
            "source":"https://example.invalid/model", "access_prerequisites":[],
            "distribution":"allowed", "unresolved":[]
        }]);
    })
    .unwrap();
    let ctx = AdmissionContext {
        host: windows_host("552.0"),
    };
    let model = model_target();
    let prepare = resolve(&catalog, &model, &ctx.host).ok().unwrap();
    let task = SubmittedTask {
        id: TASK.into(),
        version: "1.0".into(),
    };
    let job = resolve_for_task(&catalog, &model, &ctx.host, Some(&task))
        .ok()
        .unwrap();
    for (operation, profile, needs_acquisition, provider, expected) in [
        (
            "model prepare without a credential",
            &prepare.facts,
            true,
            None,
            Err(GateError::AcquisitionPrerequisiteMissing),
        ),
        (
            "model prepare with a wrong provider",
            &prepare.facts,
            true,
            Some("other"),
            Err(GateError::AcquisitionPrerequisiteMissing),
        ),
        (
            "model prepare with the declared provider",
            &prepare.facts,
            true,
            Some("fixture"),
            Ok(GateDecision::Qualification),
        ),
        (
            "task admission without acquisition",
            &job.facts,
            false,
            None,
            Ok(GateDecision::Qualification),
        ),
    ] {
        assert_eq!(
            evaluate_admission(
                &ctx,
                &GateRequest {
                    profile,
                    needs_acquisition,
                    acquisition_provider: provider,
                    holds_qualify_grant: true,
                    evaluation_consent: true,
                }
            ),
            expected,
            "{operation}"
        );
    }
}
