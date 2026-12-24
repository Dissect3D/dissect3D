//! Controlled outside-in scenarios for `preparation_evidence_and_readiness.rs`.
//!
//! Covers ordinary catalog authority and discovery, evaluation refusal and exact
//! replay, physical-device-bound readiness scope v2, verify/dispatch/launch-bind
//! refusal on physical device swap, and Store v3 dual-version v1/v2 readiness
//! reading with prior-job binding preservation.

use super::*;
use crate::domain::preparation::{
    InstallationHmacKey, PreparedRealizationRecord, ReadinessFreshness,
    ReadinessInvalidationReason, ReadinessRecord, ReadinessScope, ReadinessScopeV2,
    ReadinessStatus, ResolvedPreparationTarget, StoredReadinessScope,
};
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, ResourcePolicy, SampledMemory};
use crate::execution::controller::AttemptSource;
use crate::execution::loaded::LoadedWorkers;
use crate::execution::production_source::ProductionAttemptSource;
use crate::execution::scheduler::{Eligibility, dispatch_turn};
use crate::execution::shutdown::ShutdownClock;
use crate::inputs::InputService;
use crate::preparation::gate::{
    AccessPrerequisite, AdmissionContext, GateDecision, GateError, GateRequest, HostAccelerator,
    HostArch, HostFacts, HostOs, ProfileFacts, ProfileTarget, TargetAccelerator,
    evaluate_admission,
};
use crate::preparation::profile::evidence_tests::load_profiles_with_receipt;
use crate::preparation::profile::resolve_for_task;
use crate::queued_admission::admission::AdmissionCandidate;
use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::store::CoreError;
use crate::store::allocations::DispatchEvidence;
use crate::store::execution::DispatchRequest;
use crate::store::preparation::{OperationUpdate, VerificationSettlement};
use crate::submission::admission::{PreparedAdmission, build_execution_candidate};
use crate::support::declarations::{
    AccessPrerequisite as DeclAccessPrerequisite, AssetClosure, AssetFileSpec,
    RealizationComponent, RealizationDescriptor,
};
use crate::support::evidence::{
    ACTIVE_CONFORMANCE_KIT_VERSION, ConformanceValidityEffect, HardwareClass, evaluate_kit_validity,
};
use base64::Engine as _;
use dissect3d_api::{
    AcceleratorKind, ContentDigest, ExecutionJobRequest, IdempotencyKey, PreparationOperationKind,
    PreparationOperationPhase, PreparationTarget, ProbeStatus, ResolvedJob, SubmittedTask, TaskKey,
    decode_execution_request, encode_execution_request,
};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput, RelativePath};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const TASK_ID: &str = "dissect3d.test.mesh-copy";
const TASK_VERSION: &str = "1.0";
const DEVICE_A: &str = "GPU-00000000-0000-4000-8000-000000000001";
const DEVICE_B: &str = "GPU-00000000-0000-4000-8000-000000000002";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture_hardware_class() -> HardwareClass {
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    serde_json::from_value(fixture["host_scope"].clone()).unwrap()
}

fn controlled_windows_host(driver: &str, hardware: Option<HardwareClass>) -> HostFacts {
    HostFacts {
        hardware_class: hardware,
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some(driver.to_owned()),
        },
    }
}

fn assert_gate_matrix_on_host(
    scenario: &str,
    catalog: &Catalog,
    task: (&str, &str),
    ordinary: [bool; 3],
    host: HostFacts,
) {
    let ctx = AdmissionContext { host };
    let model_target = PreparationTarget::Model {
        selector: MODEL.into(),
        runtime_selector: None,
        variant: None,
    };
    let runtime_target = PreparationTarget::Runtime {
        selector: RUNTIME.into(),
    };
    let submitted = SubmittedTask {
        id: task.0.into(),
        version: task.1.into(),
    };
    let cases = [
        ("models.prepare", &model_target, None),
        ("runtimes.prepare", &runtime_target, None),
        ("jobs.submit", &model_target, Some(&submitted)),
    ];
    for ((operation, target, task), is_ordinary) in cases.into_iter().zip(ordinary) {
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
            let expected = if is_ordinary {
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

fn assert_gate_matrix(scenario: &str, catalog: &Catalog, task: (&str, &str), ordinary: [bool; 3]) {
    assert_gate_matrix_on_host(
        scenario,
        catalog,
        task,
        ordinary,
        controlled_windows_host("552.0", None),
    );
}

async fn capture_obj_input(
    root_path: &std::path::Path,
    store: &Arc<Store>,
    auth: &AuthContext,
) -> dissect3d_api::InputReceipt {
    let obj_bytes = include_bytes!("../../tests/fixtures/submission/tetrahedron.obj");
    let root = OwnedRoot::open(root_path, RootPurpose::EngineData).unwrap();
    let inputs = InputService::new(store.clone(), Arc::new(root));
    inputs
        .capture(
            auth.clone(),
            obj_bytes.len() as u64,
            "application/octet-stream".to_owned(),
            futures_util::stream::iter(vec![Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(obj_bytes),
            )]),
        )
        .await
        .unwrap()
}

fn build_prepared_execution_candidate(
    root_path: &std::path::Path,
    store: &Store,
    auth: &AuthContext,
    catalog: &Catalog,
    prepared: &PreparedAdmission,
    request: &ExecutionJobRequest,
) -> AdmissionCandidate {
    let ids = request
        .request
        .inputs
        .values()
        .flatten()
        .map(|input| input.input_id.clone())
        .collect();
    let pins = store.pin_verified_inputs(auth.clone(), ids).unwrap();
    let root = OwnedRoot::open(root_path, RootPurpose::EngineData).unwrap();
    let mut readers: BTreeMap<String, Box<dyn Read + Send>> = BTreeMap::new();
    for identity in &pins.identities {
        let path =
            RelativePath::parse(format!("inputs/data/{}.bin", identity.input_id.as_str())).unwrap();
        let reader = root.open_immutable_input(&path).unwrap();
        readers.insert(identity.input_id.as_str().to_owned(), Box::new(reader));
    }
    let size = encode_execution_request(request).unwrap().len();
    build_execution_candidate(catalog, prepared, request, size, pins, readers).unwrap()
}

fn activate_model_readiness(
    store: &Store,
    auth: &AuthContext,
    key: &str,
    target: &ResolvedPreparationTarget,
    realization_id: &str,
    integrity: &ContentDigest,
    readiness: ReadinessRecord,
) {
    let op = store
        .accept_preparation_operation(
            auth.clone(),
            IdempotencyKey::parse(key).unwrap(),
            PreparationOperationKind::ModelsPrepare,
            target.clone(),
            None,
        )
        .unwrap();
    for phase in [
        PreparationOperationPhase::Resolving,
        PreparationOperationPhase::Staging,
        PreparationOperationPhase::Verifying,
        PreparationOperationPhase::Activating,
    ] {
        store
            .update_preparation_phase(
                op.operation_id.clone(),
                OperationUpdate {
                    phase,
                    findings: Vec::new(),
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
    }
    store
        .activate_preparation(
            op.operation_id,
            PreparedRealizationRecord {
                realization_id: realization_id.to_owned(),
                target: target.clone(),
                digest: integrity.clone(),
                blobs: Vec::new(),
            },
            readiness,
        )
        .unwrap();
}

async fn scenario_ordinary_catalog_authority() {
    let hardware = fixture_hardware_class();
    let host = controlled_windows_host("552.0", Some(hardware.clone()));

    // 1. Valid matching trusted receipt authorizes models.prepare and exact task admission,
    //    while standalone runtimes.prepare stays qualification-only and unmatched tasks fail.
    let valid_catalog = load_profiles_with_receipt(|_| {}, Some(|_: &mut Value| {})).unwrap();
    assert_gate_matrix_on_host(
        "matching receipt",
        &valid_catalog,
        (TASK_ID, TASK_VERSION),
        [true, false, true],
        host.clone(),
    );
    assert_gate_matrix_on_host(
        "unmatched task version",
        &valid_catalog,
        (TASK_ID, "2.0"),
        [true, false, false],
        host.clone(),
    );
    assert_gate_matrix_on_host(
        "unmatched task ID",
        &valid_catalog,
        ("test.other", TASK_VERSION),
        [true, false, false],
        host.clone(),
    );
    assert_gate_matrix(
        "missing hardware class",
        &valid_catalog,
        (TASK_ID, TASK_VERSION),
        [false; 3],
    );

    // 2. Single-field mutations on host_scope or conformance_kit_version deny ordinary authority.
    for (pointer, mutated) in [
        ("/host_scope/os_build", json!("19044")),
        ("/host_scope/pci_vendor_id", json!("0x1002")),
        ("/host_scope/pci_device_id", json!("0x2685")),
        ("/host_scope/pci_subsystem_id", json!("0x168110de")),
        ("/host_scope/driver_version", json!("552.1")),
        ("/conformance_kit_version", json!("1.2")),
        ("/conformance_kit_version", json!("1.3")),
        ("/conformance_kit_version", json!("2.0")),
    ] {
        let catalog = load_profiles_with_receipt(
            |_| {},
            Some(|receipt: &mut Value| {
                *receipt.pointer_mut(pointer).unwrap() = mutated;
            }),
        )
        .unwrap();
        assert_gate_matrix_on_host(
            pointer,
            &catalog,
            (TASK_ID, TASK_VERSION),
            [false; 3],
            host.clone(),
        );
    }

    // 3. Empty evidence_ids and legacy-only textual evidence[] confer zero ordinary authority.
    let empty_ids = load_profiles_with_receipt(
        |model| model["tested_profiles"][0]["evidence_ids"] = json!([]),
        Some(|_: &mut Value| {}),
    )
    .unwrap();
    assert_gate_matrix_on_host(
        "empty evidence_ids",
        &empty_ids,
        (TASK_ID, TASK_VERSION),
        [false; 3],
        host.clone(),
    );
    let legacy_only = load_profiles_with_receipt(|_| {}, None::<fn(&mut Value)>).unwrap();
    assert_gate_matrix_on_host(
        "legacy-only evidence[]",
        &legacy_only,
        (TASK_ID, TASK_VERSION),
        [false; 3],
        host,
    );

    // 4. Strict major.minor kit comparison.
    assert_eq!(
        evaluate_kit_validity("1.4", ACTIVE_CONFORMANCE_KIT_VERSION),
        ConformanceValidityEffect::Valid
    );
    assert_eq!(
        evaluate_kit_validity("1.3", ACTIVE_CONFORMANCE_KIT_VERSION),
        ConformanceValidityEffect::RevalidationRequired
    );
    assert_eq!(
        evaluate_kit_validity("1.2", ACTIVE_CONFORMANCE_KIT_VERSION),
        ConformanceValidityEffect::RevalidationRequired
    );
    assert_eq!(
        evaluate_kit_validity("2.0", ACTIVE_CONFORMANCE_KIT_VERSION),
        ConformanceValidityEffect::Invalidated
    );

    // 5. Authenticated discovery routes reflect exact receipt authority without mutating
    //    tested_profiles, evidence[], or readiness.
    for (attached, matching, compatible, expected_ordinary) in [
        (true, true, true, true),
        (true, false, true, false),
        (false, true, true, false),
        (true, true, false, false),
    ] {
        let driver = if compatible { "552.0" } else { "549.0" };
        let mut catalog = load_profiles_with_receipt(
            |support| {
                let mut second = support["tasks"][0].clone();
                second["task"]["version"] = json!("2.0");
                support["variants"][0]["task_keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(second["task"].clone());
                support["tasks"].as_array_mut().unwrap().push(second);
            },
            attached.then_some(|receipt: &mut Value| {
                receipt["host_scope"]["driver_version"] = json!(driver);
            }),
        )
        .unwrap();
        catalog.models.get_mut(MODEL).unwrap().test_only = false;
        let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
        runtime.test_only = false;
        runtime.declaration["execution_kind"] = json!("managed_python").into();
        let python = &runtime.realization.as_ref().unwrap().python_spec;
        runtime.declaration["interpreter"] =
            json!({"version": python.version, "sha256": python.sha256}).into();

        let mut hw = hardware.clone();
        if let HardwareClass::NvidiaCuda {
            os_build,
            driver_version,
            ..
        } = &mut hw
        {
            *driver_version = driver.into();
            if !matching {
                *os_build = "19044".into();
            }
        }
        let live_host = controlled_windows_host(driver, Some(hw));
        let server = Host::start_composed(live_host, None, catalog, None).await;
        let (status, shown) = server.get(0x41, &format!("/v1/models/{MODEL}")).await;
        assert_eq!(status, 200, "{shown}");
        let obs = &shown["item"]["observations"][0];
        assert_eq!(
            obs["execution_authorization"]["status"],
            if expected_ordinary {
                "allowed"
            } else {
                "unavailable"
            }
        );
        assert_eq!(
            obs["execution_authorization"]["evaluation_required"],
            compatible && !expected_ordinary
        );
        assert_eq!(obs["readiness"]["status"], "not_checked");
        assert_eq!(
            obs["tested_profiles"][0]["evidence_ids"],
            json!(["verification"])
        );
        assert_eq!(obs["evidence"]["ids"], json!(["verification"]));

        // Second task (2.0) is never authorized by the 1.0 receipt.
        let (status, other) = server
            .get(
                0x41,
                &format!("/v1/models/{MODEL}?task_id={TASK_ID}&task_version=2.0"),
            )
            .await;
        assert_eq!(status, 200, "{other}");
        assert_eq!(
            other["item"]["observations"][0]["execution_authorization"]["status"],
            "unavailable"
        );

        let (status, listed) = server.get(0x41, "/v1/models").await;
        assert_eq!(status, 200, "{listed}");
        assert_eq!(
            listed["items"][0]["observations"][0]["execution_authorization"],
            obs["execution_authorization"]
        );
    }

    println!("ordinary-catalog-authority completed");
}

async fn scenario_evaluation_refusal_and_replay() {
    // 1. Authenticated 4-way (grant, consent) matrix for models.prepare and runtimes.prepare
    //    when ordinary authority is absent.
    let unqualified_profile = cuda_profile(false, AccessPrerequisite::None);
    let server = Host::start(windows_host(), Some(unqualified_profile.clone())).await;

    for (kind, target) in [
        ("models.prepare", model()),
        (
            "runtimes.prepare",
            json!({"kind": "runtime", "selector": RUNTIME}),
        ),
    ] {
        // (false, false): client 0x41 has preparation.v1 only, no evaluation.qualify -> 403
        let (status, body) = server
            .prepare(
                0x41,
                &format!("{kind}-ff"),
                kind,
                target.clone(),
                json!({}),
                None,
            )
            .await;
        assert_eq!(status, 403, "{kind} (false,false): {body}");
        assert_eq!(body["error"]["code"], "forbidden");

        // (false, true): consent without grant -> 403
        let (status, body) = server
            .prepare(
                0x41,
                &format!("{kind}-ft"),
                kind,
                target.clone(),
                json!({"evaluation_consent": true}),
                None,
            )
            .await;
        assert_eq!(status, 403, "{kind} (false,true): {body}");
        assert_eq!(body["error"]["code"], "forbidden");

        // (true, false): client 0x42 has evaluation.qualify grant, omits consent -> 409
        let (status, body) = server
            .prepare(
                0x42,
                &format!("{kind}-tf"),
                kind,
                target.clone(),
                json!({}),
                None,
            )
            .await;
        assert_eq!(status, 409, "{kind} (true,false): {body}");
        assert_eq!(body["error"]["code"], "evaluation_consent_required");

        // (true, true): grant + consent -> 201 admitted; exact replay returns 200 replayed: true
        let key = format!("{kind}-tt");
        let (status, created) = server
            .prepare(
                0x42,
                &key,
                kind,
                target.clone(),
                json!({"evaluation_consent": true}),
                None,
            )
            .await;
        assert_eq!(status, 201, "{kind} (true,true): {created}");
        assert_eq!(created["replayed"], false);

        let (status, replayed) = server
            .prepare(
                0x42,
                &key,
                kind,
                target.clone(),
                json!({"evaluation_consent": true}),
                None,
            )
            .await;
        assert_eq!(status, 200, "{kind} replay: {replayed}");
        assert_eq!(replayed["replayed"], true);
        assert_eq!(replayed["operation_id"], created["operation_id"]);

        // Changed consent on same key conflicts with 409 idempotency_conflict.
        let (status, conflict) = server
            .prepare(
                0x42,
                &key,
                kind,
                target,
                json!({"evaluation_consent": false}),
                None,
            )
            .await;
        assert_eq!(status, 409, "{kind} conflict: {conflict}");
        assert_eq!(conflict["error"]["code"], "idempotency_conflict");
    }

    // 2. Verify retains its own grant even on unsupported host without evaluation.qualify.
    let linux_host = HostFacts {
        hardware_class: None,
        os: HostOs::Linux,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::CpuOnly,
    };
    let linux_server = Host::start(linux_host, Some(unqualified_profile)).await;
    let (status, _) = linux_server
        .prepare(
            0x43,
            "v-no-grant",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 403);
    let (status, body) = linux_server
        .prepare(0x41, "v-ok", "models.verify", model(), json!({}), None)
        .await;
    assert_eq!(status, 201, "verify must use its own grant: {body}");

    // 3. Tiers 1-3 hard refusals are non-overridable even with BOTH grant AND consent.
    let (status, body) = linux_server
        .prepare(
            0x42,
            "hard-linux",
            "models.prepare",
            model(),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!(status, 409, "Linux hard refusal: {body}");
    assert_eq!(body["error"]["code"], "incompatible_profile");

    for (label, host, profile, needs_acquisition, expected_error) in [
        (
            "below-min-driver",
            controlled_windows_host("540.0", None),
            ProfileFacts {
                target: Some(ProfileTarget {
                    accelerator: TargetAccelerator::NvidiaCuda,
                    os: HostOs::Windows,
                    arch: HostArch::X86_64,
                    min_driver_version: Some("550.54".into()),
                }),
                ..cuda_profile(false, AccessPrerequisite::None)
            },
            true,
            GateError::IncompatibleProfile,
        ),
        (
            "unassessed-mps",
            HostFacts {
                hardware_class: None,
                os: HostOs::Macos,
                arch: HostArch::Aarch64,
                accelerator: HostAccelerator::AppleMps,
            },
            ProfileFacts {
                target: Some(ProfileTarget {
                    accelerator: TargetAccelerator::AppleMps,
                    os: HostOs::Macos,
                    arch: HostArch::Aarch64,
                    min_driver_version: None,
                }),
                mps_assessment_permits: false,
                ..cuda_profile(false, AccessPrerequisite::None)
            },
            true,
            GateError::IncompatibleProfile,
        ),
        (
            "missing-acquisition-credential",
            windows_host(),
            cuda_profile(
                false,
                AccessPrerequisite::TokenRequired {
                    provider_id: "huggingface".into(),
                },
            ),
            true,
            GateError::AcquisitionPrerequisiteMissing,
        ),
        (
            "invalid-declaration",
            windows_host(),
            ProfileFacts {
                declaration_valid: false,
                ..cuda_profile(false, AccessPrerequisite::None)
            },
            false,
            GateError::InvalidDeclaration,
        ),
    ] {
        let result = evaluate_admission(
            &AdmissionContext { host },
            &GateRequest {
                profile: &profile,
                needs_acquisition,
                acquisition_provider: None,
                holds_qualify_grant: true,
                evaluation_consent: true,
            },
        );
        assert_eq!(
            result,
            Err(expected_error),
            "hard refusal {label} must not be bypassed by grant+consent"
        );
    }

    // 4. Retained exact replay succeeds after host/profile gate changes, while a fresh key
    //    takes the revised gate.
    let dir = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    enroll_preparation_clients(&store);
    let auth = store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();
    let req = || {
        dissect3d_api::decode_json::<PreparationOperationRequest>(
            &serde_json::to_vec(&json!({
                "api_version": "1.0",
                "kind": "models.prepare",
                "target": model(),
                "options": {},
                "required_features": [],
            }))
            .unwrap(),
        )
        .unwrap()
    };
    let key = IdempotencyKey::parse("eval-gate-retained-replay").unwrap();
    let catalog = Arc::new(crate::support::fixture_catalog());
    let ordinary_svc = PreparationService::new(
        store.clone(),
        catalog.clone(),
        HostSource::Fixed(windows_host()),
    )
    .with_profile_override(cuda_profile(true, AccessPrerequisite::None));
    let initial = ordinary_svc
        .submit(auth.clone(), key.clone(), req(), None)
        .await
        .unwrap();
    assert!(!initial.replayed);

    let revoked_ordinary_svc =
        PreparationService::new(store, catalog, HostSource::Fixed(windows_host()))
            .with_profile_override(cuda_profile(false, AccessPrerequisite::None));
    let replayed = revoked_ordinary_svc
        .submit(auth.clone(), key, req(), None)
        .await
        .unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.operation_id, initial.operation_id);

    let fresh = revoked_ordinary_svc
        .submit(
            auth,
            IdempotencyKey::parse("eval-gate-fresh-after-drop").unwrap(),
            req(),
            None,
        )
        .await;
    assert!(matches!(
        fresh,
        Err(SubmitError::Gate(GateError::Forbidden))
    ));

    // Confirm tested_support decision on a matching qualified profile.
    assert_eq!(
        evaluate_admission(
            &AdmissionContext {
                host: windows_host()
            },
            &GateRequest {
                profile: &cuda_profile(true, AccessPrerequisite::None),
                needs_acquisition: true,
                acquisition_provider: None,
                holds_qualify_grant: false,
                evaluation_consent: false,
            },
        ),
        Ok(GateDecision::TestedSupport)
    );

    assert_job_qualification_matrix().await;
    println!("evaluation-refusal-and-replay completed");
}

async fn assert_job_qualification_matrix() {
    const SUPPORT_REF: &str = "ref.image-part-count@1.0";
    const RUNTIME_REF: &str = "test.python-cpu@1.0";
    let (fixture, origin, upstream) = controlled_cuda_catalog().await;
    let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../adapters/reference/image-part-count");
    let read = |name| std::fs::read(package.join(name)).unwrap();
    let mut catalog = Catalog::load_controlled_packages(
        vec![crate::support::ControlledPackage {
            index_bytes: read("index.json"),
            document_bytes: [
                "schemas/input.json",
                "schemas/parameters.json",
                "schemas/output.json",
                "runtime.json",
                "support.json",
            ]
            .map(read)
            .into(),
        }],
        crate::support::DiscoveryLimits::default(),
    )
    .unwrap();
    // Use the real admission schemas and an unassessed runtime. The interpreter
    // fixture proves preparation and inventory checks; this host has no controller.
    let model = catalog.models.get_mut(SUPPORT_REF).unwrap();
    model.test_only = false;
    model.declaration["test_only"] = dissect3d_api::DeclarationValue::Bool(false);
    model.asset_closures = fixture.models[MODEL].asset_closures.clone();
    let runtime = catalog.runtimes.get_mut(RUNTIME_REF).unwrap();
    runtime.test_only = false;
    runtime.declaration["test_only"] = dissect3d_api::DeclarationValue::Bool(false);
    let realization = fixture.runtimes[RUNTIME].realization.clone().unwrap();
    runtime.declaration["interpreter"]["version"] =
        dissect3d_api::DeclarationValue::String(realization.python_spec.version.clone());
    runtime.declaration["interpreter"]["sha256"] =
        dissect3d_api::DeclarationValue::String(realization.python_spec.sha256.clone());
    runtime.realization = Some(realization);

    let host_facts = controlled_windows_host("552.0", Some(fixture_hardware_class()));
    let mut invalid_catalog = catalog.clone();
    invalid_catalog
        .models
        .get_mut(SUPPORT_REF)
        .unwrap()
        .asset_closures[0]
        .files[0]
        .sha256 = Some("1".repeat(64));
    let incompatible = Host::start_composed(
        host_facts.clone(),
        None,
        invalid_catalog,
        Some(origin.clone()),
    )
    .await;
    let (status, receipt) = incompatible
        .prepare(
            0x42,
            "job-qualification-integrity-refusal",
            "models.prepare",
            json!({"kind": "model", "selector": SUPPORT_REF}),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let failed = wait_settled(&incompatible, 0x42, &receipt).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["error"], "integrity_check_failed", "{failed}");
    assert!(failed["active_realization_id"].is_null(), "{failed}");
    drop(incompatible);

    let host = Host::start_composed(
        host_facts.clone(),
        None,
        catalog.clone(),
        Some(origin.clone()),
    )
    .await;
    let (status, prepared) = host
        .prepare(
            0x42,
            "job-qualification-prepare",
            "models.prepare",
            json!({"kind": "model", "selector": SUPPORT_REF}),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{prepared}");
    let prepared = wait_settled(&host, 0x42, &prepared).await;
    assert_eq!(prepared["phase"], "activated", "{prepared}");

    let ungranted_input = capture_qualification_input(&host, 0x41).await;
    let granted_input = capture_qualification_input(&host, 0x42).await;
    let job = |input_id: &str, consent| {
        json!({
            "api_version": "1.0",
            "support_ref": SUPPORT_REF,
            "task": {"id": "ref.image-to-parts-count", "version": "1.0"},
            "inputs": {"image": [{"input_id": input_id}]},
            "parameters": {"num_parts": 2},
            "required_features": [],
            "evaluation_consent": consent,
        })
    };
    let key = "job-qualification";
    for (client, input, consent, expected_status, expected_code) in [
        (0x41, &ungranted_input, false, 403, "forbidden"),
        (0x41, &ungranted_input, true, 403, "forbidden"),
        (
            0x42,
            &granted_input,
            false,
            409,
            "evaluation_consent_required",
        ),
    ] {
        let request = job(input.as_str(), consent);
        let (status, response) = submit_qualification_job(&host, client, key, &request).await;
        assert_eq!((status, code(&response)), (expected_status, expected_code));
        assert_eq!(qualification_job_counts(&host), (0, 0));
    }

    let request = job(granted_input.as_str(), true);
    let (status, mut receipt) = submit_qualification_job(&host, 0x42, key, &request).await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(receipt["accepted"], true);
    assert_eq!(receipt["replayed"], false);
    assert_eq!(qualification_job_counts(&host), (1, 1));

    // Restart with an out-of-scope host. Retained bindings precede the fresh gate.
    let out_of_scope = HostFacts {
        os: HostOs::Linux,
        ..host_facts
    };
    let host = host
        .reopen(out_of_scope, None, catalog, Some(origin), |_| {})
        .await;
    let (status, replay) = submit_qualification_job(&host, 0x42, key, &request).await;
    assert_eq!(status, 200, "{replay}");
    receipt["replayed"] = true.into();
    assert_eq!(replay, receipt);

    let (status, fresh) =
        submit_qualification_job(&host, 0x42, "fresh-qualification", &request).await;
    assert_eq!((status, code(&fresh)), (409, "incompatible_profile"));
    let (status, conflict) =
        submit_qualification_job(&host, 0x42, key, &job(granted_input.as_str(), false)).await;
    assert_eq!((status, code(&conflict)), (409, "idempotency_conflict"));
    assert_eq!(qualification_job_counts(&host), (1, 1));
    upstream.abort();
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only verification that the disposable Store has no denied job or binding rows"
)]
fn qualification_job_counts(host: &Host) -> (i64, i64) {
    let db = Connection::open_with_flags(
        host.dir.path().join("engine/metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM submission_bindings)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

async fn capture_qualification_input(host: &Host, client: u8) -> dissect3d_api::InputId {
    let id = format!("{client:02x}").repeat(16);
    let auth = host
        .store
        .authenticate(
            ClientId::parse(format!("cli_{id}")).unwrap(),
            TokenDigest::new(Sha256::digest([client; 32]).into()),
        )
        .unwrap();
    let pixels = base64::engine::general_purpose::STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==")
        .unwrap();
    let root = OwnedRoot::open(&host.dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let captured = InputService::new(host.store.clone(), Arc::new(root))
        .capture(
            auth,
            pixels.len() as u64,
            "image/png".into(),
            futures_util::stream::iter([Ok::<_, std::io::Error>(axum::body::Bytes::from(pixels))]),
        )
        .await
        .unwrap();
    captured.identity.input_id
}

async fn submit_qualification_job(
    host: &Host,
    client: u8,
    key: &str,
    request: &Value,
) -> (u16, Value) {
    let (status, response) = host
        .raw(
            client,
            reqwest::Method::POST,
            "/v1/jobs",
            Some(key),
            Some(request.to_string()),
            None,
        )
        .await;
    (status, serde_json::from_str(&response).unwrap())
}

async fn scenario_readiness_scope_v2() {
    let dir = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let key = store.installation_hmac_key().unwrap();
    let package = ContentDigest::parse("3".repeat(64)).unwrap();

    // Drive live inventory observations through ResourceMonitor -> HostSource::Live.
    let mode = Arc::new(AtomicUsize::new(0));
    let probe_mode = mode.clone();
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(move || {
            let (ordinal, uuid, free_bytes, driver, os_build) =
                match probe_mode.load(Ordering::SeqCst) {
                    0 => (
                        "cuda:0",
                        Some(DEVICE_A),
                        8_000_000_000_u64,
                        "552.0",
                        "19045.6466",
                    ),
                    // 1: telemetry-only change (free VRAM changed, same physical device & ordinal)
                    1 => (
                        "cuda:0",
                        Some(DEVICE_A),
                        2_000_000_000_u64,
                        "552.0",
                        "19045.6466",
                    ),
                    // 2: same-ordinal physical replacement A -> B
                    2 => (
                        "cuda:0",
                        Some(DEVICE_B),
                        8_000_000_000_u64,
                        "552.0",
                        "19045.6466",
                    ),
                    // 3: ordinal move cuda:0 -> cuda:1 for device A
                    3 => (
                        "cuda:1",
                        Some(DEVICE_A),
                        8_000_000_000_u64,
                        "552.0",
                        "19045.6466",
                    ),
                    // 4: driver change
                    4 => (
                        "cuda:0",
                        Some(DEVICE_A),
                        8_000_000_000_u64,
                        "555.0",
                        "19045.6466",
                    ),
                    // 5: OS build change
                    5 => (
                        "cuda:0",
                        Some(DEVICE_A),
                        8_000_000_000_u64,
                        "552.0",
                        "19045.9999",
                    ),
                    // 6: missing physical identity
                    _ => ("cuda:0", None, 8_000_000_000_u64, "552.0", "19045.6466"),
                };
            let mut dev = json!({
                "device_id": ordinal,
                "accelerator_kind": "cuda",
                "name": "Controlled CUDA",
                "driver_or_os_version": driver,
                "memory_model": "discrete_vram",
                "memory": { "total_bytes": 12_000_000_000_u64, "driver_free_bytes": free_bytes }
            });
            if let Some(id) = uuid {
                dev["physical_device_id"] = json!(id);
            }
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "report": {
                        "probe_version": "1.0",
                        "status": "ok",
                        "devices": [dev]
                    },
                    "hardware_classes": {
                        ordinal: {
                            "accelerator_kind": "nvidia_cuda",
                            "os": "windows",
                            "os_build": os_build,
                            "arch": "x86_64",
                            "driver_version": driver,
                            "pci_vendor_id": "0x10de",
                            "pci_device_id": "0x2684",
                            "pci_subsystem_id": "0x168010de"
                        }
                    }
                }))
                .unwrap(),
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy::default(),
    ));

    let host_source = HostSource::Live(monitor.clone());
    assert_eq!(monitor.refresh().await.probe_status, ProbeStatus::Ok);
    let baseline = host_source.readiness_scope(&store).unwrap();
    let base_fp = baseline.fingerprint(&package, Some(&key)).unwrap();

    // Raw physical UUID must never appear in serialized scope or fingerprint.
    let serialized = serde_json::to_string(&baseline).unwrap();
    assert!(!serialized.contains(DEVICE_A));
    assert!(!base_fp.as_str().contains(DEVICE_A));

    // Telemetry-only change (free VRAM + device health) keeps v2 scope and fingerprint identical.
    mode.store(1, Ordering::SeqCst);
    assert_eq!(monitor.refresh().await.probe_status, ProbeStatus::Ok);
    monitor.mark_unhealthy("cuda:0", "device_lost");
    let telemetry = host_source.readiness_scope(&store).unwrap();
    assert_eq!(
        telemetry.fingerprint(&package, Some(&key)).unwrap(),
        base_fp
    );

    // Same-ordinal replacement, ordinal move, driver change, and OS build change each yield
    // distinct fingerprints and HostEnvironmentChanged invalidation.
    let StoredReadinessScope::V2(base_v2) = baseline else {
        panic!("expected v2 scope");
    };
    for (idx, label) in [
        (2, "same-ordinal-swap"),
        (3, "ordinal-move"),
        (4, "driver-change"),
        (5, "os-build-change"),
    ] {
        mode.store(idx, Ordering::SeqCst);
        assert_eq!(monitor.refresh().await.probe_status, ProbeStatus::Ok);
        let changed = host_source.readiness_scope(&store).unwrap();
        assert_ne!(
            changed.fingerprint(&package, Some(&key)).unwrap(),
            base_fp,
            "{label} must change fingerprint"
        );
        let StoredReadinessScope::V2(changed_v2) = changed else {
            panic!("expected v2 scope for {label}");
        };
        assert_eq!(
            changed_v2.invalidations_from(&base_v2),
            [ReadinessInvalidationReason::HostEnvironmentChanged],
            "{label} must report host_environment_changed"
        );
    }

    // Missing physical ID blocks fresh exact readiness.
    mode.store(6, Ordering::SeqCst);
    assert_eq!(monitor.refresh().await.probe_status, ProbeStatus::Ok);
    assert!(
        host_source.readiness_scope(&store).is_none(),
        "missing physical ID must block fresh readiness"
    );

    // Conformance kit version change yields ConformanceKitVersionChanged.
    let mut other_kit = base_v2.clone();
    other_kit.active_kit_version = "1.2".into();
    assert_eq!(
        other_kit.invalidations_from(&base_v2),
        [ReadinessInvalidationReason::ConformanceKitVersionChanged]
    );
    assert_ne!(
        other_kit.fingerprint(&package, &key).unwrap(),
        base_v2.fingerprint(&package, &key).unwrap()
    );

    // Architecture change yields HostEnvironmentChanged + distinct fingerprint,
    // and realization digest change yields a distinct fingerprint.
    let mut other_arch = base_v2.clone();
    other_arch.arch = "aarch64".into();
    assert_eq!(
        other_arch.invalidations_from(&base_v2),
        [ReadinessInvalidationReason::HostEnvironmentChanged]
    );
    assert_ne!(
        other_arch.fingerprint(&package, &key).unwrap(),
        base_v2.fingerprint(&package, &key).unwrap()
    );
    let other_package = ContentDigest::parse("4".repeat(64)).unwrap();
    assert_ne!(
        base_v2.fingerprint(&other_package, &key).unwrap(),
        base_v2.fingerprint(&package, &key).unwrap()
    );

    println!("readiness-scope-v2 completed");
}

async fn controlled_cuda_catalog() -> (Catalog, url::Url, tokio::task::JoinHandle<()>) {
    #[cfg(unix)]
    let runtime_bytes: Vec<u8> = b"#!/bin/sh\nIFS= read -r _\n[ \"$PYTORCH_ENABLE_MPS_FALLBACK\" = 0 ] && [ \"$DISSECT3D_DISALLOW_UNDECLARED_FALLBACK\" = 1 ] && [ -z \"$HTTPS_PROXY\" ]\n".to_vec();
    #[cfg(windows)]
    let runtime_bytes: Vec<u8> = {
        let exe = std::env::current_exe().unwrap();
        let launcher = exe
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples/preparation_fixture_launcher.exe");
        let mut image = std::fs::read(&launcher).expect(
            "build preparation_fixture_launcher first (`cargo build -p dissect3d-engine --example preparation_fixture_launcher --locked`)",
        );
        image.extend_from_slice(b"\nguarded");
        image
    };
    let runtime_digest = hex(&Sha256::digest(&runtime_bytes));
    let shard_bytes = b"declared-fixture-shard".to_vec();
    let shard_digest = hex(&Sha256::digest(&shard_bytes));
    let pin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let rt_body = runtime_bytes.clone();
    let sh_body = shard_bytes.clone();
    let upstream = tokio::spawn(async move {
        let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let rt_body = rt_body.clone();
            let sh_body = sh_body.clone();
            async move {
                match uri.path() {
                    "/api/models/repo/fixture/revision/main" => (
                        axum::http::StatusCode::OK,
                        json!({"sha": pin}).to_string().into_bytes(),
                    ),
                    "/fixture.zip" => (axum::http::StatusCode::OK, rt_body),
                    path if path == format!("/repo/fixture/resolve/{pin}/shards/a.bin") => {
                        (axum::http::StatusCode::OK, sh_body)
                    }
                    _ => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                }
            }
        });
        axum::serve(listener, router).await.unwrap();
    });

    let mut catalog = crate::support::fixture_catalog();
    catalog.runtimes.get_mut(RUNTIME).unwrap().realization = Some(RealizationDescriptor {
        kind: crate::support::declarations::RealizationKind::CuratedBundle,
        python_spec: serde_json::from_value(json!({
            "version": "3.11.9",
            "abi": "cp311",
            "architecture": "x86_64-pc-windows-msvc",
            "sha256": runtime_digest
        }))
        .unwrap(),
        components: vec![RealizationComponent {
            role: "bundle".into(),
            name: "fixture".into(),
            provider_id: "fixture".into(),
            filename: "fixture.zip".into(),
            source_uri: base.join("fixture.zip").unwrap().to_string(),
            version: "1.0".into(),
            sha256: runtime_digest.clone(),
            byte_length: runtime_bytes.len() as u64,
            license_id: "MIT".into(),
            provenance: "controlled".into(),
        }],
        accelerator_target: serde_json::from_value(json!({
            "kind": "nvidia_cuda",
            "os": "windows",
            "arch": "x86_64"
        }))
        .unwrap(),
        declared_cpu_fallbacks: Vec::new(),
        verify_probes: vec![],
    });
    catalog.models.get_mut(MODEL).unwrap().asset_closures = vec![AssetClosure {
        asset_id: "fixture".into(),
        role: "weights".into(),
        provider_id: "huggingface".into(),
        source_repo: "repo/fixture".into(),
        immutable_revision: None,
        mutable_ref: Some("main".into()),
        files: vec![AssetFileSpec {
            relative_path: RelativePath::parse("shards/a.bin").unwrap(),
            sha256: Some(shard_digest),
            byte_length: shard_bytes.len() as u64,
        }],
        license_id: "MIT".into(),
        access_prerequisite: DeclAccessPrerequisite::None,
    }];
    (catalog, base, upstream)
}

async fn wait_settled(host: &Host, client: u8, receipt: &Value) -> Value {
    let id = receipt["operation_id"].as_str().unwrap();
    let path = format!("/v1/operations/{id}");
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (status, snap) = host.get(client, &path).await;
            assert_eq!(status, 200);
            if snap["state"] != "queued" && snap["state"] != "running" {
                break snap;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("operation settled")
}

async fn scenario_verify_dispatch_and_bind_refusal() {
    // A replacement during verification must refuse fresh readiness.
    let (catalog, base, upstream) = controlled_cuda_catalog().await;
    let stage = Arc::new(AtomicUsize::new(0));
    let read_stage = stage.clone();
    let verify_monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(move || {
            let uuid = match read_stage.load(Ordering::SeqCst) {
                0 => Some(DEVICE_A),
                1 => {
                    read_stage.store(2, Ordering::SeqCst);
                    Some(DEVICE_A)
                }
                2 => Some(DEVICE_B),
                _ => None,
            };
            let mut dev = json!({
                "device_id": "cuda:0",
                "accelerator_kind": "cuda",
                "name": "Controlled CUDA",
                "driver_or_os_version": "552.0",
                "memory_model": "discrete_vram",
                "memory": { "total_bytes": 1000, "driver_free_bytes": 500 }
            });
            if let Some(id) = uuid {
                dev["physical_device_id"] = json!(id);
            }
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "report": { "probe_version": "1.0", "status": "ok", "devices": [dev] },
                    "hardware_classes": {
                        "cuda:0": {
                            "accelerator_kind": "nvidia_cuda",
                            "os": "windows",
                            "os_build": "19045.6466",
                            "arch": "x86_64",
                            "driver_version": "552.0",
                            "pci_vendor_id": "0x10de",
                            "pci_device_id": "0x2684",
                            "pci_subsystem_id": "0x168010de"
                        }
                    }
                }))
                .unwrap(),
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy::default(),
    ));
    assert_eq!(verify_monitor.refresh().await.probe_status, ProbeStatus::Ok);
    let host = Host::start_composed_source(
        HostSource::ControlledLive(verify_monitor, HostOs::Windows, HostArch::X86_64),
        Some(cuda_profile(true, AccessPrerequisite::None)),
        catalog.clone(),
        Some(base),
    )
    .await;

    let (status, prepared) = host
        .prepare(
            0x41,
            "device-swap-prep",
            "models.prepare",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{prepared}");
    assert_eq!(
        wait_settled(&host, 0x41, &prepared).await["phase"],
        "activated"
    );

    // Control verify succeeds cleanly on unchanged device A.
    let (status, control) = host
        .prepare(
            0x41,
            "device-swap-ctrl",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{control}");
    let settled_control = wait_settled(&host, 0x41, &control).await;
    assert_eq!(settled_control["phase"], "verified", "{settled_control}");

    let target = resolve_for_task(
        &catalog,
        &serde_json::from_value(model()).unwrap(),
        &controlled_windows_host("552.0", None),
        None,
    )
    .ok()
    .unwrap()
    .target;
    let readiness = || {
        host.store
            .query_active_readiness(target.clone(), catalog.revision.clone())
            .unwrap()
            .unwrap()
            .readiness
            .unwrap()
    };
    let prior = readiness();
    assert!(prior.ready_and_fresh());

    // Swap A -> B during verify refuses fresh readiness with host_environment_changed and no UUID leak.
    stage.store(1, Ordering::SeqCst);
    let (status, swapped) = host
        .prepare(
            0x41,
            "device-swap-verify",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{swapped}");
    let swapped = wait_settled(&host, 0x41, &swapped).await;
    assert_eq!(swapped["state"], "failed", "{swapped}");
    assert!(
        swapped["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "host_environment_changed"),
        "{swapped}"
    );
    assert!(!swapped.to_string().contains(DEVICE_A));
    assert!(!swapped.to_string().contains(DEVICE_B));
    let record = readiness();
    assert_eq!(record.status, ReadinessStatus::Invalid);
    assert_ne!(record.check_id, prior.check_id);
    upstream.abort();

    // Part B: Swap after cached queued eligibility blocks dispatch (0 attempts), and
    // Part C: Swap at Store launch-bind rejects with CoreError::Conflict (0 refs) vs matching control (1 ref).
    let dir = tempfile::tempdir().unwrap();
    let engine_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&engine_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    enroll_preparation_clients(&store);
    let auth = store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();

    let mut prod_catalog = crate::support::fixture_catalog();
    let admission_catalog = prod_catalog.clone();
    prod_catalog.models.get_mut(MODEL).unwrap().test_only = false;
    let rt = prod_catalog.runtimes.get_mut(RUNTIME).unwrap();
    rt.test_only = false;
    rt.declaration["execution_kind"] = json!("managed_python").into();
    rt.realization = catalog.runtimes[RUNTIME].realization.clone();

    let replace = Arc::new(AtomicBool::new(false));
    let probe_replace = replace.clone();
    let dispatch_monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(move || {
            let uuid = if probe_replace.load(Ordering::SeqCst) {
                DEVICE_B
            } else {
                DEVICE_A
            };
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "report": {
                        "probe_version": "1.0",
                        "status": "ok",
                        "devices": [{
                            "device_id": "cuda:0",
                            "accelerator_kind": "cuda",
                            "name": "Controlled CUDA",
                            "driver_or_os_version": "552.0",
                            "memory_model": "discrete_vram",
                            "physical_device_id": uuid,
                            "memory": { "total_bytes": 1000, "driver_free_bytes": 500 }
                        }]
                    },
                    "hardware_classes": {
                        "cuda:0": {
                            "accelerator_kind": "nvidia_cuda",
                            "os": "windows",
                            "os_build": "19045.6466",
                            "arch": "x86_64",
                            "driver_version": "552.0",
                            "pci_vendor_id": "0x10de",
                            "pci_device_id": "0x2684",
                            "pci_subsystem_id": "0x168010de"
                        }
                    }
                }))
                .unwrap(),
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy::default(),
    ));
    assert_eq!(
        dispatch_monitor.refresh().await.probe_status,
        ProbeStatus::Ok
    );
    let live_host =
        HostSource::ControlledLive(dispatch_monitor.clone(), HostOs::Windows, HostArch::X86_64);
    let scope = live_host.readiness_scope(&store).unwrap();
    let hmac_key = store.installation_hmac_key().unwrap();
    let StoredReadinessScope::V2(scope_v2) = scope.clone() else {
        panic!("expected v2 scope");
    };

    let selection = prod_catalog
        .resolve(&crate::support::Selection {
            support_ref: MODEL.into(),
            task: TaskKey::new(TASK_ID, TASK_VERSION).unwrap(),
            runtime_ref: Some(RUNTIME.into()),
            variant: Some("fixture".into()),
        })
        .unwrap();
    let integrity = ContentDigest::parse("5".repeat(64)).unwrap();
    let fingerprint = scope.fingerprint(&integrity, Some(&hmac_key)).unwrap();
    let target = ResolvedPreparationTarget::Model {
        model_id: selection.support_id.clone(),
        runtime_id: selection.runtime_id.clone(),
        variant: Some(selection.variant.clone()),
    };
    let realization_id = "rel_physical_swap_controlled";
    let config_id = target.readiness_configuration(realization_id, &prod_catalog.revision);
    let check_id = "check_physical_swap_scope".to_owned();
    let readiness_snapshot = dissect3d_api::PreparedReadiness {
        check_id: check_id.clone(),
        runtime_realization: realization_id.to_owned(),
        fingerprint: fingerprint.clone(),
        integrity_sha256: integrity.clone(),
    };
    activate_model_readiness(
        &store,
        &auth,
        "device-swap-activate",
        &target,
        realization_id,
        &integrity,
        ReadinessRecord {
            check_id,
            configuration_id: config_id,
            realization_id: realization_id.to_owned(),
            fingerprint,
            scope: Some(scope),
            checked_at_ms: 1,
            status: ReadinessStatus::Ready,
            freshness: ReadinessFreshness::Fresh,
            findings: Vec::new(),
            invalidation_reasons: Vec::new(),
        },
    );

    let captured = capture_obj_input(&engine_path, &store, &auth).await;
    let request: ExecutionJobRequest = decode_execution_request(
        &serde_json::to_vec(&json!({
            "api_version": "1.0",
            "support_ref": MODEL,
            "runtime_ref": RUNTIME,
            "variant": "fixture",
            "task": { "id": TASK_ID, "version": TASK_VERSION },
            "inputs": { "mesh": [{ "input_id": captured.identity.input_id.as_str() }] },
            "parameters": {},
            "required_features": [dissect3d_api::EXECUTION_FEATURE],
            "evaluation_consent": false,
            "execution": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let prepared_admission = PreparedAdmission::from_verified_profile(
        selection.clone(),
        readiness_snapshot.clone(),
        &prod_catalog.revision,
    );
    let candidate = build_prepared_execution_candidate(
        &engine_path,
        &store,
        &auth,
        &admission_catalog,
        &prepared_admission,
        &request,
    );
    let accepted = store
        .accept_execution_job(
            auth.clone(),
            IdempotencyKey::parse("device-swap-queued-job").unwrap(),
            request,
            candidate,
        )
        .unwrap();

    let prod_catalog = Arc::new(prod_catalog);
    let prep_svc = Arc::new(PreparationService::new(
        store.clone(),
        prod_catalog.clone(),
        live_host,
    ));
    let source = Arc::new(ProductionAttemptSource::new(
        store.clone(),
        prod_catalog.clone(),
        prep_svc,
        dispatch_monitor,
        Arc::new(LoadedWorkers::default()),
    ));

    // Cached eligibility is Ready while device A is present.
    let queued = store.queued_candidates(0, 1).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(matches!(
        source.eligibility(&queued[0]),
        Eligibility::Ready { .. }
    ));
    let control = {
        let source = source.clone();
        let candidate = queued.into_iter().next().unwrap();
        tokio::task::spawn_blocking(move || {
            source.dispatch_eligibility(&candidate, &ShutdownClock::default())
        })
        .await
        .unwrap()
    };
    assert!(matches!(control, Eligibility::Managed { .. }));

    // Swap A -> B before dispatch: dispatch_turn blocks with not_prepared and creates 0 attempts.
    replace.store(true, Ordering::SeqCst);
    let store_for_turn = store.clone();
    let turn = tokio::task::spawn_blocking(move || {
        dispatch_turn(
            &*store_for_turn,
            |c| source.dispatch_eligibility(c, &ShutdownClock::default()),
            1,
        )
    })
    .await
    .unwrap();
    assert_eq!(turn.blocked, [(accepted.job_id.clone(), "not_prepared")]);
    assert!(turn.dispatched.is_empty());

    #[expect(
        clippy::disallowed_methods,
        reason = "Read-only test inspection of disposable SQLite store rows"
    )]
    let db = Connection::open(engine_path.join("metadata.sqlite3")).unwrap();
    let attempts: i64 = db
        .query_row(
            "SELECT count(*) FROM job_attempts WHERE job_id = ?1",
            [accepted.job_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0);

    // Part C: Store launch-bind rejects missing or swapped physical proof (0 refs) and
    // accepts only matching proof bound to the allocated device A (1 ref).
    let resolved_json: String = db
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id = ?1",
            [accepted.job_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let now = Instant::now();
    let dispatched = store
        .dispatch_attempt_with_evidence(
            DispatchRequest {
                job_id: accepted.job_id.clone(),
                expected_revision: 1,
                resolved_json,
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: selection.support_id.clone(),
                sample: DeviceSample {
                    device_id: "cuda:0".into(),
                    memory: SampledMemory::Discrete {
                        physical_id: PhysicalDeviceId::parse(DEVICE_A).unwrap(),
                        total_bytes: 1000,
                        free_bytes: 500,
                    },
                    started: now,
                    observed: now,
                },
                deadline: now + Duration::from_secs(10),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
        .unwrap();

    let mut swapped_scope = scope_v2.clone();
    swapped_scope.keyed_physical_device_hmac = hmac_key
        .bind_device(AcceleratorKind::Cuda, DEVICE_B)
        .unwrap();
    assert_eq!(
        store.bind_job_preparation_refs(
            accepted.job_id.clone(),
            dispatched.attempt_id.clone(),
            target.clone(),
            prod_catalog.revision.clone(),
            readiness_snapshot.clone(),
            None,
        ),
        Err(CoreError::Conflict)
    );
    assert_eq!(
        store.bind_job_preparation_refs(
            accepted.job_id.clone(),
            dispatched.attempt_id.clone(),
            target.clone(),
            prod_catalog.revision.clone(),
            readiness_snapshot.clone(),
            Some(swapped_scope),
        ),
        Err(CoreError::Conflict)
    );
    let refs_before: i64 = db
        .query_row(
            "SELECT count(*) FROM job_preparation_refs WHERE job_id = ?1",
            [accepted.job_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(refs_before, 0);

    // Unchanged control succeeds and binds exactly 1 ref.
    store
        .bind_job_preparation_refs(
            accepted.job_id.clone(),
            dispatched.attempt_id,
            target,
            prod_catalog.revision.clone(),
            readiness_snapshot,
            Some(scope_v2),
        )
        .unwrap();
    let refs_after: i64 = db
        .query_row(
            "SELECT count(*) FROM job_preparation_refs WHERE job_id = ?1",
            [accepted.job_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(refs_after, 1);

    println!("verify-dispatch-and-bind-refusal completed");
}

async fn scenario_v3_store_v1_v2_readiness_and_downgrade() {
    // Part A: Dual-version v1/v2 readiness reading on Store v3 preserves exact v1 fingerprint,
    // findings, and retired offline slots while marking v1 invalid (host_environment_changed).
    let realization = ContentDigest::parse("2".repeat(64)).unwrap();
    let v1_payload = json!({
        "check_id": "check_v1_historical",
        "configuration_id": "1".repeat(64),
        "realization_id": "realization_v1",
        "fingerprint": "c8f11c3851c744079dfa3f9e946a5946597b2e6920e38864c26a11c0bfcbafca",
        "scope": {
            "host_os_build": "19045",
            "accelerator_identity": "cuda:0",
            "driver_version": "552.0",
            "offline_policy_revision": "old-policy",
            "offline_coverage_revision": "old-coverage",
            "conformance_kit_version": "1.2"
        },
        "checked_at_ms": 1,
        "status": "ready",
        "freshness": "fresh",
        "findings": [{ "code": "old_finding", "field": "readiness", "guidance": "verify" }],
        "invalidation_reasons": []
    });
    let old: ReadinessRecord =
        dissect3d_api::decode_json(&serde_json::to_vec(&v1_payload).unwrap()).unwrap();
    assert_eq!(old.check_id, "check_v1_historical");
    assert!(old.requires_physical_reverification());
    assert_eq!(old.findings[0].code, "old_finding");
    let Some(StoredReadinessScope::V1(v1_scope)) = &old.scope else {
        panic!("expected v1 scope");
    };
    assert_eq!(v1_scope.fingerprint(&realization).unwrap(), old.fingerprint);

    let v2_payload = json!({
        "check_id": "check_v2_current",
        "configuration_id": "4".repeat(64),
        "realization_id": "realization_v1",
        "fingerprint": "2a4ae61a93402133ab25c12f63c00909eba5dbceabd9c1d9400bf12ea220ca6a",
        "scope": {
            "scope_version": 2,
            "os": "windows",
            "os_build": "19045",
            "arch": "x86_64",
            "active_kit_version": "1.3",
            "accelerator_kind": "cuda",
            "selected_ordinal": "cuda:0",
            "driver_scope": "552.0",
            "keyed_physical_device_hmac": "3".repeat(64)
        },
        "checked_at_ms": 2,
        "status": "ready",
        "freshness": "fresh",
        "findings": [],
        "invalidation_reasons": []
    });
    let current: ReadinessRecord =
        dissect3d_api::decode_json(&serde_json::to_vec(&v2_payload).unwrap()).unwrap();
    assert!(!current.requires_physical_reverification());
    let Some(StoredReadinessScope::V2(v2_scope)) = &current.scope else {
        panic!("expected v2 scope");
    };
    assert_eq!(
        v2_scope
            .fingerprint(&realization, &InstallationHmacKey::new([0x42; 32]))
            .unwrap(),
        current.fingerprint
    );

    // Part B: Reverify settles a new v2 readiness record in Store v3 while a prior job bound
    // to the historical v1 check retains its original resolved_json/check_id and exact replay
    // returns replayed: true with 0 attempts.
    let dir_c = tempfile::tempdir().unwrap();
    let engine_path = dir_c.path().join("engine");
    let root_c = OwnedRoot::create_private(&engine_path, RootPurpose::EngineData).unwrap();
    let lease_c = AuthorityLease::acquire(&root_c).unwrap();
    let store = Arc::new(Store::open(root_c, lease_c, &CorePolicy::default()).unwrap());
    enroll_preparation_clients(&store);
    let auth = store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();

    let catalog = crate::support::fixture_catalog();
    let selection = catalog
        .resolve(&crate::support::Selection {
            support_ref: MODEL.into(),
            task: TaskKey::new(TASK_ID, TASK_VERSION).unwrap(),
            runtime_ref: Some(RUNTIME.into()),
            variant: Some("fixture".into()),
        })
        .unwrap();
    let legacy_scope = ReadinessScope {
        host_os_build: Some("19045".into()),
        accelerator_identity: Some("cuda:0".into()),
        driver_version: Some("552.0".into()),
        offline_policy_revision: Some("retired-policy".into()),
        offline_coverage_revision: Some("retired-coverage".into()),
        conformance_kit_version: Some("1.2".into()),
    };
    let integrity = ContentDigest::parse("7".repeat(64)).unwrap();
    let target = ResolvedPreparationTarget::Model {
        model_id: selection.support_id.clone(),
        runtime_id: selection.runtime_id.clone(),
        variant: Some(selection.variant.clone()),
    };
    let realization_id = "rel_historical_v1_readiness";
    let config_id = target.readiness_configuration(realization_id, &catalog.revision);
    let legacy_check_id = "check_before_physical_scope".to_owned();
    let legacy_fp = legacy_scope.fingerprint(&integrity).unwrap();
    let admitted = dissect3d_api::PreparedReadiness {
        check_id: legacy_check_id.clone(),
        runtime_realization: realization_id.to_owned(),
        fingerprint: legacy_fp.clone(),
        integrity_sha256: integrity.clone(),
    };
    let old_record = ReadinessRecord {
        check_id: legacy_check_id.clone(),
        configuration_id: config_id,
        realization_id: realization_id.to_owned(),
        fingerprint: legacy_fp.clone(),
        scope: Some(StoredReadinessScope::V1(legacy_scope)),
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: vec![dissect3d_api::ObservationReason {
            code: "old_finding".into(),
            field: "readiness".into(),
            guidance: "verify".into(),
        }],
        invalidation_reasons: Vec::new(),
    };
    activate_model_readiness(
        &store,
        &auth,
        "historical-v1-activate",
        &target,
        realization_id,
        &integrity,
        old_record.clone(),
    );

    // Public observation projection of the persisted v1 record in Store v3 must report
    // invalid (host_environment_changed) while preserving the exact v1 fingerprint and findings.
    let mut obs_catalog = catalog.clone();
    let obs_model = obs_catalog.models.get_mut(MODEL).unwrap();
    obs_model.test_only = false;
    obs_model.asset_closures = vec![AssetClosure {
        asset_id: "fixture".into(),
        role: "weights".into(),
        provider_id: "huggingface".into(),
        source_repo: "repo/fixture".into(),
        immutable_revision: Some("a".repeat(40)),
        mutable_ref: None,
        files: vec![AssetFileSpec {
            relative_path: RelativePath::parse("shards/a.bin").unwrap(),
            sha256: Some("7".repeat(64)),
            byte_length: 1,
        }],
        license_id: "MIT".into(),
        access_prerequisite: DeclAccessPrerequisite::None,
    }];
    obs_catalog.runtimes.get_mut(RUNTIME).unwrap().realization = Some(
        serde_json::from_value(json!({
            "kind": "curated_bundle",
            "python_spec": {
                "version": "3.11.9",
                "abi": "cp311",
                "architecture": "x86_64-pc-windows-msvc",
                "sha256": "3".repeat(64)
            },
            "accelerator_target": {
                "kind": "nvidia_cuda",
                "os": "windows",
                "arch": "x86_64"
            },
            "components": [],
            "verify_probes": []
        }))
        .unwrap(),
    );
    let v3_monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(move || {
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "report": {
                        "probe_version": "1.0",
                        "status": "ok",
                        "devices": [{
                            "device_id": "cuda:0",
                            "accelerator_kind": "cuda",
                            "name": "Controlled CUDA",
                            "driver_or_os_version": "552.0",
                            "memory_model": "discrete_vram",
                            "physical_device_id": DEVICE_A,
                            "memory": { "total_bytes": 1000, "driver_free_bytes": 500 }
                        }]
                    },
                    "hardware_classes": {
                        "cuda:0": {
                            "accelerator_kind": "nvidia_cuda",
                            "os": "windows",
                            "os_build": "19045.6466",
                            "arch": "x86_64",
                            "driver_version": "552.0",
                            "pci_vendor_id": "0x10de",
                            "pci_device_id": "0x2684",
                            "pci_subsystem_id": "0x168010de"
                        }
                    }
                }))
                .unwrap(),
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy::default(),
    ));
    assert_eq!(v3_monitor.refresh().await.probe_status, ProbeStatus::Ok);
    let catalog_arc = Arc::new(obs_catalog);
    let obs_service = Arc::new(PreparationService::new(
        store.clone(),
        catalog_arc.clone(),
        HostSource::Live(v3_monitor),
    ));
    let obs_source = obs_service.observations(Arc::new(crate::support::PhaseTwoFacts));
    let projected = obs_source.facts(&crate::support::InspectionScope::Selection(
        crate::support::InspectionSelection {
            support_ref: MODEL.into(),
            task: TaskKey::new(TASK_ID, TASK_VERSION).unwrap(),
            runtime_ref: RUNTIME.into(),
            variant: "fixture".into(),
            unresolved_paths: Vec::new(),
        },
    ));
    assert_eq!(projected.readiness_status, "invalid", "{projected:?}");
    assert!(
        projected
            .invalidation_reasons
            .iter()
            .any(|reason| reason.code == "host_environment_changed"),
        "{projected:?}"
    );
    assert_eq!(
        projected.fingerprint.as_deref(),
        Some(legacy_fp.as_str()),
        "{projected:?}"
    );
    assert!(
        projected
            .findings
            .iter()
            .any(|finding| finding.code == "old_finding"),
        "{projected:?}"
    );

    let captured = capture_obj_input(&engine_path, &store, &auth).await;
    let request: ExecutionJobRequest = decode_execution_request(
        &serde_json::to_vec(&json!({
            "api_version": "1.0",
            "support_ref": MODEL,
            "runtime_ref": RUNTIME,
            "variant": "fixture",
            "task": { "id": TASK_ID, "version": TASK_VERSION },
            "inputs": { "mesh": [{ "input_id": captured.identity.input_id.as_str() }] },
            "parameters": {},
            "required_features": [dissect3d_api::EXECUTION_FEATURE],
            "evaluation_consent": false,
            "execution": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let prepared =
        PreparedAdmission::from_verified_profile(selection, admitted.clone(), &catalog.revision);
    let job_key = IdempotencyKey::parse("historical-v1-prior-job").unwrap();
    let accepted = store
        .accept_execution_job(
            auth.clone(),
            job_key.clone(),
            request.clone(),
            build_prepared_execution_candidate(
                &engine_path,
                &store,
                &auth,
                &catalog,
                &prepared,
                &request,
            ),
        )
        .unwrap();

    #[expect(
        clippy::disallowed_methods,
        reason = "Read-only test inspection of disposable SQLite store rows"
    )]
    let db_c = Connection::open(engine_path.join("metadata.sqlite3")).unwrap();
    let version: i64 = db_c
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 4);
    let original_v1_row: String = db_c
        .query_row(
            "SELECT record_json FROM readiness_records WHERE check_id = ?1",
            [&legacy_check_id],
            |row| row.get(0),
        )
        .unwrap();

    // Settle a new v2 verification operation.
    let op = store
        .accept_preparation_operation(
            auth.clone(),
            IdempotencyKey::parse("historical-v1-reverify").unwrap(),
            PreparationOperationKind::ModelsVerify,
            target.clone(),
            None,
        )
        .unwrap();
    store
        .update_preparation_phase(
            op.operation_id.clone(),
            OperationUpdate {
                phase: PreparationOperationPhase::Verifying,
                findings: Vec::new(),
                progress: None,
                error: None,
            },
        )
        .unwrap();
    let inst_key = store.installation_hmac_key().unwrap();
    let v2_physical = ReadinessScopeV2 {
        scope_version: 2,
        os: "windows".into(),
        os_build: "19045.6466".into(),
        arch: "x86_64".into(),
        active_kit_version: ACTIVE_CONFORMANCE_KIT_VERSION.into(),
        accelerator_kind: AcceleratorKind::Cuda,
        selected_ordinal: "cuda:0".into(),
        driver_scope: Some("552.0".into()),
        keyed_physical_device_hmac: inst_key
            .bind_device(AcceleratorKind::Cuda, DEVICE_A)
            .unwrap(),
    };
    let new_check_id = format!("check_{}", op.operation_id.as_str());
    store
        .settle_preparation_verification(
            ReadinessRecord {
                check_id: new_check_id.clone(),
                fingerprint: v2_physical.fingerprint(&integrity, &inst_key).unwrap(),
                scope: Some(StoredReadinessScope::V2(v2_physical)),
                checked_at_ms: 2,
                findings: Vec::new(),
                ..old_record
            },
            VerificationSettlement {
                operation_id: op.operation_id,
                error: None,
            },
        )
        .unwrap();

    // Latest readiness is now the new v2 check; historical v1 row bytes are preserved untouched.
    let latest = store
        .query_active_readiness(target, catalog.revision.clone())
        .unwrap()
        .unwrap();
    assert_eq!(latest.readiness.unwrap().check_id, new_check_id);
    let retained_v1_row: String = db_c
        .query_row(
            "SELECT record_json FROM readiness_records WHERE check_id = ?1",
            [&legacy_check_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained_v1_row, original_v1_row);

    // Exact replay returns the original job with its original v1 binding and 0 attempts.
    let replay = store
        .accept_execution_job(
            auth.clone(),
            job_key,
            request.clone(),
            build_prepared_execution_candidate(
                &engine_path,
                &store,
                &auth,
                &catalog,
                &prepared,
                &request,
            ),
        )
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.job_id, accepted.job_id);
    let snapshot = store.execution_job_snapshot(auth, accepted.job_id).unwrap();
    assert_eq!(snapshot.resolved.readiness, admitted);
    assert!(snapshot.summary.attempt_id.is_none());

    let resolved_json: String = db_c
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id = ?1",
            [snapshot.summary.job_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let parsed_resolved: ResolvedJob = serde_json::from_str(&resolved_json).unwrap();
    assert_eq!(parsed_resolved.readiness.check_id, legacy_check_id);

    println!("v3-store-v1-v2-readiness-and-downgrade completed");
}

#[tokio::test]
#[ignore = "Invoked by crates/engine/tests/preparation_evidence_and_readiness.rs via DISSECT3D_EVIDENCE_READINESS_TEST_HOST"]
async fn run_evidence_and_readiness_scenario() {
    let scenario = std::env::var("DISSECT3D_EVIDENCE_READINESS_SCENARIO")
        .expect("set DISSECT3D_EVIDENCE_READINESS_SCENARIO");
    match scenario.as_str() {
        "ordinary-catalog-authority" => scenario_ordinary_catalog_authority().await,
        "evaluation-refusal-and-replay" => scenario_evaluation_refusal_and_replay().await,
        "readiness-scope-v2" => scenario_readiness_scope_v2().await,
        "verify-dispatch-and-bind-refusal" => scenario_verify_dispatch_and_bind_refusal().await,
        "v3-store-v1-v2-readiness-and-downgrade" => {
            scenario_v3_store_v1_v2_readiness_and_downgrade().await
        }
        other => panic!("unknown evidence-and-readiness scenario: {other}"),
    }
}
