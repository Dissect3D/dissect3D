#![expect(
    clippy::unwrap_used,
    reason = "integration test helpers; engineering.md Rule 6 permits unwrap in test setup"
)]
//! Direct wire-schema fixture verification for the FEAT-15 additions:
//! `part-set-manifest.schema.json` (`PartSetManifest`), the optional
//! `ExecutionJobSnapshot.validation_findings` and `EngineInfo.adapter_platform`.
//! The `rp-0.1` records stay byte-for-byte compatible.
use dissect3d_api::{
    ADAPTER_PLATFORM_CONTRACT_VERSION, AdapterPlatformCapability, EngineInfo, ExecutionJobSnapshot,
    ManifestDecodeError, PART_SET_MANIFEST_FEATURE, ParsedResultManifest, PartSetManifest,
    RESULT_FEATURE, SUPPORTED_TASK_SHAPES, ValidationFinding, decode_any_result_manifest,
    decode_execution_json, decode_part_set_manifest, decode_result_manifest,
};
use serde_json::{Value, json};

const ART_0: &str = "art_00000000000000000000000000000000";
const ART_1: &str = "art_11111111111111111111111111111111";
const ART_2: &str = "art_22222222222222222222222222222222";
const SHA: &str = "b391f08159e507ad3a0fa80558bdb046e150e38868378c9972072d54ad65f858";

fn identity() -> Value {
    json!([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1])
}

fn rp01() -> Value {
    serde_json::from_str::<Value>(include_str!("fixtures/result_publication.json")).unwrap()
        ["complete_mesh_copy"]
        .clone()
}

fn file(artifact_id: &str, filename: &str, role: &str, fidelity: &str) -> Value {
    json!({
        "artifact_id": artifact_id,
        "filename": filename,
        "role": role,
        "format": "obj",
        "media_type": "model/obj",
        "byte_length": 64,
        "sha256": SHA,
        "mandatory": true,
        "availability": "available",
        "fidelity": fidelity,
    })
}

fn component(id: &str, index: u32, artifact_id: &str) -> Value {
    json!({
        "component_id": id,
        "part_index": index,
        "artifact_ids": [artifact_id],
        "parent_id": null,
        "status": "valid",
        "failure_reason": null,
        "local_transform": identity(),
    })
}

/// Minimal non-segmentation `image_part_count`-style manifest: only required keys.
fn part_set() -> Value {
    let provenance = rp01()["provenance"].clone();
    json!({
        "manifest_version": "1.0",
        "required_features": [PART_SET_MANIFEST_FEATURE],
        "result_id": "res_33333333333333333333333333333333",
        "job_id": "job_44444444444444444444444444444444",
        "attempt_id": "att_55555555555555555555555555555555",
        "publication_id": "pub_66666666666666666666666666666666",
        "published_at_ms": 1_764_750_000_000_u64,
        "files": [
            file(ART_0, "part_0.obj", "part_mesh", "generated_part"),
            file(ART_1, "part_1.obj", "part_mesh", "generated_part"),
        ],
        "components": [component("part_0", 0, ART_0), component("part_1", 1, ART_1)],
        "assembly": {
            "matrix_storage": "column_major",
            "vectors": "column",
            "composition": "parent_world_times_local",
        },
        "coordinates": {
            "axes": "unknown",
            "handedness": "unknown",
            "units": "unknown",
            "scale_assumption": "unknown",
        },
        "materials": {"status": "none", "artifact_ids": []},
        "provenance": {
            "resolved": provenance["resolved"],
            "input_identities": provenance["input_identities"],
            "effective_seed": null,
            "preprocessing_path": null,
            "declared_cpu_fallbacks": [],
            "intentional_modifications": [],
            "conformance_kit_version": null,
            "transformations": [],
            "reproducibility_limits": ["cpu reference adapter"],
        },
        "validation": {
            "validator_id": "dissect3d.part_set.validator",
            "validator_revision": "1",
            "policy": "part-set-declaration-v1",
            "geometry_valid": true,
            "part_count_valid": true,
            "segmentation_valid": null,
            "partial": false,
            "missing_components": [],
            "findings": [],
        },
    })
}

#[test]
fn assembly_requires_resolved_acyclic_parent_links() {
    let mut manifest = part_set();
    manifest["components"][1]["parent_id"] = json!("part_0");
    assert!(decode_part_set_manifest(&serde_json::to_vec(&manifest).unwrap()).is_ok());
    for parent in ["missing", "part_0", "part_1"] {
        manifest["components"][0]["parent_id"] = json!(parent);
        assert!(
            decode_part_set_manifest(&serde_json::to_vec(&manifest).unwrap()).is_err(),
            "unexpectedly accepted parent {parent}"
        );
    }
}

/// Segmentation manifest exercising `target_artifact_id` and every scalable
/// optional field (auxiliary files, `bounds_aabb`, `appearance`,
/// `coordinates.space`, `materials.slots`, `pipeline_stages`, `task_extensions`).
fn segmentation_full() -> Value {
    let mut value = part_set();
    value["files"][0]["fidelity"] = json!("segmented_part");
    value["files"][1]["fidelity"] = json!("segmented_part");
    value["files"].as_array_mut().unwrap().push(file(
        ART_2,
        "cleaned.obj",
        "assembled_mesh",
        "auxiliary_artifact",
    ));
    value["files"][2]["mandatory"] = json!(false);
    value["components"][0]["bounds_aabb"] = json!([-1, -1, -1, 1, 1, 1]);
    value["components"][0]["appearance"] =
        json!({"has_uvs": false, "has_vertex_colors": true, "has_textures": false});
    value["components"][0]["source_face_indices"] = json!([0, 1]);
    value["components"][1]["source_face_indices"] = json!([2]);
    value["components"][1]["parent_id"] = json!("part_0");
    value["segmentation"] = json!({
        "input_role": "mesh",
        "target_artifact_id": ART_2,
        "input_face_count": 4,
        "assigned_face_count": 3,
        "unassigned_input_faces": [3],
    });
    value["assembly"]["normalization_transform"] = identity();
    value["assembly"]["inverse_normalization_transform"] = Value::Null;
    value["coordinates"]["space"] = json!("input");
    value["materials"] = json!({
        "status": "present",
        "artifact_ids": [ART_2],
        "slots": [{"slot": "albedo", "artifact_id": ART_2}, {"slot": "mtl", "artifact_id": null}],
    });
    value["provenance"]["effective_seed"] = json!(42);
    value["provenance"]["preprocessing_path"] = json!("mesh_clean");
    value["provenance"]["pipeline_stages"] = json!(["p3sam", "postprocess"]);
    value["provenance"]["declared_cpu_fallbacks"] = json!(["aten::nonzero"]);
    value["provenance"]["intentional_modifications"] = json!(["deterministic seed"]);
    value["provenance"]["conformance_kit_version"] = json!("1.0");
    value["validation"]["segmentation_valid"] = json!(true);
    value["validation"]["findings"] = json!([
        {"severity": "info", "code": "face_reindexed", "component_id": "part_0", "part_index": 0},
        {"severity": "warning", "code": "thin_part"},
    ]);
    value["task_extensions"] = json!({"dissect3d.splat/1.0": {"points": 12}});
    value
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn assert_exact_roundtrip(value: &Value) -> PartSetManifest {
    let manifest = decode_part_set_manifest(&bytes(value)).unwrap();
    manifest.validate().unwrap();
    assert_eq!(&serde_json::to_value(&manifest).unwrap(), value);
    assert_eq!(
        decode_part_set_manifest(&serde_json::to_vec(&manifest).unwrap()).unwrap(),
        manifest
    );
    manifest
}

#[test]
fn valid_part_set_fixtures_decode_validate_and_roundtrip_exactly() {
    let minimal = assert_exact_roundtrip(&part_set());
    assert_eq!(minimal.components.len(), 2);
    assert!(minimal.segmentation.is_none());
    let full = assert_exact_roundtrip(&segmentation_full());
    let segmentation = full.segmentation.as_ref().unwrap();
    assert_eq!(
        segmentation.target_artifact_id,
        Some(Some(ART_2.to_owned()))
    );
    assert_eq!(full.validation.findings[0].part_index, Some(0));
    assert_eq!(full.validation.findings[1].component_id, None);
    // An explicit `target_artifact_id: null` stays distinct from an absent key.
    let mut null_target = segmentation_full();
    null_target["segmentation"]["target_artifact_id"] = Value::Null;
    let manifest = assert_exact_roundtrip(&null_target);
    assert_eq!(
        manifest.segmentation.unwrap().target_artifact_id,
        Some(None)
    );
    // Unknown extra features are schema-valid for the closed record itself.
    let mut extra = part_set();
    extra["required_features"] = json!([PART_SET_MANIFEST_FEATURE, "dissect3d.extra/1"]);
    assert_exact_roundtrip(&extra);
}

#[test]
fn every_scalable_optional_field_is_individually_accepted() {
    let full = segmentation_full();
    for pointer in [
        "/components/0/bounds_aabb",
        "/components/0/appearance",
        "/components/0/source_face_indices",
        "/segmentation/target_artifact_id",
        "/assembly/normalization_transform",
        "/coordinates/space",
        "/materials/slots",
        "/provenance/pipeline_stages",
        "/task_extensions",
    ] {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let mut value = part_set();
        if parent == "/segmentation" {
            value["segmentation"] = full["segmentation"].clone();
            value["segmentation"]
                .as_object_mut()
                .unwrap()
                .retain(|k, _| k != "target_artifact_id");
        }
        if parent == "/materials" || parent == "/segmentation" {
            value["files"] = full["files"].clone();
        }
        if parent == "/materials" {
            value["materials"]["artifact_ids"] = json!([ART_2]);
        }
        let target = if parent.is_empty() {
            &mut value
        } else {
            value.pointer_mut(parent).unwrap()
        };
        target
            .as_object_mut()
            .unwrap()
            .insert(key.to_owned(), full.pointer(pointer).unwrap().clone());
        assert_exact_roundtrip(&value);
    }
}

#[test]
fn negative_part_set_fixtures_are_rejected() {
    let replace: Vec<(&str, Value)> = vec![
        ("/manifest_version", json!("2.0")),
        ("/required_features", json!(["result_publication.rp-0.1"])),
        ("/required_features", json!([])),
        (
            "/required_features",
            json!([PART_SET_MANIFEST_FEATURE, PART_SET_MANIFEST_FEATURE]),
        ),
        ("/result_id", json!("res_XYZ")),
        ("/job_id", json!("job_1")),
        ("/files", json!([])),
        ("/files/0/byte_length", json!(268_435_457_u64)),
        ("/files/0/byte_length", json!(0)),
        ("/files/0/format", json!("fbx")),
        ("/files/0/role", json!("texture")),
        ("/files/0/fidelity", json!("lossy")),
        ("/files/0/availability", json!("gone")),
        ("/files/0/media_type", json!("Model/OBJ")),
        ("/files/0/filename", json!("../escape.obj")),
        ("/files/0/filename", json!("manifest.json")),
        ("/files/1/artifact_id", json!(ART_0)),
        ("/files/1/filename", json!("part_0.obj")),
        ("/components", json!([])),
        ("/components/0/local_transform", json!([1, 0, 0, 1])),
        ("/components/0/local_transform/3", json!("0")),
        ("/components/0/bounds_aabb", json!([0, 0, 0])),
        ("/components/0/part_index", json!(64)),
        ("/components/1/part_index", json!(0)),
        ("/components/1/component_id", json!("part_0")),
        ("/components/0/component_id", json!("-bad")),
        ("/components/0/status", json!("ok")),
        ("/components/0/failure_reason", json!("")),
        ("/components/0/artifact_ids", json!([ART_2])),
        ("/components/0/appearance", json!({"has_uvs": true})),
        ("/assembly/matrix_storage", json!("row_major")),
        ("/coordinates/handedness", json!("sideways")),
        ("/coordinates/space", json!("world")),
        ("/materials/status", json!("maybe")),
        ("/materials/artifact_ids", json!([ART_2])),
        ("/provenance/input_identities", json!([])),
        ("/provenance/input_identities/0/byte_length", json!(0)),
        (
            "/provenance/input_identities/0/byte_length",
            json!(268_435_457_u64),
        ),
        (
            "/provenance/input_identities/0/media_type",
            json!("NOT A MIME"),
        ),
        (
            "/provenance/input_identities/0/media_type",
            json!("Image/PNG"),
        ),
        ("/provenance/effective_seed", json!(1.5)),
        ("/provenance/conformance_kit_version", json!("v1")),
        (
            "/validation/validator_id",
            json!("dissect3d.test.validator"),
        ),
        ("/validation/validator_revision", json!("2")),
        (
            "/validation/policy",
            json!("positive-index-triangular-obj-v1"),
        ),
        (
            "/validation/findings",
            json!([{"severity": "fatal", "code": "x"}]),
        ),
        (
            "/validation/findings",
            json!([{"severity": "error", "code": "x", "part_index": 64}]),
        ),
        ("/task_extensions", json!({"BadKey": {}})),
        ("/task_extensions", json!({"dissect3d.splat/1.0": 1})),
    ];
    for (pointer, replacement) in replace {
        let mut value = part_set();
        if let Some(slot) = value.pointer_mut(pointer) {
            *slot = replacement.clone();
        } else {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            let target = if parent.is_empty() {
                &mut value
            } else {
                value.pointer_mut(parent).unwrap()
            };
            target
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), replacement.clone());
        }
        assert!(
            decode_part_set_manifest(&bytes(&value)).is_err(),
            "{pointer} = {replacement} must be rejected"
        );
    }
    // Unknown fields at every closed level, and missing required keys.
    for parent in ["", "/files/0", "/components/0", "/assembly", "/validation"] {
        let mut value = part_set();
        let target = if parent.is_empty() {
            &mut value
        } else {
            value.pointer_mut(parent).unwrap()
        };
        target
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), json!(1));
        assert!(
            decode_part_set_manifest(&bytes(&value)).is_err(),
            "{parent}"
        );
    }
    for key in ["validation", "provenance", "components"] {
        let mut value = part_set();
        value.as_object_mut().unwrap().remove(key);
        assert!(decode_part_set_manifest(&bytes(&value)).is_err(), "{key}");
    }
    let mut value = part_set();
    value["components"][0]
        .as_object_mut()
        .unwrap()
        .remove("failure_reason");
    assert!(decode_part_set_manifest(&bytes(&value)).is_err());
    // Numbers that overflow binary floats are not finite transforms.
    let mut value = part_set();
    value["components"][0]["local_transform"][3] = json!(123_456_789);
    let text = serde_json::to_string(&value)
        .unwrap()
        .replace("123456789", "1e400");
    assert!(decode_part_set_manifest(text.as_bytes()).is_err());
    // Ignored extension fields inside the legacy resolved record are refused.
    let mut value = part_set();
    value["provenance"]["resolved"]["extension"] = json!(true);
    assert!(decode_part_set_manifest(&bytes(&value)).is_err());
}

#[test]
fn rp01_stays_isolated_and_dispatch_fails_closed_on_unknown_features() {
    let legacy = decode_result_manifest(&bytes(&rp01())).unwrap();
    let encoded = serde_json::to_value(&legacy).unwrap();
    for key in [
        "failure_reason",
        "part_index",
        "geometry_valid_parts",
        "segmentation",
        "task_extensions",
        "part_count_valid",
        "segmentation_valid",
        "declared_cpu_fallbacks",
        "conformance_kit_version",
    ] {
        assert!(
            !encoded.to_string().contains(&format!("\"{key}\"")),
            "rp-0.1 must not emit {key}"
        );
    }
    assert_eq!(encoded, rp01());

    let ParsedResultManifest::Rp01(parsed) = decode_any_result_manifest(&bytes(&rp01())).unwrap()
    else {
        panic!("rp-0.1 must dispatch to Rp01");
    };
    assert_eq!(*parsed, legacy);
    let any = decode_any_result_manifest(&bytes(&rp01())).unwrap();
    assert_eq!(any.required_features(), [RESULT_FEATURE]);
    assert_eq!(any.max_artifact_bytes(), 1_048_576);
    assert_eq!(any.files().len(), 1);

    let any = decode_any_result_manifest(&bytes(&segmentation_full())).unwrap();
    assert!(matches!(any, ParsedResultManifest::PartSet10(_)));
    assert_eq!(any.max_artifact_bytes(), 268_435_456);
    assert_eq!(any.result_id(), "res_33333333333333333333333333333333");
    let files = any.files();
    assert_eq!(files.len(), 3);
    assert_eq!(files[2].artifact_id, ART_2);
    assert!(!files[2].mandatory);

    for features in [
        json!([PART_SET_MANIFEST_FEATURE, "result_publication.future-9.0"]),
        json!(["result_publication.future-9.0"]),
        json!([RESULT_FEATURE, "result_publication.future-9.0"]),
    ] {
        let mut value = part_set();
        value["required_features"] = features.clone();
        assert!(
            matches!(
                decode_any_result_manifest(&bytes(&value)),
                Err(ManifestDecodeError::UnsupportedFeature)
            ),
            "{features}"
        );
    }
    let mut future = rp01();
    future["manifest_version"] = json!("9.0");
    assert!(matches!(
        decode_any_result_manifest(&bytes(&future)),
        Err(ManifestDecodeError::UnsupportedFeature)
    ));
    // A part-set body under the rp-0.1 feature is invalid, not unsupported.
    let mut mislabeled = part_set();
    mislabeled["required_features"] = json!([RESULT_FEATURE]);
    assert!(matches!(
        decode_any_result_manifest(&bytes(&mislabeled)),
        Err(ManifestDecodeError::Invalid)
    ));
    assert!(matches!(
        decode_any_result_manifest(b"{"),
        Err(ManifestDecodeError::Invalid)
    ));
}

fn snapshot_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/execution-snapshot.json")).unwrap()
}

#[test]
fn snapshot_validation_findings_are_optional_bounded_and_roundtrip() {
    let plain = snapshot_fixture();
    let snapshot: ExecutionJobSnapshot = decode_execution_json(&bytes(&plain), 262_144).unwrap();
    assert!(snapshot.validation_findings.is_empty());
    let encoded = serde_json::to_value(&snapshot).unwrap();
    assert!(encoded.get("validation_findings").is_none());
    assert_eq!(encoded, plain);

    let mut populated = snapshot_fixture();
    populated["state"] = json!("failed");
    populated["outcome"] = json!({"code": "result_validation_failed", "retryable": false});
    populated["validation_findings"] = json!([
        {"severity": "error", "code": "degenerate_geometry", "component_id": "part_1", "part_index": 1},
        {"severity": "warning", "code": "thin_part"},
    ]);
    let snapshot: ExecutionJobSnapshot =
        decode_execution_json(&bytes(&populated), 262_144).unwrap();
    assert_eq!(
        snapshot.validation_findings,
        vec![
            ValidationFinding {
                severity: "error".to_owned(),
                code: "degenerate_geometry".to_owned(),
                component_id: Some("part_1".to_owned()),
                part_index: Some(1),
            },
            ValidationFinding {
                severity: "warning".to_owned(),
                code: "thin_part".to_owned(),
                component_id: None,
                part_index: None,
            },
        ]
    );
    let outcome = snapshot.summary.outcome.as_ref().unwrap();
    assert_eq!(
        (outcome.code.as_str(), outcome.retryable),
        ("result_validation_failed", false)
    );
    assert_eq!(serde_json::to_value(&snapshot).unwrap(), populated);

    for bad in [
        json!([{"severity": "fatal", "code": "x"}]),
        json!([{"severity": "error", "code": ""}]),
        json!([{"severity": "error", "code": "x", "part_index": 64}]),
        json!([{"severity": "error", "code": "x", "extra": 1}]),
        json!(vec![json!({"severity": "info", "code": "x"}); 129]),
        json!({}),
    ] {
        let mut value = snapshot_fixture();
        value["validation_findings"] = bad;
        assert!(decode_execution_json::<ExecutionJobSnapshot>(&bytes(&value), 262_144).is_err());
    }
    // ExecutionJobSummary itself stays closed: the key is not a summary field.
    let mut summary = snapshot_fixture();
    summary.as_object_mut().unwrap().remove("resolved");
    summary["validation_findings"] = json!([]);
    assert!(
        decode_execution_json::<dissect3d_api::ExecutionJobSummary>(&bytes(&summary), 262_144)
            .is_err()
    );
}

#[test]
fn engine_info_adapter_platform_is_optional_and_exact() {
    let capability = AdapterPlatformCapability::current();
    assert_eq!(
        serde_json::to_value(&capability).unwrap(),
        json!({
            "contract_version": "ap-1.0",
            "supported_manifest_features": [
                "result_publication.rp-0.1",
                "result_publication.part-set-1.0"
            ],
            "supported_task_shapes": [
                "image_part_count",
                "image_part_mask",
                "mesh_part_segmentation",
                "mesh_part_completion"
            ],
        })
    );
    assert_eq!(ADAPTER_PLATFORM_CONTRACT_VERSION, "ap-1.0");
    assert_eq!(SUPPORTED_TASK_SHAPES.len(), 4);

    let mut info = json!({
        "api_version": "1.0",
        "engine_version": "0.1.0-dev",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "supported_operations": ["engine.info"],
        "granted_operations": ["engine.info"],
        "required_features": [],
        "limits": {},
        "platform": {"os": "linux", "architecture": "x86_64"},
    });
    let older: EngineInfo = serde_json::from_value(info.clone()).unwrap();
    assert_eq!(older.adapter_platform, None);
    assert!(
        serde_json::to_value(&older)
            .unwrap()
            .get("adapter_platform")
            .is_none()
    );
    info["adapter_platform"] = serde_json::to_value(&capability).unwrap();
    let newer: EngineInfo = serde_json::from_value(info.clone()).unwrap();
    assert_eq!(newer.adapter_platform, Some(capability));
    assert_eq!(serde_json::to_value(&newer).unwrap(), info);
    info["adapter_platform"]["unexpected"] = json!(1);
    assert!(serde_json::from_value::<EngineInfo>(info).is_err());
}
