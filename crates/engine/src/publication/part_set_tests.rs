use super::*;
use crate::domain::adapter_platform::{
    PartCountRule, PartSetOutputPolicy, SegmentationFaceRefs, TaskShape,
};
use crate::publication::capture::VerifiedAttemptInput;
use crate::publication::capture::{capture_part_set_candidate, verified_part_set_inputs};
use crate::publication::tests::{MESH, SERIAL, fixture};
use crate::store::cleanup::{CleanupEvidence, test_identity};
use crate::worker_protocol::{CandidateFile, CandidateReport};
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde_json::{Value, json};
use std::{fs, time::Duration};

fn context(shape: TaskShape, count: u32) -> PartSetPublishContext {
    PartSetPublishContext {
        task_shape: shape,
        output_policy: PartSetOutputPolicy {
            mandatory: true,
            partial_allowed: false,
            formats: vec!["obj".into()],
            part_count: PartCountRule::Exact(count),
            segmentation_face_refs: if shape == TaskShape::MeshPartSegmentation {
                SegmentationFaceRefs::Required
            } else {
                SegmentationFaceRefs::Forbidden
            },
            require_unassigned_faces_list: shape == TaskShape::MeshPartSegmentation,
            require_non_degenerate_geometry: true,
            max_parts: 64,
        },
        declared_cpu_fallbacks: vec![],
        intentional_modifications: vec![],
        conformance_kit_version: Some("1.0".into()),
        #[cfg(feature = "test-support")]
        extra_required_features: vec![],
    }
}

fn description(shape: TaskShape, count: usize) -> Value {
    let parts = (0..count).map(|i| json!({
        "component_id":format!("part_{i}"),"part_index":i,"filename":format!("part_{i}.obj"),
        "format":"obj","role":"part_mesh","status":"valid","failure_reason":null,"parent_id":null,
        "local_transform":[1,0,0,0,0,1,0,0,0,0,1,0,0,0,0,1]
    })).collect::<Vec<_>>();
    json!({
        "description_version":"1.0","task_shape":shape.as_str(),"parts":parts,
        "coordinates":{"axes":"unknown","handedness":"unknown","units":"unknown","scale_assumption":"unknown"},
        "materials":{"status":"none","filenames":[]},
        "provenance_notes":{"preprocessing_path":null,"effective_seed":null,"declared_cpu_fallbacks":[],
            "pipeline_stages":["fixture.generate"],"transformations":[],"reproducibility_limits":[]}
    })
}

fn validate(
    ctx: &PartSetPublishContext,
    description: &Value,
    artifacts: &[(&str, &[u8])],
) -> Result<ValidatedPartSet, PartSetValidationError> {
    validate_with_roles(ctx, description, artifacts, &["mesh"])
}

fn validate_with_roles(
    ctx: &PartSetPublishContext,
    description: &Value,
    artifacts: &[(&str, &[u8])],
    mesh_roles: &[&str],
) -> Result<ValidatedPartSet, PartSetValidationError> {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData).unwrap();
    let (mut dispatch, _, fixture_inputs) = fixture();
    let mut resolved: ResolvedJob = dissect3d_api::decode_submission_json(
        dispatch.resolved_json.as_bytes(),
        dissect3d_api::MANIFEST_BYTES_MAX,
    )
    .unwrap();
    let mut identity = fixture_inputs.identities[0].clone();
    identity.media_type = "model/obj".into();
    resolved.inputs = mesh_roles
        .iter()
        .map(|role| ((*role).into(), vec![identity.clone()]))
        .collect();
    resolved.validation = vec![ValidationEvidence {
        validator_id: PART_SET_VALIDATOR_ID.into(),
        revision: PART_SET_VALIDATOR_REVISION.into(),
        status: "passed".into(),
    }];
    resolved
        .effective_parameters
        .insert("num_parts".into(), SubmissionValue::Integer(3));
    dispatch.resolved_json = serde_json::to_string(&resolved).unwrap();
    let input = RelativePath::parse("inputs/mesh.bin").unwrap();
    root.write_atomic(&input, MESH).unwrap();
    let staging = root
        .create_attempt_root(&RelativePath::parse("execution/fixture/staging").unwrap())
        .unwrap();
    fs::write(
        staging.worker_path().join("parts.json"),
        serde_json::to_vec(description).unwrap(),
    )
    .unwrap();
    let report = CandidateReport {
        description_handle: "parts.json".into(),
        files: artifacts
            .iter()
            .map(|(name, bytes)| {
                fs::write(staging.worker_path().join(name), bytes).unwrap();
                CandidateFile {
                    relative_name: (*name).into(),
                    byte_length: bytes.len() as u64,
                    sha256: hex(sha2::Sha256::digest(bytes).into()),
                }
            })
            .collect(),
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    let closed = capture_part_set_candidate(
        &dispatch,
        &report,
        &CleanupEvidence::for_test(test_identity(&dispatch.session_id, "part-set")),
        &staging,
        deadline,
    )
    .unwrap();
    let inputs = verified_part_set_inputs(
        mesh_roles
            .iter()
            .map(|role| VerifiedAttemptInput {
                role: (*role).into(),
                identity: identity.clone(),
                reader: root.open_immutable_input(&input).unwrap(),
            })
            .collect(),
        deadline,
    )
    .unwrap();
    validate_part_set(&dispatch, closed, inputs, ctx, deadline)
}

fn manifest(candidate: &ValidatedPartSet, count: usize) -> PartSetManifest {
    let ids = (0..count)
        .map(|i| format!("art_{:032x}", i + 100))
        .collect::<Vec<_>>();
    let bytes = candidate
        .build_manifest(
            "res_11111111111111111111111111111111",
            "pub_22222222222222222222222222222222",
            &ids,
            1,
        )
        .unwrap();
    dissect3d_api::decode_part_set_manifest(&bytes.bytes).unwrap()
}

#[test]
fn each_shape_builds_a_part_set_manifest_with_explicit_geometry_and_provenance() {
    use TaskShape::*;
    for shape in [
        ImagePartCount,
        ImagePartMask,
        MeshPartSegmentation,
        MeshPartCompletion,
    ] {
        let mut description = description(shape, 3);
        if shape == MeshPartSegmentation {
            description["parts"][0]["source_face_indices"] = json!([0, 1]);
            description["parts"][1]["source_face_indices"] = json!([2]);
            description["parts"][2]["source_face_indices"] = json!([]);
            description["unassigned_input_faces"] = json!([3]);
        }
        if shape == MeshPartCompletion {
            description["normalization_transform"] =
                description["parts"][0]["local_transform"].clone();
        }
        let mut ctx = context(shape, 3);
        if shape == ImagePartCount {
            ctx.output_policy.part_count = PartCountRule::ParameterRef("num_parts".into());
        }
        let candidate = validate(
            &ctx,
            &description,
            &[
                ("part_0.obj", MESH),
                ("part_1.obj", MESH),
                ("part_2.obj", MESH),
            ],
        )
        .unwrap();
        let manifest = manifest(&candidate, 3);
        assert_eq!(manifest.required_features, [PART_SET_MANIFEST_FEATURE]);
        assert_eq!(manifest.files.len(), 3);
        assert_eq!(manifest.components.len(), 3);
        assert_eq!(manifest.coordinates.units, "unknown");
        assert_eq!(
            manifest.provenance.conformance_kit_version.as_deref(),
            Some("1.0")
        );
        if shape == MeshPartSegmentation {
            let faces = manifest.segmentation.unwrap();
            assert_eq!(
                (
                    faces.input_role.as_str(),
                    faces.input_face_count,
                    faces.assigned_face_count
                ),
                ("mesh", 4, 3)
            );
            assert_eq!(faces.unassigned_input_faces, [3]);
        }
    }
}

#[test]
fn missing_failed_placeholder_and_zero_area_parts_never_pass() {
    let shape = TaskShape::ImagePartCount;
    let valid = description(shape, 1);
    let error = validate(&context(shape, 2), &valid, &[("part_0.obj", MESH)])
        .err()
        .unwrap();
    assert_eq!(error.findings.into_vec()[0].part_index, Some(1));
    for invalid in [
        b"v 0 0 0\n".as_slice(),
        b"v 0 0 0\nv 1 0 0\nv 2 0 0\nf 1 2 3\n",
    ] {
        let error = validate(&context(shape, 1), &valid, &[("part_0.obj", invalid)])
            .err()
            .unwrap();
        assert_eq!(
            error.findings.into_vec()[0].component_id.as_deref(),
            Some("part_0")
        );
    }
    let mut failed = valid;
    failed["parts"][0]["status"] = json!("failed");
    failed["parts"][0]["filename"] = Value::Null;
    failed["parts"][0]["format"] = Value::Null;
    let error = validate(&context(shape, 1), &failed, &[("part_0.obj", MESH)])
        .err()
        .unwrap();
    assert_eq!(error.findings.into_vec()[0].part_index, Some(0));
}

#[test]
fn segmentation_refuses_overlap_unsorted_indices_and_missing_or_out_of_bounds_faces() {
    let shape = TaskShape::MeshPartSegmentation;
    for (first, second, remainder) in [
        (json!([0, 1]), json!([1, 2]), json!([3])),
        (json!([1, 0]), json!([2]), json!([3])),
        (json!([0, 0]), json!([2]), json!([3])),
        (json!([0, 99]), json!([2]), json!([3])),
        (json!([0]), json!([2]), json!([3])),
    ] {
        let mut desc = description(shape, 2);
        desc["parts"][0]["source_face_indices"] = first;
        desc["parts"][1]["source_face_indices"] = second;
        desc["unassigned_input_faces"] = remainder;
        let error = validate(
            &context(shape, 2),
            &desc,
            &[("part_0.obj", MESH), ("part_1.obj", MESH)],
        )
        .err()
        .unwrap();
        let findings = error.findings.into_vec();
        assert!(findings.iter().all(|f| f.severity == "error"));
        assert!(
            findings
                .iter()
                .any(|f| f.component_id.is_some()
                    || f.code == "segmentation_incomplete_face_coverage")
        );
    }
}

#[test]
#[cfg(feature = "test-support")]
fn segmentation_omission_names_only_the_lowest_face_in_private_evidence() {
    let shape = TaskShape::MeshPartSegmentation;
    for (assigned, lowest) in [(json!([0, 1, 2]), 3), (json!([0, 2]), 1)] {
        let mut desc = description(shape, 1);
        desc["parts"][0]["source_face_indices"] = assigned;
        desc["unassigned_input_faces"] = json!([]);
        let error = validate(&context(shape, 1), &desc, &[("part_0.obj", MESH)])
            .err()
            .unwrap();
        assert_eq!(error.lowest_omitted_face, Some(lowest));
        let findings = error.findings.into_vec();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "segmentation_incomplete_face_coverage");
        assert_eq!(findings[0].component_id, None);
        assert_eq!(findings[0].part_index, None);
    }
}

#[test]
#[cfg(feature = "test-support")]
fn expired_part_set_validation_cannot_mint_an_omitted_face_witness() {
    assert_eq!(
        lowest_omitted_face(&[true, false, false], Instant::now()),
        Err(PublicationError::Deadline)
    );
}

#[test]
fn parent_graph_auxiliary_geometry_and_description_are_verified_before_writes() {
    let shape = TaskShape::MeshPartSegmentation;
    let mut desc = description(shape, 1);
    desc["parts"][0]["source_face_indices"] = json!([0, 1, 2]);
    desc["parts"][0]["bounds_aabb"] = json!([0, 0, 0, 1, 1, 1]);
    desc["parts"][0]["appearance"] =
        json!({"has_uvs":false,"has_vertex_colors":false,"has_textures":false});
    desc["unassigned_input_faces"] = json!([]);
    desc["auxiliary_files"] =
        json!([{"filename":"clean.obj","role":"segmented_mesh","format":"obj","mandatory":false}]);
    desc["segmentation_target_filename"] = json!("clean.obj");
    desc["coordinates"]["space"] = json!("input");
    desc["materials"]["slots"] = json!([{"slot":"embedded_pbr","filename":null}]);
    desc["task_extensions"] = json!({"test.experimental/1.0":{"mode":"fixture"}});
    let clean: &[u8] = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 2 3\nf 1 2 4\nf 1 3 4\n";
    let artifacts = &[("part_0.obj", MESH), ("clean.obj", clean)];
    let manifest = manifest(&validate(&context(shape, 1), &desc, artifacts).unwrap(), 2);
    let cleaned = manifest
        .files
        .iter()
        .find(|file| file.filename == "clean.obj")
        .unwrap();
    let segmentation = manifest.segmentation.unwrap();
    assert_eq!(
        segmentation.target_artifact_id,
        Some(Some(cleaned.artifact_id.clone()))
    );
    assert_eq!(segmentation.input_role, "mesh");
    assert_eq!(segmentation.input_face_count, 3);
    assert_eq!(manifest.coordinates.space.as_deref(), Some("input"));
    assert!(manifest.task_extensions.is_some());
    let ambiguous = validate_with_roles(
        &context(shape, 1),
        &desc,
        artifacts,
        &["mesh", "other_mesh"],
    )
    .err()
    .unwrap();
    assert_eq!(
        ambiguous.findings.into_vec()[0].code,
        "segmentation_mesh_input_ambiguous"
    );
    for id in ["part_0", "absent"] {
        let mut bad = desc.clone();
        bad["parts"][0]["parent_id"] = json!(id);
        assert!(validate(&context(shape, 1), &bad, artifacts).is_err());
    }
    let mut bad = desc;
    bad["untrusted_field"] = json!("reject");
    assert!(validate(&context(shape, 1), &bad, artifacts).is_err());
}

#[test]
fn rejects_auxiliary_media_that_does_not_match_the_report() {
    use crate::submission::media::tests::png;
    let shape = TaskShape::MeshPartCompletion;
    let mut desc = description(shape, 1);
    desc["auxiliary_files"] =
        json!([{"filename":"preview.png","role":"preview","format":"png","mandatory":false}]);
    let valid = png(2, 1, &[0, 10, 20, 30], false);
    let ctx = context(shape, 1);
    assert!(
        validate(
            &ctx,
            &desc,
            &[("part_0.obj", MESH), ("preview.png", &valid)]
        )
        .is_ok()
    );
    for malformed in [b"not PNG bytes".as_slice(), &valid[..valid.len() - 4]] {
        let error = validate(
            &ctx,
            &desc,
            &[("part_0.obj", MESH), ("preview.png", malformed)],
        )
        .err()
        .expect("incorrect or truncated claimed media should be rejected");
        assert_eq!(error.findings.into_vec()[0].code, "invalid_auxiliary_media");
    }
}

#[test]
fn recognizes_binary_ply_and_bounds_json_validation_depth() {
    let shape = TaskShape::MeshPartCompletion;
    let mut desc = description(shape, 1);
    desc["auxiliary_files"] =
        json!([{"filename":"cloud.ply","role":"point_cloud","format":"ply","mandatory":false}]);
    let cloud = b"ply\nformat binary_little_endian 1.0\nelement vertex 1\nproperty float x\nend_header\n\x9a\x99\x99\x3f";
    let ctx = context(shape, 1);
    assert!(validate(&ctx, &desc, &[("part_0.obj", MESH), ("cloud.ply", cloud)]).is_ok());

    desc["auxiliary_files"] = json!([{"filename":"detail.json","role":"bounding_boxes","format":"json","mandatory":false}]);
    let nested = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    for malformed in [nested.as_bytes(), b"\"\xff\""] {
        let error = validate(
            &ctx,
            &desc,
            &[("part_0.obj", MESH), ("detail.json", malformed)],
        )
        .err()
        .expect("invalid or excessively nested JSON should be rejected");
        assert_eq!(error.findings.into_vec()[0].code, "invalid_auxiliary_media");
    }
}

#[test]
fn part_set_uses_the_bounded_glb_reader_on_a_retained_verified_handle() {
    use crate::submission::media::tests::{glb, indexed_glb};
    let shape = TaskShape::MeshPartCompletion;
    let mut desc = description(shape, 1);
    desc["parts"][0]["filename"] = json!("part_0.glb");
    desc["parts"][0]["format"] = json!("glb");
    let mut ctx = context(shape, 1);
    ctx.output_policy.formats = vec!["glb".into()];
    for valid in [glb(false, 0, 0.0), indexed_glb([0, 0, 1, 0, 1, 2])] {
        let output = manifest(
            &validate(&ctx, &desc, &[("part_0.glb", &valid)]).unwrap(),
            1,
        );
        assert_eq!(output.files[0].media_type, "model/gltf-binary");
    }
    for hostile in [
        glb(true, 0, 0.0),
        glb(false, 4, 0.0),
        glb(false, 0, f32::NAN),
        indexed_glb([0, 0, 1, 0, 1, 1]),
        indexed_glb([0, 1, 2, 0, 0, 3]),
    ] {
        let error = validate(&ctx, &desc, &[("part_0.glb", &hostile)])
            .err()
            .unwrap();
        assert_eq!(error.findings.into_vec()[0].code, "invalid_part_geometry");
    }
}
