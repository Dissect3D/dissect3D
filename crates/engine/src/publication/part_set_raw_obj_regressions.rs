use super::*;
use crate::domain::adapter_platform::PartSetOutputPolicy;
use crate::publication::{
    capture::{VerifiedAttemptInput, verified_part_set_inputs},
    tests::{MESH, SERIAL, fixture},
};
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde_json::json;
use std::{fs, io::Read, time::Duration};

const MIXED: &[u8] = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 0\nf 1 4 2\nf 1 2 3\n";
const ALL_ZERO: &[u8] = b"v 0 0 0\nv 1 0 0\nv 2 0 0\nf 1 2 3\n";

fn validate(task_shape: TaskShape, obj: &[u8]) -> Result<ValidatedPartSet, PartSetValidationError> {
    let _serial = SERIAL.lock().unwrap_or_else(|err| err.into_inner());
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let (mut dispatch, _, fixture_input) = fixture();
    let mut resolved: ResolvedJob =
        decode_submission_json(dispatch.resolved_json.as_bytes(), MANIFEST_BYTES_MAX).unwrap();
    let identity = fixture_input.identities[0].clone();
    resolved.inputs = BTreeMap::from([("image".into(), vec![identity.clone()])]);
    resolved.validation = vec![ValidationEvidence {
        validator_id: PART_SET_VALIDATOR_ID.into(),
        revision: PART_SET_VALIDATOR_REVISION.into(),
        status: "passed".into(),
    }];
    dispatch.resolved_json = serde_json::to_string(&resolved).unwrap();
    let input = RelativePath::parse("inputs/captured.bin").unwrap();
    root.write_atomic(&input, MESH).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let inputs = verified_part_set_inputs(
        vec![VerifiedAttemptInput {
            identity,
            role: "image".into(),
            reader: root.open_immutable_input(&input).unwrap(),
        }],
        deadline,
    )
    .unwrap();
    let description = json!({
        "description_version": "1.0",
        "task_shape": task_shape.as_str(),
        "parts": [{
            "component_id": "part_0", "part_index": 0, "filename": "part.obj",
            "format": "obj", "role": "part_mesh", "status": "valid", "failure_reason": null,
            "parent_id": null, "local_transform": [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
        }],
        "coordinates": {
            "axes": "unknown", "handedness": "unknown", "units": "unknown",
            "scale_assumption": "unknown",
        },
        "materials": {"status": "none", "filenames": []},
        "provenance_notes": {
            "preprocessing_path": null, "effective_seed": null,
            "declared_cpu_fallbacks": [], "transformations": [], "reproducibility_limits": [],
        },
    });
    let path = temp.path().join("part.obj");
    fs::write(&path, obj).unwrap();
    let candidate = ClosedPartSetCandidate {
        description: serde_json::to_vec(&description).unwrap(),
        files: BTreeMap::from([(
            "part.obj".into(),
            CapturedArtifact {
                file: File::open(path).unwrap(),
                length: obj.len() as u64,
                sha256: Sha256::digest(obj).into(),
            },
        )]),
    };
    let context = PartSetPublishContext {
        task_shape,
        output_policy: PartSetOutputPolicy {
            mandatory: true,
            partial_allowed: false,
            formats: vec!["obj".into()],
            part_count: PartCountRule::Exact(1),
            segmentation_face_refs: SegmentationFaceRefs::Forbidden,
            require_unassigned_faces_list: false,
            require_non_degenerate_geometry: true,
            max_parts: 1,
        },
        declared_cpu_fallbacks: vec![],
        intentional_modifications: vec![],
        conformance_kit_version: None,
        #[cfg(feature = "test-support")]
        extra_required_features: vec![],
    };
    validate_part_set(&dispatch, candidate, inputs, &context, deadline)
}

#[test]
fn image_count_keeps_mixed_raw_obj_bytes_and_records_component_warning() {
    let mut validated = validate(TaskShape::ImagePartCount, MIXED).unwrap();
    let file = &mut validated.artifacts[0].file;
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, MIXED);

    let encoded = validated
        .build_manifest(
            "res_11111111111111111111111111111111",
            "pub_22222222222222222222222222222222",
            &["art_33333333333333333333333333333333".into()],
            1,
        )
        .unwrap();
    let manifest = decode_part_set_manifest(&encoded.bytes).unwrap();
    assert_eq!(manifest.files[0].byte_length, MIXED.len() as u64);
    assert_eq!(
        manifest.files[0].sha256.as_str(),
        hex(Sha256::digest(MIXED).into()),
    );
    assert_eq!(manifest.files[0].fidelity, "generated_part");
    assert!(manifest.provenance.transformations.is_empty());
    assert!(manifest.validation.geometry_valid && manifest.validation.part_count_valid);
    assert!(!manifest.validation.partial);
    assert_eq!(
        manifest.validation.findings,
        vec![ValidationFinding {
            severity: "warning".into(),
            code: "zero_area_faces_preserved".into(),
            component_id: Some("part_0".into()),
            part_index: Some(0),
        }],
    );
}

#[test]
fn mixed_faces_are_an_exception_only_for_generated_image_count_obj() {
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        parse_part_set_obj_reader_until(MIXED, deadline),
        Err(MediaError::Invalid)
    );
    let invalid_index = [MIXED, b"f 1 2 99\n"].concat();
    let repeated_corner = [MIXED, b"f 1 1 2\n"].concat();
    let nonfinite_area = [MIXED, b"v 1e308 0 0\nv 0 1e308 0\nf 1 5 6\n"].concat();
    for (shape, bytes) in [
        (TaskShape::ImagePartMask, MIXED),
        (TaskShape::ImagePartCount, ALL_ZERO),
        (TaskShape::ImagePartCount, invalid_index.as_slice()),
        (TaskShape::ImagePartCount, repeated_corner.as_slice()),
        (TaskShape::ImagePartCount, nonfinite_area.as_slice()),
    ] {
        let findings = validate(shape, bytes).err().unwrap().findings.into_vec();
        assert_eq!(findings[0].code, "invalid_part_geometry");
        assert_eq!(findings[0].part_index, Some(0));
    }
}
