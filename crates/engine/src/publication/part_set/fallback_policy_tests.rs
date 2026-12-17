use super::super::{PartSetValidationError, validate_part_set};
use crate::domain::adapter_platform::{
    PartCountRule, PartSetOutputPolicy, PartSetPublishContext, SegmentationFaceRefs, TaskShape,
};
use crate::publication::capture::{
    VerifiedAttemptInput, capture_part_set_candidate, verified_part_set_inputs,
};
use crate::publication::tests::{MESH, SERIAL, fixture};
use crate::store::cleanup::{CleanupEvidence, test_identity};
use crate::worker_protocol::{CandidateFile, CandidateReport};
use dissect3d_api::{PartSetManifest, decode_part_set_manifest};
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    time::{Duration, Instant},
};

fn validate_fallbacks(
    configured: Vec<String>,
    observed: &[&str],
) -> Result<PartSetManifest, PartSetValidationError> {
    let _serial = SERIAL.lock().unwrap_or_else(|err| err.into_inner());
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let (mut dispatch, _, inputs) = fixture();
    let mut resolved: serde_json::Value = serde_json::from_str(&dispatch.resolved_json).unwrap();
    resolved["inputs"]["mesh"][0]["media_type"] = json!("model/obj");
    resolved["validation"] = json!([{
        "validator_id": dissect3d_api::PART_SET_VALIDATOR_ID,
        "revision": dissect3d_api::PART_SET_VALIDATOR_REVISION,
        "status": "passed",
    }]);
    dispatch.resolved_json = resolved.to_string();
    let mut identity = inputs.identities[0].clone();
    identity.media_type = "model/obj".into();
    let input = RelativePath::parse("inputs/mesh.bin").unwrap();
    root.write_atomic(&input, MESH).unwrap();
    let staging = root
        .create_attempt_root(&RelativePath::parse("execution/fixture/staging").unwrap())
        .unwrap();
    let description = json!({
        "description_version": "1.0",
        "task_shape": "image_part_count",
        "parts": [{
            "component_id": "part_0", "part_index": 0, "filename": "part.obj",
            "format": "obj", "role": "part_mesh", "status": "valid",
            "failure_reason": null, "parent_id": null,
            "local_transform": [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
        }],
        "coordinates": {
            "axes": "unknown", "handedness": "unknown", "units": "unknown",
            "scale_assumption": "unknown",
        },
        "materials": {"status": "none", "filenames": []},
        "provenance_notes": {
            "preprocessing_path": null, "effective_seed": null,
            "declared_cpu_fallbacks": observed, "transformations": [], "reproducibility_limits": [],
        },
    });
    fs::write(
        staging.worker_path().join("parts.json"),
        description.to_string(),
    )
    .unwrap();
    fs::write(staging.worker_path().join("part.obj"), MESH).unwrap();
    let report = CandidateReport {
        description_handle: "parts.json".into(),
        files: vec![CandidateFile {
            relative_name: "part.obj".into(),
            byte_length: MESH.len() as u64,
            sha256: crate::publication::hex(Sha256::digest(MESH).into()),
        }],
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
        vec![VerifiedAttemptInput {
            role: "mesh".into(),
            identity,
            reader: root.open_immutable_input(&input).unwrap(),
        }],
        deadline,
    )
    .unwrap();
    let context = PartSetPublishContext {
        task_shape: TaskShape::ImagePartCount,
        output_policy: PartSetOutputPolicy {
            mandatory: true,
            partial_allowed: false,
            formats: vec!["obj".into()],
            part_count: PartCountRule::Exact(1),
            segmentation_face_refs: SegmentationFaceRefs::Forbidden,
            require_unassigned_faces_list: false,
            require_non_degenerate_geometry: true,
            max_parts: 64,
        },
        declared_cpu_fallbacks: configured,
        intentional_modifications: vec![],
        conformance_kit_version: Some("1.3".into()),
        #[cfg(feature = "test-support")]
        extra_required_features: vec![],
    };
    let validated = validate_part_set(&dispatch, closed, inputs, &context, deadline)?;
    let bytes = validated
        .build_manifest(
            "res_11111111111111111111111111111111",
            "pub_22222222222222222222222222222222",
            &["art_33333333333333333333333333333333".into()],
            1,
        )
        .unwrap();
    Ok(decode_part_set_manifest(&bytes.bytes).unwrap())
}

#[test]
fn manifest_records_full_configured_order_with_used_and_unused_128_scalar_names() {
    let ascii = "x".repeat(128);
    let astral = "\u{1f642}".repeat(128);
    let configured = vec![
        ascii.clone(),
        "operation".into(),
        astral.clone(),
        ascii.clone(),
    ];
    for observed in [&ascii, &astral] {
        let manifest = validate_fallbacks(configured.clone(), &[observed]).unwrap();
        assert_eq!(manifest.provenance.declared_cpu_fallbacks, configured);
    }
}

#[test]
fn refuses_invalid_configured_fallback_names_even_if_unused() {
    for invalid in [String::new(), "x".repeat(129), "\u{1f642}".repeat(129)] {
        for observed in [invalid.as_str(), "operation"] {
            let rejected =
                validate_fallbacks(vec!["operation".into(), invalid.clone()], &[observed]);
            assert_eq!(
                rejected.err().unwrap().findings.into_vec()[0].code,
                "invalid_part_set_manifest",
                "invalid name with {} scalar values, used: {}",
                invalid.chars().count(),
                observed == invalid,
            );
        }
    }
}

#[test]
fn refuses_candidate_fallback_absent_from_configured_policy() {
    let rejected = validate_fallbacks(vec!["operation".into()], &["unconfigured"]);
    assert_eq!(
        rejected.err().unwrap().findings.into_vec()[0].code,
        "undeclared_fallback_in_provenance",
    );
}
