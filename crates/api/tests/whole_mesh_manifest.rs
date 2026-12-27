use dissect3d_api::*;
use serde_json::{Value, json};

const EXPORT: &[u8] = include_bytes!("fixtures/whole-mesh-manifest.json");

#[test]
fn portable_glb_has_a_separate_closed_manifest_interpretation() {
    assert!(decode_result_manifest(EXPORT).is_err());
    let parsed = decode_any_result_manifest(EXPORT).unwrap();
    assert!(matches!(parsed, ParsedResultManifest::WholeMesh10(_)));
    assert_eq!(parsed.max_artifact_bytes(), 1_048_576);

    let mut export: Value = serde_json::from_slice(EXPORT).unwrap();
    let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
    export["required_features"] = json!([WHOLE_MESH_FEATURE, RESULT_FEATURE]);
    assert_eq!(
        decode_any_result_manifest(&bytes(&export)),
        Err(ManifestDecodeError::Invalid)
    );
    export["required_features"] = json!(["result_publication.whole-mesh-2.0"]);
    assert_eq!(
        decode_any_result_manifest(&bytes(&export)),
        Err(ManifestDecodeError::UnsupportedFeature)
    );
    export["required_features"] = json!([WHOLE_MESH_FEATURE]);
    export["files"][0]["sha256"] = json!("00".repeat(32));
    assert_eq!(
        decode_any_result_manifest(&bytes(&export)),
        Err(ManifestDecodeError::Invalid)
    );
}
