use dissect3d_api::{
    ApiError, ExecutionEngineInfo, ExecutionRecord, MANIFEST_BYTES_MAX, ManifestDecodeError,
    ParsedResultManifest, decode_any_result_manifest, decode_json,
};
use proptest::{prelude::*, test_runner::RngSeed};
use serde_json::{Value, json};

const INFO: &[u8] = include_bytes!("fixtures/info-v1.json");
const ERROR: &[u8] = include_bytes!("fixtures/api-error.json");
const PARTS: &[u8] = include_bytes!("fixtures/part-set-v1.json");

#[test]
fn additive_response_fields_do_not_change_known_wire_records() {
    let expected: Value = decode_json(INFO).unwrap();
    let mut extended = expected.clone();
    extended["future_hint"] = json!(true);
    let info: ExecutionEngineInfo = decode_json(&serde_json::to_vec(&extended).unwrap()).unwrap();
    info.job_execution.as_ref().unwrap().validate().unwrap();
    assert_eq!(
        info.core.adapter_platform,
        Some(dissect3d_api::AdapterPlatformCapability::current())
    );
    assert_eq!(serde_json::to_value(info).unwrap(), expected);

    let expected: Value = decode_json(ERROR).unwrap();
    let mut extended = expected.clone();
    extended["error"]["optional_hint"] = json!({"more": true});
    let error: ApiError = decode_json(&serde_json::to_vec(&extended).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(error).unwrap(), expected);
}

#[test]
fn both_manifest_readers_preserve_their_closed_vectors() {
    let legacy: Value = decode_json(include_bytes!("fixtures/result_publication.json")).unwrap();
    for (parts, value) in [
        (false, legacy["complete_mesh_copy"].clone()),
        (true, decode_json(PARTS).unwrap()),
    ] {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        let actual = match decode_any_result_manifest(&bytes).unwrap() {
            ParsedResultManifest::Rp01(m) => {
                assert!(!parts);
                serde_json::to_value(m).unwrap()
            }
            ParsedResultManifest::WholeMesh10(_) => {
                panic!("legacy fixture used the whole-mesh profile")
            }
            ParsedResultManifest::PartSet10(m) => {
                assert!(parts);
                serde_json::to_value(m).unwrap()
            }
        };
        assert_eq!(actual, value);

        bytes.resize(MANIFEST_BYTES_MAX, b' ');
        assert!(decode_any_result_manifest(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(
            decode_any_result_manifest(&bytes),
            Err(ManifestDecodeError::Invalid)
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        rng_seed: RngSeed::Fixed(0x18_01),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn strict_structure(depth in 28usize..38, key in "[a-z]{1,12}", bad in 128u8..=255) {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        prop_assert_eq!(decode_json::<Value>(nested.as_bytes()).is_ok(), depth <= 32);
        let duplicate = format!(r#"{{"outer":{{"{key}":0, "{key}":1}}}}"#);
        prop_assert!(decode_json::<Value>(duplicate.as_bytes()).is_err());
        prop_assert!(decode_json::<Value>(&[b'"', bad, b'"']).is_err());
        let trailing = format!("{nested} true");
        prop_assert!(decode_json::<Value>(trailing.as_bytes()).is_err());
    }

    #[test]
    fn required_semantics_fail_closed(suffix in "[a-z]{1,24}") {
        let feature = format!("future.{suffix}");
        let mut info: ExecutionEngineInfo = decode_json(INFO).unwrap();
        let cap = info.job_execution.as_mut().unwrap();
        cap.required_features = vec![feature.clone()];
        prop_assert!(cap.validate().is_err());

        let mut manifest: Value = decode_json(PARTS).unwrap();
        manifest["required_features"]
            .as_array_mut()
            .unwrap()
            .push(json!(feature));
        prop_assert_eq!(
            decode_any_result_manifest(&serde_json::to_vec(&manifest).unwrap()),
            Err(ManifestDecodeError::UnsupportedFeature)
        );
    }
}
