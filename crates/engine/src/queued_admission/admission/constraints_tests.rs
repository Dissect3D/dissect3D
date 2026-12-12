use super::*;
use crate::submission::media::AlphaAssessment;
use dissect3d_api::ErrorCode;

fn schema(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

fn parameters(json: &str) -> BTreeMap<String, SubmissionValue> {
    serde_json::from_str(json).unwrap()
}

#[test]
fn closed_parameter_schema_honors_refs_ranges_defaults_and_explicit_required_values() {
    let schema = schema(
        r##"{
        "type":"object", "additionalProperties":false, "required":["num_parts"],
        "properties":{"num_parts":{"$ref":"#/$defs/count"},"prep":{"$ref":"#/$defs/prep"}},
        "$defs":{"count":{"type":"integer","minimum":1,"maximum":16},"prep":{"type":"string","enum":["none","alpha_crop"],"default":"none"}}
    }"##,
    );
    for json in [
        "{}",
        r#"{"num_parts":0}"#,
        r#"{"num_parts":17}"#,
        r#"{"num_parts":2.5}"#,
        r#"{"num_parts":2,"prep":"guess"}"#,
    ] {
        assert_eq!(
            validate_and_resolve_parameters(&schema, &parameters(json)),
            Err(ErrorCode::InvalidInput.into())
        );
    }
    assert_eq!(
        validate_and_resolve_parameters(&schema, &parameters(r#"{"num_parts":2,"extra":true}"#)),
        Err(ErrorCode::UnsupportedParameter.into())
    );
    assert_eq!(
        validate_and_resolve_parameters(&schema, &parameters(r#"{"num_parts":2}"#)),
        Ok(parameters(r#"{"num_parts":2,"prep":"none"}"#))
    );
}

fn constraint(kind: &str, fields: &[&str]) -> Value {
    schema(&serde_json::json!({"kind":kind,"fields":fields}).to_string())
}

#[test]
fn expanded_schema_defaults_cannot_exceed_the_effective_parameter_budget() {
    let mut defs = serde_json::Map::new();
    defs.insert(
        "d0".to_owned(),
        serde_json::json!({"type":"string","default":"x".repeat(1024)}),
    );
    for i in 1..=5 {
        let reference = serde_json::json!({"$ref":format!("#/$defs/d{}", i - 1)});
        defs.insert(
            format!("d{i}"),
            serde_json::json!({
                "type":"object", "additionalProperties":false, "default":{},
                "properties":{"a":reference,"b":reference,"c":reference,"d":reference}
            }),
        );
    }
    let schema = schema(
        &serde_json::json!({
            "type":"object","additionalProperties":false,
            "properties":{"large":{"$ref":"#/$defs/d5"}},"$defs":defs
        })
        .to_string(),
    );
    assert_eq!(
        validate_and_resolve_parameters(&schema, &BTreeMap::new()),
        Err(ErrorCode::CapacityExceeded.into())
    );
}

fn raster(width: u32, alpha: AlphaAssessment) -> InspectedMedia {
    InspectedMedia::Raster {
        width,
        height: width,
        alpha,
        channels: ChannelLayout::Color,
    }
}

#[test]
fn representations_match_parsed_content_and_unknown_tokens_fail_closed() {
    let name = "inp_12121212121212121212121212121212";
    let inputs = BTreeMap::from([(
        "image".into(),
        vec![InputIdentity {
            input_id: dissect3d_api::InputId::parse(name).unwrap(),
            media_type: "image/png".into(),
            byte_length: 1,
            sha256: dissect3d_api::ContentDigest::parse("f".repeat(64)).unwrap(),
        }],
    )]);
    let inspected = BTreeMap::from([(name.into(), raster(64, AlphaAssessment::NoAlpha))]);
    for (representations, result) in [
        (&["rgb"][..], Ok(())),
        (&["png"][..], Ok(())),
        (&["rgba", "exr"][..], Err(ErrorCode::InvalidInput.into())),
        (
            &["png", "future-format"][..],
            Err(ErrorCode::RequiredFeatureUnsupported.into()),
        ),
    ] {
        let schema = schema(
            &serde_json::json!({
                "properties":{"image":{"x-representations":representations}}
            })
            .to_string(),
        );
        assert_eq!(
            validate_input_representations(&schema, &inputs, &inspected),
            result
        );
    }
}

#[test]
fn webp_alpha_hints_cannot_prove_channel_representation_or_crop() {
    use crate::submission::media::{inspect_input_bytes, tests::webp};
    use std::time::{Duration, Instant};

    // FFmpeg encoded a 3×2 image with alpha [0,255,255,0,255,255].
    // Flipping byte 24 changes only the alpha hint, leaving those pixels intact.
    let mut lossless = [
        0x52, 0x49, 0x46, 0x46, 0x20, 0, 0, 0, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x4c,
        0x13, 0, 0, 0, 0x2f, 2, 0x40, 0, 0x10, 0x0f, 0x30, 0x22, 0x13, 0x31, 0x33, 0xf3, 0x1f,
        0xf0, 0xa8, 0x41, 0x44, 0xff, 3, 0,
    ];
    let original = lossless;
    lossless[24] = 0;
    let canvas = [0x10, 0, 0, 0, 2, 0, 0, 1, 0, 0];
    let frame = [0x30, 0, 0, 0x9d, 1, 0x2a, 3, 0, 2, 0, 0];
    let extended = webp(&[(b"VP8X", &canvas), (b"VP8L", &lossless[20..39])]);
    let compressed = webp(&[
        (b"VP8X", &canvas),
        (b"ALPH", &[1, 0, 255]),
        (b"VP8 ", &frame),
    ]);
    let name = "inp_12121212121212121212121212121212";
    for bytes in [&original[..], &lossless, &extended, &compressed] {
        let media =
            inspect_input_bytes("image/webp", bytes, Instant::now() + Duration::from_secs(5))
                .unwrap();
        assert_eq!(dimensions(&media), Some((3, 2)));
        let inspected = BTreeMap::from([(name.into(), media)]);
        let inputs = BTreeMap::from([(
            "image".into(),
            vec![InputIdentity {
                input_id: dissect3d_api::InputId::parse(name).unwrap(),
                media_type: "image/webp".into(),
                byte_length: bytes.len() as u64,
                sha256: dissect3d_api::ContentDigest::parse("f".repeat(64)).unwrap(),
            }],
        )]);
        for (name, expected) in [
            ("webp", Ok(())),
            ("rgb", Err(ErrorCode::InvalidInput.into())),
            ("rgba", Err(ErrorCode::InvalidInput.into())),
        ] {
            let schema = schema(
                &serde_json::json!({
                    "properties":{"image":{"x-representations":[name]}}
                })
                .to_string(),
            );
            assert_eq!(
                validate_input_representations(&schema, &inputs, &inspected),
                expected
            );
        }
        assert_eq!(
            evaluate_constraints(
                &[constraint(
                    "alpha_valid",
                    &["inputs.image", "parameters.prep"]
                )],
                &BTreeMap::from([("image".into(), vec![media])]),
                &parameters(r#"{"prep":"alpha_crop"}"#),
            ),
            Err(ErrorCode::InvalidInput.into()),
        );
    }
}

#[test]
fn alignment_and_alpha_gate_all_referenced_inputs() {
    use AlphaAssessment::*;
    let alignment = constraint("alignment", &["inputs.image", "inputs.mask"]);
    let alpha = constraint("alpha_valid", &["inputs.image", "parameters.prep"]);
    let none = parameters(r#"{"prep":"none"}"#);
    let crop = parameters(r#"{"prep":"alpha_crop"}"#);
    for (width, status, params, valid) in [
        (32, NoAlpha, &none, false),
        (64, NoAlpha, &none, true),
        (64, NoAlpha, &crop, false),
        (64, InvalidEmptyOrUniform, &crop, false),
        (64, UnassessedAlpha, &crop, false),
        (64, ValidBimodalForeground, &crop, true),
    ] {
        let inspected = BTreeMap::from([
            ("image".into(), vec![raster(64, status)]),
            ("mask".into(), vec![raster(width, NoAlpha)]),
        ]);
        assert_eq!(
            evaluate_constraints(&[alignment.clone(), alpha.clone()], &inspected, params).is_ok(),
            valid
        );
    }
}

#[test]
fn presence_and_numeric_relations_are_exact() {
    let empty = BTreeMap::new();
    let requires = [constraint("requires", &["parameters.a", "parameters.b"])];
    let exclusive = [constraint(
        "mutually_exclusive",
        &["parameters.a", "parameters.b"],
    )];
    let order = [constraint(
        "range_relation",
        &["parameters.a", "parameters.b"],
    )];
    let only_a = parameters(r#"{"a":true}"#);
    let both = parameters(r#"{"a":true,"b":false}"#);
    assert!(evaluate_constraints(&requires, &empty, &only_a).is_err());
    assert!(evaluate_constraints(&requires, &empty, &both).is_ok());
    assert!(evaluate_constraints(&exclusive, &empty, &only_a).is_ok());
    assert!(evaluate_constraints(&exclusive, &empty, &both).is_err());
    for (json, valid) in [
        (r#"{"a":9007199254740992.01,"b":9007199254740992.02}"#, true),
        (
            r#"{"a":9007199254740992.02,"b":9007199254740992.01}"#,
            false,
        ),
        (r#"{"a":2,"b":2.0}"#, true),
    ] {
        assert_eq!(
            evaluate_constraints(&order, &empty, &parameters(json)).is_ok(),
            valid
        );
    }
}
