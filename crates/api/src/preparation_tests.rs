use super::PreparationOperationRequest;
use crate::decode_json;

const MODEL_REQUEST: &str = r#"{
    "api_version":"1.0","kind":"models.prepare",
    "target":{"kind":"model","selector":"fixture/model","runtime_selector":"fixture/runtime","variant":"default"},
    "options":{"evaluation_consent":true},"required_features":[]
}"#;

#[test]
fn request_rejects_unknown_members_duplicate_keys_and_wrong_shapes() {
    for (old, new) in [
        (
            r#""api_version":"1.0""#,
            r#""api_version":"1.0","extra":true"#,
        ),
        (
            r#""variant":"default""#,
            r#""variant":"default","extra":true"#,
        ),
        (
            r#""evaluation_consent":true"#,
            r#""evaluation_consent":true,"secret":"prep-canary""#,
        ),
        (
            r#""evaluation_consent":true"#,
            r#""evaluation_consent":true,"evaluation_consent":false"#,
        ),
        (
            r#""evaluation_consent":true"#,
            r#""evaluation_consent":1e500"#,
        ),
        (r#"{"evaluation_consent":true}"#, "[true]"),
        (
            r#"{"evaluation_consent":true}"#,
            r#"{"evaluation_consent":null}"#,
        ),
        (r#""kind":"models.prepare""#, r#""kind":"models.update""#),
        (r#""kind":"models.prepare""#, r#""kind":"runtimes.prepare""#),
        (r#""kind":"model""#, r#""kind":"model","kind":"runtime""#),
    ] {
        assert_ne!(old, new);
        assert!(MODEL_REQUEST.contains(old));
        assert!(
            decode_json::<PreparationOperationRequest>(MODEL_REQUEST.replace(old, new).as_bytes())
                .is_err(),
            "accepted invalid replacement {new}"
        );
    }
    assert!(
        decode_json::<PreparationOperationRequest>(
            br#"["1.0","runtimes.prepare",{"kind":"runtime","selector":"r"},{},[]]"#
        )
        .is_err()
    );
}

#[test]
fn internally_tagged_targets_must_be_objects() {
    assert!(decode_json::<PreparationOperationRequest>(
        br#"{"api_version":"1.0","kind":"runtimes.prepare","target":["runtime","r"],"options":{},"required_features":[]}"#
    ).is_err());
}
