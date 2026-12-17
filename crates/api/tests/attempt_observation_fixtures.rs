use dissect3d_api::{ATTEMPT_OBSERVATION_MAX_BYTES, AttemptObservation, decode_execution_json};
use serde_json::Value;

#[test]
fn observation_decoder_matches_the_pinned_cross_language_vectors() {
    let vectors: Value =
        serde_json::from_slice(include_bytes!("fixtures/attempt-observation-vectors.json"))
            .unwrap();
    for (name, expected) in vectors["valid"].as_object().unwrap() {
        let wire = serde_json::to_vec(expected).unwrap();
        let decoded =
            decode_execution_json::<AttemptObservation>(&wire, ATTEMPT_OBSERVATION_MAX_BYTES)
                .unwrap_or_else(|problem| panic!("{name}: {problem:?}"));
        assert_eq!(serde_json::to_value(decoded).unwrap(), *expected, "{name}");
    }
    for (name, invalid) in vectors["invalid"].as_object().unwrap() {
        let wire = serde_json::to_vec(invalid).unwrap();
        assert!(
            decode_execution_json::<AttemptObservation>(&wire, ATTEMPT_OBSERVATION_MAX_BYTES)
                .is_err(),
            "{name}"
        );
    }
}
