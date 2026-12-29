use super::stored_target;
use dissect3d_api::PreparationTarget;

#[test]
fn historical_and_accepted_targets_have_the_same_public_shape() {
    let old = r#"{"kind":"runtime","selector":"test.runtime@v1"}"#;
    let accepted = r#"{"target":{"kind":"runtime","selector":"test.runtime@v1"},"accepted_license":"Accept license: Example v1"}"#;
    let original = stored_target("runtimes.prepare", old).expect("historical target");
    let current = stored_target("runtimes.prepare", accepted).expect("accepted target");
    assert_eq!(
        serde_json::to_value(original).unwrap(),
        serde_json::to_value(current).unwrap()
    );
    // Prior engines read the internal target directly and therefore reject the wrapper.
    assert!(serde_json::from_str::<PreparationTarget>(accepted).is_err());
    assert!(stored_target("runtimes.verify", accepted).is_err());
    assert!(stored_target("runtimes.prepare", r#"{"target":{"kind":"runtime","selector":"test.runtime@v1"},"accepted_license":"invalid"}"#).is_err());
}
