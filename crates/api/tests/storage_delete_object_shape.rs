use dissect3d_api::{
    StorageDeleteOperationRequest, StorageDeleteOptions, StorageDeleteTarget, decode_json,
};

#[test]
fn deletion_requires_objects_at_all_request_boundaries() {
    for body in [
        r#"["1.0","results.delete",{"kind":"result","result_id":"res_0123456789abcdef0123456789abcdef"},{},[]]"#,
        r#"{"api_version":"1.0","kind":"results.delete","target":["result","res_0123456789abcdef0123456789abcdef"],"options":{},"required_features":[]}"#,
        r#"{"api_version":"1.0","kind":"results.delete","target":{"kind":"result","result_id":"res_0123456789abcdef0123456789abcdef"},"options":[],"required_features":[]}"#,
    ] {
        assert!(
            decode_json::<StorageDeleteOperationRequest>(body.as_bytes()).is_err(),
            "{body}"
        );
    }
    assert!(decode_json::<StorageDeleteOptions>(b"[]").is_err());
    assert!(
        decode_json::<StorageDeleteTarget>(br#"["input","inp_0123456789abcdef0123456789abcdef"]"#)
            .is_err()
    );
}
