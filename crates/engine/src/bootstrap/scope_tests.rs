use super::*;
use crate::CorePolicy;
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use serde_json::json;

#[test]
fn native_scope_frame_is_closed_and_never_returns_the_secret() {
    const SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let owner = current_owner_identity().unwrap();
    let id = store.identity().unwrap();
    let client = "cli_11111111111111111111111111111111";
    let enroll = json!({
        "kind":"enroll","bootstrap_version":"1.0","installation_id":id.installation_id,
        "instance_id":id.instance_id,"client_id":client,"client_kind":"cli",
        "enrollment_id":"enr_11111111111111111111111111111111","secret_hex":SECRET
    });
    let enrolled = process_request(
        decode_request(&serde_json::to_vec(&enroll).unwrap()).unwrap(),
        &store,
        owner.clone(),
    )
    .unwrap();
    assert!(matches!(enrolled, Response::Enrollment(_)));
    let authorize = json!({
        "kind":"authorize_scopes","bootstrap_version":"1.0","installation_id":id.installation_id,
        "instance_id":id.instance_id,"client_id":client,
        "authorization_id":"aut_11111111111111111111111111111111","secret_hex":SECRET,
        "scopes":["evaluation.qualify","preparation.v1"]
    });
    let positional = json!([
        "authorize_scopes",
        "1.0",
        id.installation_id,
        id.instance_id,
        client,
        "aut_11111111111111111111111111111111",
        SECRET,
        ["preparation.v1"]
    ]);
    assert!(decode_request(&serde_json::to_vec(&positional).unwrap()).is_err());
    let mut unknown = authorize.clone();
    unknown["scopes"] = json!(["preparation.v1", "unknown.v1"]);
    assert!(decode_request(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let mut duplicate = authorize.clone();
    duplicate["scopes"] = json!(["preparation.v1", "preparation.v1"]);
    assert!(matches!(
        process_request(
            decode_request(&serde_json::to_vec(&duplicate).unwrap()).unwrap(),
            &store,
            owner.clone()
        ),
        Err(RequestError::Invalid)
    ));
    let mut extra = authorize.clone();
    extra["owner"] = json!("forged");
    assert!(decode_request(&serde_json::to_vec(&extra).unwrap()).is_err());

    let mut wrong_secret = authorize.clone();
    wrong_secret["secret_hex"] = json!("b".repeat(64));
    assert!(matches!(
        process_request(
            decode_request(&serde_json::to_vec(&wrong_secret).unwrap()).unwrap(),
            &store,
            owner.clone()
        ),
        Err(RequestError::Unauthorized)
    ));
    let response = process_request(
        decode_request(&serde_json::to_vec(&authorize).unwrap()).unwrap(),
        &store,
        owner,
    )
    .unwrap();
    let encoded = serde_json::to_string(&response).unwrap();
    assert!(!encoded.contains(SECRET));
    let receipt: dissect3d_api::AuthorizeScopesReceipt = decode_json(encoded.as_bytes()).unwrap();
    assert_eq!(receipt.scopes, ["preparation.v1", "evaluation.qualify"]);
    assert_eq!(receipt.granted_operations.len(), 5);
    assert_eq!(
        receipt.granted_operations.last().unwrap(),
        "evaluation.qualify"
    );
}
