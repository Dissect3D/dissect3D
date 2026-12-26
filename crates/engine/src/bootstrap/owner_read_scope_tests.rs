use super::*;
use crate::CorePolicy;
use dissect3d_api::{OWNER_READ_GRANT, OWNER_READ_OPERATIONS, TokenDigest};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn owner_read_authorizes_only_the_selected_credential_until_revoked() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let owner = current_owner_identity().unwrap();
    let identity = store.identity().unwrap();
    let send = |request: serde_json::Value| {
        process_request(
            decode_request(&serde_json::to_vec(&request).unwrap()).unwrap(),
            &store,
            owner.clone(),
        )
    };
    let enroll = |number: u8| {
        let suffix = format!("{number:02x}").repeat(16);
        let client = ClientId::parse(format!("cli_{suffix}")).unwrap();
        let token = format!("{number:02x}").repeat(32);
        let result = send(json!({
            "kind": "enroll", "bootstrap_version": "1.0", "installation_id": identity.installation_id,
            "instance_id": identity.instance_id, "client_id": client, "client_kind": "cli",
            "enrollment_id": format!("enr_{suffix}"), "secret_hex": token,
        }));
        assert!(matches!(result, Ok(Response::Enrollment(_))));
        (
            client,
            token,
            TokenDigest::new(Sha256::digest([number; 32]).into()),
        )
    };
    let (reader, token, reader_digest) = enroll(0x31);
    let (unrelated, _, unrelated_digest) = enroll(0x32);
    let mut request = json!({
        "kind": "authorize_scopes", "bootstrap_version": "1.0", "installation_id": identity.installation_id,
        "instance_id": identity.instance_id, "client_id": reader,
        "authorization_id": "aut_11111111111111111111111111111111", "secret_hex": "ff".repeat(32),
        "scopes": [OWNER_READ_GRANT],
    });
    assert!(matches!(
        send(request.clone()),
        Err(RequestError::Unauthorized)
    ));
    request["secret_hex"] = json!(token);
    for _ in 0..2 {
        let Ok(Response::ScopeAuthorization(receipt)) = send(request.clone()) else {
            panic!("valid owner read authorization was refused");
        };
        assert_eq!(receipt.scopes, [OWNER_READ_GRANT]);
        assert_eq!(receipt.granted_operations, OWNER_READ_OPERATIONS);
    }
    let reader_auth = store
        .authenticate(reader.clone(), reader_digest.clone())
        .unwrap();
    let expected: Vec<_> = crate::credentials::INITIAL_GRANTS
        .into_iter()
        .chain(OWNER_READ_OPERATIONS)
        .collect();
    assert_eq!(reader_auth.granted_operations(), expected);
    let other = store.authenticate(unrelated, unrelated_digest).unwrap();
    assert_eq!(
        other.granted_operations(),
        crate::credentials::INITIAL_GRANTS
    );
    store.revoke_self(reader_auth).unwrap();
    assert!(matches!(
        store.authenticate(reader, reader_digest),
        Err(CoreError::Unauthorized)
    ));
    assert!(matches!(send(request), Err(RequestError::Unauthorized)));
}
