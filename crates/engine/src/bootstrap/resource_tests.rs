//! FEAT-07a T-07: native `resource_capabilities` and
//! `authorize_resource_management` are offered only when enabled.
use super::{Request, RequestError, Response, SecretHex, process_request_with};
use crate::{CorePolicy, Store};
use dissect3d_api::{ClientId, EnrollmentId};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use tempfile::tempdir;

const SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const AUTHORIZATION: &str = "aut_abababababababababababababababab";

fn test_store() -> (tempfile::TempDir, Store, crate::StoreIdentity) {
    let directory = tempdir().expect("temporary root");
    let root = OwnedRoot::create_private(
        &directory.path().join("engine-root"),
        RootPurpose::EngineData,
    )
    .expect("private root");
    let lease = AuthorityLease::acquire(&root).expect("authority lease");
    let store = Store::open(root, lease, &CorePolicy::default()).expect("store");
    let identity = store.identity().expect("store identity");
    (directory, store, identity)
}

fn authorize(identity: &crate::StoreIdentity, client: &ClientId, contract: &str) -> Request {
    Request::AuthorizeResourceManagement {
        bootstrap_version: "1.0".into(),
        resource_contract: contract.into(),
        installation_id: identity.installation_id.clone(),
        instance_id: identity.instance_id.clone(),
        client_id: client.clone(),
        authorization_id: AUTHORIZATION.into(),
        secret_hex: SecretHex(SECRET.as_bytes().to_vec()),
    }
}

#[test]
fn resource_requests_are_invalid_unless_enabled_and_authorize_once_when_enabled() {
    let (_directory, store, identity) = test_store();
    let owner = current_owner_identity().expect("owner identity");
    let client = ClientId::parse("cli_abababababababababababababababab").unwrap();
    let enrolled = process_request_with(
        Request::Enroll {
            bootstrap_version: "1.0".into(),
            installation_id: identity.installation_id.clone(),
            instance_id: identity.instance_id.clone(),
            enrollment_id: EnrollmentId::parse("enr_abababababababababababababababab").unwrap(),
            client_id: client.clone(),
            client_kind: "cli".into(),
            secret_hex: SecretHex(SECRET.as_bytes().to_vec()),
        },
        &store,
        owner.clone(),
        false,
    );
    assert!(matches!(enrolled, Ok(Response::Enrollment(_))));
    let capabilities = || Request::ResourceCapabilities {
        bootstrap_version: "1.0".into(),
        installation_id: identity.installation_id.clone(),
        instance_id: identity.instance_id.clone(),
    };
    // A host without resource management treats both as unknown requests.
    for request in [
        capabilities(),
        authorize(
            &identity,
            &client,
            dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT,
        ),
    ] {
        assert!(matches!(
            process_request_with(request, &store, owner.clone(), false),
            Err(RequestError::Invalid)
        ));
    }
    let Ok(Response::ResourceCapabilities(offered)) =
        process_request_with(capabilities(), &store, owner.clone(), true)
    else {
        panic!("resource capabilities");
    };
    assert_eq!(offered.granted_operations, ["models.unload"]);
    assert!(matches!(
        process_request_with(
            authorize(&identity, &client, "execution-v1"),
            &store,
            owner.clone(),
            true
        ),
        Err(RequestError::Invalid)
    ));
    for replayed in [false, true] {
        let Ok(Response::ResourceAuthorization(receipt)) = process_request_with(
            authorize(
                &identity,
                &client,
                dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT,
            ),
            &store,
            owner.clone(),
            true,
        ) else {
            panic!("resource authorization");
        };
        receipt.validate().expect("valid receipt");
        assert_eq!(receipt.replayed, replayed);
        assert_eq!(receipt.granted_operations, ["models.unload"]);
    }
}
