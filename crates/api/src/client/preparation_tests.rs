use super::preparation::{acquisition_header, operations_path, validate_preparation_capability};
use super::*;
use crate::{
    OfflineIsolationStatus, OperationListQuery, OperationState, PreparationCapability,
    PreparationOperationKind, RedactedString,
};

#[test]
fn acquisition_header_is_sensitive_and_only_transport_can_read_the_secret() {
    let canary = "acquisition-canary-\"quoted\"";
    let secret = RedactedString::from(canary);
    let header = acquisition_header("fixture-provider", &secret).unwrap();
    assert!(header.is_sensitive());
    assert!(!format!("{header:?}").contains("acquisition-canary"));
    let content: serde_json::Value = decode_json(header.as_bytes()).unwrap();
    assert_eq!(
        content,
        serde_json::json!({"provider_id":"fixture-provider","secret":canary})
    );
}

#[test]
fn operation_list_encodes_opaque_cursor_and_retains_legacy_kind_filter() {
    assert_eq!(
        operations_path(&OperationListQuery {
            kind: Some("models.unload".to_owned()),
            state: Some(OperationState::Interrupted),
            limit: Some(100),
            cursor: Some("opaque+/=&".to_owned()),
        })
        .unwrap(),
        "/v1/operations?kind=models.unload&state=interrupted&limit=100&cursor=opaque%2B%2F%3D%26"
    );
    assert_eq!(
        operations_path(&OperationListQuery::default()).unwrap(),
        "/v1/operations"
    );
    for invalid in [0, 101] {
        assert_eq!(
            operations_path(&OperationListQuery {
                limit: Some(invalid),
                ..Default::default()
            }),
            Err(ClientError::Rejected(ErrorCode::InvalidRequest))
        );
    }
}

#[test]
fn preparation_negotiation_rejects_absent_incompatible_and_ungranted_capabilities() {
    let kind = PreparationOperationKind::ModelsPrepare;
    let grants = vec!["models.prepare".to_owned()];
    let mut capability = PreparationCapability {
        contract_version: "prep-1.0".to_owned(),
        supported_kinds: grants.clone(),
        supported_provisioners: Vec::new(),
        offline_isolation_status: OfflineIsolationStatus::Ready,
        offline_policy_revision: None,
        offline_coverage_revision: None,
    };
    assert_eq!(
        validate_preparation_capability(None, &grants, kind),
        Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
    );
    assert_eq!(
        validate_preparation_capability(Some(&capability), &[], kind),
        Err(ClientError::Rejected(ErrorCode::Forbidden))
    );
    assert_eq!(
        validate_preparation_capability(Some(&capability), &grants, kind),
        Ok(())
    );
    capability.supported_kinds.clear();
    assert_eq!(
        validate_preparation_capability(Some(&capability), &grants, kind),
        Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
    );
    capability.contract_version = "prep-2.0".to_owned();
    assert_eq!(
        validate_preparation_capability(Some(&capability), &grants, kind),
        Err(ClientError::Rejected(ErrorCode::IncompatibleContract))
    );
}

#[test]
fn create_request_routes_the_canary_only_in_the_sensitive_header() {
    let client = Client {
        http: reqwest::Client::new(),
        upload_http: reqwest::Client::new(),
        base_url: "https://127.0.0.1:46833".to_owned(),
        installation_id: InstallationId::parse("ins_0123456789abcdef0123456789abcdef").unwrap(),
        instance_id: InstanceId::parse("eng_0123456789abcdef0123456789abcdef").unwrap(),
        client_id: ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap(),
        credential: SecretToken::new(vec![0xa5; 32]).unwrap(),
        limits: ClientLimits::default(),
    };
    let canary = RedactedString::from("wire-credential-canary");
    let mut body: crate::PreparationOperationRequest = decode_json(
        br#"{"api_version":"1.0","kind":"runtimes.prepare","target":{"kind":"runtime","selector":"r"},"options":{},"required_features":[]}"#,
    ).unwrap();
    let key = IdempotencyKey::parse("prepare-key").unwrap();
    let request = client
        .preparation_request(&body, key.clone(), Some(("origin", &canary)))
        .unwrap();
    assert_eq!(request.method(), reqwest::Method::POST);
    assert_eq!(
        request.url().as_str(),
        "https://127.0.0.1:46833/v1/operations"
    );
    assert_eq!(request.headers()["idempotency-key"], "prepare-key");
    assert_eq!(request.headers()["content-type"], "application/json");
    assert!(request.headers()["authorization"].is_sensitive());
    assert!(request.headers()["dissect3d-acquisition-auth"].is_sensitive());
    assert!(!format!("{request:?}").contains("wire-credential-canary"));
    let wire = request.body().unwrap().as_bytes().unwrap();
    assert_eq!(
        decode_json::<crate::PreparationOperationRequest>(wire).unwrap(),
        body
    );
    assert!(
        !std::str::from_utf8(wire)
            .unwrap()
            .contains("wire-credential-canary")
    );
    body.kind = PreparationOperationKind::RuntimesVerify;
    assert!(matches!(
        client.preparation_request(&body, key.clone(), Some(("origin", &canary))),
        Err(ClientError::Rejected(ErrorCode::InvalidRequest))
    ));
    let verify = client.preparation_request(&body, key, None).unwrap();
    assert!(!verify.headers().contains_key("dissect3d-acquisition-auth"));
}
