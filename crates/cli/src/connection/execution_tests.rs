use super::*;
fn binding() -> (InstallationId, ClientId) {
    (
        InstallationId::parse("ins_11111111111111111111111111111111").unwrap(),
        ClientId::parse("cli_22222222222222222222222222222222").unwrap(),
    )
}
pub(super) fn credential(
    installation: &InstallationId,
    client: &ClientId,
    state: &str,
) -> ProfileCredential {
    ProfileCredential {
        installation_id: installation.clone(),
        instance_id: InstanceId::parse("eng_33333333333333333333333333333333").unwrap(),
        client_id: client.clone(),
        enrollment_id: EnrollmentId::parse("enr_44444444444444444444444444444444").unwrap(),
        secret_hex: if state == "revoked" {
            String::new()
        } else {
            "5".repeat(64)
        },
        state: state.into(),
        submission_access: false,
        execution_access: false,
    }
}
#[test]
fn authorization_record_survives_reload_and_success_without_touching_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profile.json");
    let profile = Profile::open(&path).unwrap();
    let (installation, client) = binding();
    let lease = profile.control_lease().unwrap();
    let pending = profile
        .begin_execution_authorization(&lease, &credential(&installation, &client, "active"))
        .unwrap();
    assert_eq!(pending.state, "pending");
    let again = profile
        .begin_execution_authorization(&lease, &credential(&installation, &client, "active"))
        .unwrap();
    assert_eq!(pending.authorization_id, again.authorization_id);
    assert!(profile.load().unwrap().is_none());
    let receipt = dissect3d_api::ExecutionAuthorizationReceipt {
        bootstrap_version: "1.0".into(),
        contract_version: "execution-v1".into(),
        installation_id: installation.clone(),
        client_id: client.clone(),
        authorization_id: pending.authorization_id.clone(),
        grant_policy: "execution-v1".into(),
        granted_operations: dissect3d_api::EXECUTION_GRANTS
            .iter()
            .map(|s| (*s).into())
            .collect(),
        replayed: true,
    };
    profile
        .complete_execution_authorization(&lease, &receipt)
        .unwrap();
    let complete = profile
        .begin_execution_authorization(&lease, &credential(&installation, &client, "active"))
        .unwrap();
    assert_eq!(complete.state, "complete");
    assert_eq!(complete.authorization_id, pending.authorization_id);
    // A non-active credential for a different client cannot recover this
    // record. The recovery tests cover supersession by an active credential.
    let wrong = ClientId::parse("cli_33333333333333333333333333333333").unwrap();
    for state in ["pending", "revoked"] {
        assert!(matches!(
            profile
                .begin_execution_authorization(&lease, &credential(&installation, &wrong, state)),
            Err(AuthorizationFailure::BeforeSend(ConnectionError::Conflict))
        ));
    }
}
#[test]
fn native_authorization_receipt_rejects_partial_or_substituted_grants() {
    let (installation, client) = binding();
    let mut value = serde_json::json!({"bootstrap_version":"1.0","contract_version":"execution-v1","installation_id":installation,"client_id":client,"authorization_id":"aut_33333333333333333333333333333333","grant_policy":"execution-v1","granted_operations":["jobs.submit"],"replayed":true});
    assert!(decode_execution_authorization_receipt(&serde_json::to_vec(&value).unwrap()).is_err());
    value["granted_operations"] = serde_json::json!(dissect3d_api::EXECUTION_GRANTS);
    assert!(decode_execution_authorization_receipt(&serde_json::to_vec(&value).unwrap()).is_ok());
}

#[test]
fn active_credential_from_prior_engine_instance_is_accepted_for_reauthorization() {
    let (installation, client) = binding();
    let restarted = DiscoveredEngine {
        root_binding: "fixture".into(),
        discovery: DiscoveryRecord {
            discovery_version: "1.0".into(),
            installation_id: installation.clone(),
            instance_id: InstanceId::parse("eng_99999999999999999999999999999999").unwrap(),
            base_url: "https://127.0.0.1:44444".into(),
            bootstrap_endpoint: BootstrapAddress::Unix {
                path: "/tmp/unused.sock".into(),
            },
            process: dissect3d_api::ProcessReference {
                pid: 1,
                start_marker: "1".into(),
            },
            trust_anchor_der: vec![1],
            trust_anchor_sha256: vec![2; 32],
        },
        client_limits: ClientLimits::default(),
        trust_pin: Err(ConnectionError::TrustConfirmationRequired),
    };
    let prior = credential(&installation, &client, "active");
    assert!(restarted.check_execution_credential(&prior, true).is_ok());

    let wrong_installation = InstallationId::parse("ins_88888888888888888888888888888888").unwrap();
    let foreign = credential(&wrong_installation, &client, "active");
    assert_eq!(
        restarted.check_execution_credential(&foreign, true),
        Err(ConnectionError::Unauthorized)
    );
    let revoked = credential(&installation, &client, "revoked");
    assert_eq!(
        restarted.check_execution_credential(&revoked, true),
        Err(ConnectionError::Unauthorized)
    );
}
