use super::*;
use dissect3d_api::{
    BootstrapAddress, ClientError, ClientId, DiscoveryRecord, ErrorCode, InstallationId,
    InstanceId, ProcessReference,
};
use std::time::Duration;

const INSTALLATION: &str = "ins_11111111111111111111111111111111";
const OTHER_INSTALLATION: &str = "ins_22222222222222222222222222222222";
const CLIENT: &str = "cli_33333333333333333333333333333333";
const OTHER_CLIENT: &str = "cli_44444444444444444444444444444444";

fn discovery(installation: &str, instance: &str, anchor: u8) -> DiscoveryRecord {
    DiscoveryRecord {
        discovery_version: "1.0".into(),
        installation_id: InstallationId::parse(installation).unwrap(),
        instance_id: InstanceId::parse(instance).unwrap(),
        base_url: "https://127.0.0.1:44444".into(),
        bootstrap_endpoint: BootstrapAddress::Unix {
            path: "/tmp/unused.sock".into(),
        },
        process: ProcessReference {
            pid: 1,
            start_marker: "1".into(),
        },
        trust_anchor_der: vec![1],
        trust_anchor_sha256: vec![anchor; 32],
    }
}

fn credential(installation: &str, client: &str) -> AccessCredential {
    AccessCredential {
        installation_id: InstallationId::parse(installation).unwrap(),
        instance_id: InstanceId::parse("eng_55555555555555555555555555555555").unwrap(),
        client_id: ClientId::parse(client).unwrap(),
        secret_hex: String::new(),
    }
}

fn pin() -> TrustPin {
    TrustPin::from_discovery(
        &discovery(INSTALLATION, "eng_55555555555555555555555555555555", 2),
        &credential(INSTALLATION, CLIENT),
    )
    .unwrap()
}

#[test]
fn backoff_schedule_is_bounded_to_five_attempts() {
    let delays: Vec<_> = (0..MAX_RECONNECT_ATTEMPTS)
        .map(|attempt| backoff_delay(attempt).unwrap())
        .collect();
    assert_eq!(
        delays,
        [250, 500, 1_000, 2_000, 4_000].map(Duration::from_millis)
    );
    assert_eq!(
        delays.iter().sum::<Duration>(),
        Duration::from_millis(7_750)
    );
    assert_eq!(backoff_delay(MAX_RECONNECT_ATTEMPTS), None);
    assert_eq!(backoff_delay(u32::MAX), None);
}

#[test]
fn transient_poll_errors_are_retryable() {
    for error in [
        ClientError::Transport,
        ClientError::Rejected(ErrorCode::EngineStopping),
        ClientError::Rejected(ErrorCode::EngineRecovering),
        ClientError::Rejected(ErrorCode::Busy),
        ClientError::Rejected(ErrorCode::StoreUnavailable),
        ClientError::Rejected(ErrorCode::StorageUnavailable),
        ClientError::Rejected(ErrorCode::PersistenceUnavailable),
    ] {
        assert_eq!(
            classify_poll_error(error),
            PollErrorClass::Retryable,
            "{error:?}"
        );
    }
}

#[test]
fn auth_incompatibility_and_not_found_stop_immediately() {
    for error in [
        ClientError::Rejected(ErrorCode::Unauthorized),
        ClientError::Rejected(ErrorCode::Forbidden),
    ] {
        assert_eq!(
            classify_poll_error(error),
            PollErrorClass::Unauthorized,
            "{error:?}"
        );
    }
    for error in [
        ClientError::Incompatible,
        ClientError::Rejected(ErrorCode::IncompatibleContract),
        ClientError::Rejected(ErrorCode::IncompatibleProfile),
        ClientError::Rejected(ErrorCode::RequiredFeatureUnsupported),
        ClientError::Rejected(ErrorCode::OperationUnavailable),
        ClientError::Rejected(ErrorCode::StoreIncompatible),
    ] {
        assert_eq!(
            classify_poll_error(error),
            PollErrorClass::Incompatible,
            "{error:?}"
        );
    }
    assert_eq!(
        classify_poll_error(ClientError::Rejected(ErrorCode::NotFound)),
        PollErrorClass::NotFound
    );
}

#[test]
fn protocol_and_integrity_faults_are_observation_failures() {
    for error in [
        ClientError::InvalidResponse,
        ClientError::TransferLimit,
        ClientError::InvalidMaterial,
        ClientError::Rejected(ErrorCode::StorageIntegrityFault),
        ClientError::Rejected(ErrorCode::InvalidRequest),
    ] {
        assert_eq!(
            classify_poll_error(error),
            PollErrorClass::ObservationFailed(error),
            "{error:?}"
        );
    }
}

#[test]
fn rediscovery_errors_are_classified() {
    for error in [ConnectionError::Unavailable, ConnectionError::ProfileBusy] {
        assert!(matches!(
            classify_connection_error(error),
            ReconnectFailure::Retryable
        ));
    }
    assert!(matches!(
        classify_connection_error(ConnectionError::Unauthorized),
        ReconnectFailure::Unauthorized
    ));
    for error in [ConnectionError::Incompatible, ConnectionError::Invalid] {
        assert!(matches!(
            classify_connection_error(error),
            ReconnectFailure::Incompatible
        ));
    }
    match classify_connection_error(ConnectionError::Storage) {
        ReconnectFailure::ObservationFailed(error) => assert_eq!(error.exit_code, 6),
        _ => panic!("storage failure must be a non-retryable observation failure"),
    }
}

#[test]
fn engine_pin_accepts_restart_with_same_installation_and_anchor() {
    let restarted = discovery(INSTALLATION, "eng_66666666666666666666666666666666", 2);
    assert!(pin().verify_discovery(&restarted).is_ok());
}

#[test]
fn engine_pin_rejects_installation_or_anchor_swap() {
    for swapped in [
        discovery(
            OTHER_INSTALLATION,
            "eng_66666666666666666666666666666666",
            2,
        ),
        discovery(INSTALLATION, "eng_66666666666666666666666666666666", 9),
    ] {
        assert!(matches!(
            pin().verify_discovery(&swapped),
            Err(ReconnectFailure::Incompatible)
        ));
    }
}

#[test]
fn credential_pin_rejects_a_different_client() {
    assert!(
        pin()
            .verify_credential(&credential(INSTALLATION, CLIENT))
            .is_ok()
    );
    assert!(matches!(
        pin().verify_credential(&credential(INSTALLATION, OTHER_CLIENT)),
        Err(ReconnectFailure::Incompatible)
    ));
}

#[test]
fn pin_rejects_malformed_anchor_digest() {
    let mut record = discovery(INSTALLATION, "eng_55555555555555555555555555555555", 2);
    record.trust_anchor_sha256 = vec![2; 31];
    assert!(TrustPin::from_discovery(&record, &credential(INSTALLATION, CLIENT)).is_err());
}
