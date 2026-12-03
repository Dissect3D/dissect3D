//! WE-P03: every profile writer requires this profile's `ControlLease` proof.
//! A proof from another `Profile` handle is refused before any byte is written.
use super::*;

fn credential() -> ProfileCredential {
    decode_json(
        br#"{"installation_id":"ins_0123456789abcdef0123456789abcdef","instance_id":"eng_0123456789abcdef0123456789abcdef","client_id":"cli_0123456789abcdef0123456789abcdef","enrollment_id":"enr_0123456789abcdef0123456789abcdef","secret_hex":"abababababababababababababababababababababababababababababababab","state":"active"}"#,
    )
    .unwrap()
}

fn pending_stop() -> PendingStop {
    decode_json(
        br#"{"installation_id":"ins_0123456789abcdef0123456789abcdef","instance_id":"eng_1123456789abcdef0123456789abcdef","pid":42,"start_marker":"start","idempotency_key":"key_0123456789abcdef0123456789abcdef","state":"pending"}"#,
    )
    .unwrap()
}

#[test]
fn profile_writers_refuse_a_lease_for_another_profile() {
    let temp = tempfile::tempdir().unwrap();
    let profile = Profile::open(&temp.path().join("a.json")).unwrap();
    let other = Profile::open(&temp.path().join("b.json")).unwrap();
    let foreign = other.control_lease().unwrap();

    assert_eq!(
        profile.save(&foreign, &credential()).err(),
        Some(ConnectionError::Conflict)
    );
    assert_eq!(
        profile.save_pending_stop(&foreign, &pending_stop()).err(),
        Some(ConnectionError::Conflict)
    );
    assert!(profile.load().unwrap().is_none(), "nothing was written");
    assert!(profile.load_pending_stop().unwrap().is_none());
}

#[test]
fn profile_writers_persist_under_their_own_lease() {
    let temp = tempfile::tempdir().unwrap();
    let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
    let lease = profile.control_lease().unwrap();

    profile.save(&lease, &credential()).unwrap();
    profile.save_pending_stop(&lease, &pending_stop()).unwrap();
    assert_eq!(profile.load().unwrap().unwrap().state, "active");
    assert_eq!(profile.load_pending_stop().unwrap().unwrap().pid, 42);
}

#[test]
fn a_held_lease_excludes_a_second_writer_on_the_same_profile() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("profile.json");
    let profile = Profile::open(&config).unwrap();
    let _held = profile.control_lease().unwrap();
    let second = Profile::open(&config).unwrap();

    assert_eq!(
        second.control_lease().err(),
        Some(ConnectionError::ProfileBusy)
    );
}
