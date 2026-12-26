use super::*;
use crate::connection::ProfileCredential;
use dissect3d_api::{
    BootstrapAddress, ClientLimits, DiscoveryRecord, InstanceId, ProcessReference,
};

#[test]
fn switching_configured_roots_keeps_each_pin_and_primary_credential() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("client.json");
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    let primary = Profile::open(&config).unwrap();
    let lease = primary.control_lease().unwrap();
    let mut first = discovered(&primary, INSTALLATION, FIRST_INSTANCE, b'a');
    first.root_binding = crate::connection::connection_binding(&a);
    primary.pin_trust(&lease, &mut first).unwrap();
    primary.save(&lease, &legacy_credential()).unwrap();
    drop(lease);

    let second_key = Profile::state_key(&config, &b);
    assert_ne!(second_key, config);
    let second = Profile::open(&second_key).unwrap();
    assert!(second.load().unwrap().is_none());
    let mut next = discovered(&second, OTHER_INSTALLATION, NEXT_INSTANCE, b'b');
    next.root_binding = crate::connection::connection_binding(&b);
    second
        .pin_trust(&second.control_lease().unwrap(), &mut next)
        .unwrap();
    assert_eq!(Profile::state_key(&config, &b), second_key);
    assert_eq!(Profile::state_key(&config, &a), config);
    assert_eq!(
        primary.load().unwrap().unwrap().installation_id.as_str(),
        INSTALLATION
    );
    assert!(primary.require_trust_pin(&first).is_ok());
    assert!(primary.require_trust_pin(&next).is_err());
}

const INSTALLATION: &str = "ins_11111111111111111111111111111111";
const OTHER_INSTALLATION: &str = "ins_22222222222222222222222222222222";
const FIRST_INSTANCE: &str = "eng_11111111111111111111111111111111";
const NEXT_INSTANCE: &str = "eng_22222222222222222222222222222222";

fn discovered(
    profile: &Profile,
    installation: &str,
    instance: &str,
    anchor: u8,
) -> DiscoveredEngine {
    let anchor = vec![anchor];
    DiscoveredEngine {
        root_binding: "fixture".into(),
        discovery: DiscoveryRecord {
            discovery_version: "1.0".into(),
            installation_id: InstallationId::parse(installation).unwrap(),
            instance_id: InstanceId::parse(instance).unwrap(),
            base_url: "https://127.0.0.1:12345/".into(),
            bootstrap_endpoint: BootstrapAddress::Unix {
                path: "unused".into(),
            },
            process: ProcessReference {
                pid: 1,
                start_marker: "unused".into(),
            },
            trust_anchor_sha256: Sha256::digest(&anchor).to_vec(),
            trust_anchor_der: anchor,
        },
        client_limits: ClientLimits::default(),
        trust_pin: profile.read_required_trust_pin(),
    }
}

fn legacy_credential() -> ProfileCredential {
    decode_json(
        br#"{"installation_id":"ins_11111111111111111111111111111111","instance_id":"eng_11111111111111111111111111111111","client_id":"cli_11111111111111111111111111111111","enrollment_id":"enr_11111111111111111111111111111111","secret_hex":"abababababababababababababababababababababababababababababababab","state":"active"}"#,
    )
    .unwrap()
}

#[test]
fn legacy_profile_requires_verification_before_constructing_a_client_or_rebinding() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("legacy.json");
    let profile = Profile::open(&config).unwrap();
    let lease = profile.control_lease().unwrap();
    profile.save(&lease, &legacy_credential()).unwrap();
    let original = profile
        .root
        .read_file(&RelativePath::parse("credential.json").unwrap(), 512)
        .unwrap();

    let mut discovered = discovered(&profile, INSTALLATION, FIRST_INSTANCE, b'a');
    assert_eq!(
        discovered.client(legacy_credential()).err(),
        Some(ConnectionError::TrustConfirmationRequired)
    );
    assert_eq!(
        profile.active_credential(&lease, &discovered).err(),
        Some(ConnectionError::TrustConfirmationRequired)
    );
    let restarted_unpinned = self::discovered(&profile, INSTALLATION, NEXT_INSTANCE, b'a');
    assert_eq!(
        profile.active_credential(&lease, &restarted_unpinned).err(),
        Some(ConnectionError::TrustConfirmationRequired)
    );
    assert_eq!(
        profile.load().unwrap().unwrap().instance_id.as_str(),
        FIRST_INSTANCE
    );
    assert!(profile.load_trust_pin().unwrap().is_none());
    profile.pin_trust(&lease, &mut discovered).unwrap();
    assert!(profile.require_trust_pin(&discovered).is_ok());
    assert_eq!(
        profile
            .root
            .read_file(&RelativePath::parse("credential.json").unwrap(), 512)
            .unwrap(),
        original
    );
    drop(lease);
    drop(profile);

    let reopened = Profile::open_existing(&config).unwrap();
    let restarted = self::discovered(&reopened, INSTALLATION, NEXT_INSTANCE, b'a');
    let lease = reopened.control_lease().unwrap();
    let active = reopened.active_credential(&lease, &restarted).unwrap();
    assert_eq!(active.instance_id.as_str(), NEXT_INSTANCE);
}

#[test]
fn mismatched_discovery_cannot_replace_the_pin_or_borrow_it_from_another_profile() {
    let temp = tempfile::tempdir().unwrap();
    let profile = Profile::open(&temp.path().join("original.json")).unwrap();
    let other = Profile::open(&temp.path().join("other.json")).unwrap();
    let lease = profile.control_lease().unwrap();
    let mut first = discovered(&profile, INSTALLATION, FIRST_INSTANCE, b'a');
    profile.pin_trust(&lease, &mut first).unwrap();
    let retained = profile.load_trust_pin().unwrap();

    for (installation, anchor) in [(INSTALLATION, b'b'), (OTHER_INSTALLATION, b'a')] {
        let mut changed = discovered(&profile, installation, NEXT_INSTANCE, anchor);
        assert_eq!(
            changed.require_trust_pin(),
            Err(ConnectionError::Incompatible)
        );
        assert_eq!(
            profile.pin_trust(&lease, &mut changed),
            Err(ConnectionError::Incompatible)
        );
        assert_eq!(profile.load_trust_pin().unwrap(), retained);
    }
    let alternate = discovered(&other, INSTALLATION, FIRST_INSTANCE, b'a');
    assert_eq!(
        alternate.require_trust_pin(),
        Err(ConnectionError::TrustConfirmationRequired)
    );
    assert_eq!(
        other.pin_trust(&lease, &mut first),
        Err(ConnectionError::Conflict)
    );
    assert!(other.load_trust_pin().unwrap().is_none());
}

#[test]
fn first_pin_refuses_a_legacy_profile_for_another_installation_or_inconsistent_anchor() {
    let temp = tempfile::tempdir().unwrap();
    let profile = Profile::open(&temp.path().join("legacy.json")).unwrap();
    let lease = profile.control_lease().unwrap();
    profile.save(&lease, &legacy_credential()).unwrap();
    let mut foreign = discovered(&profile, OTHER_INSTALLATION, NEXT_INSTANCE, b'a');
    assert_eq!(
        profile.pin_trust(&lease, &mut foreign),
        Err(ConnectionError::Incompatible)
    );

    let mut inconsistent = discovered(&profile, INSTALLATION, NEXT_INSTANCE, b'a');
    inconsistent.discovery.trust_anchor_der.push(b'b');
    assert_eq!(
        profile.pin_trust(&lease, &mut inconsistent),
        Err(ConnectionError::Incompatible)
    );
    assert!(profile.load_trust_pin().unwrap().is_none());
}

#[test]
fn malformed_pin_prevents_bearer_use_and_is_not_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let profile = Profile::open(&temp.path().join("legacy.json")).unwrap();
    let lease = profile.control_lease().unwrap();
    let path = RelativePath::parse(TRUST_FILE).unwrap();
    let malformed = b"{\"incomplete\":true}";
    profile.root.write_atomic(&path, malformed).unwrap();
    let mut engine = discovered(&profile, INSTALLATION, FIRST_INSTANCE, b'a');

    assert_eq!(
        engine.client(legacy_credential()).err(),
        Some(ConnectionError::Invalid)
    );
    assert_eq!(
        profile.pin_trust(&lease, &mut engine),
        Err(ConnectionError::Invalid)
    );
    assert_eq!(profile.root.read_file(&path, 1024).unwrap(), malformed);
}
