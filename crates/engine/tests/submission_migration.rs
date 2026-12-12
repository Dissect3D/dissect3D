#![expect(
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test helpers; engineering.md Rule 6 permits unwrap in test setup; \
              direct SQLite opens inspect engine state from outside the store"
)]
use dissect3d_api::{ClientId, EnrollmentId, TokenDigest};
use dissect3d_engine::{CoreError, CorePolicy, Store, VerifiedEnrollment};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tempfile::TempDir;

const CORE_GRANTS: [&str; 5] = [
    "auth.revoke_self",
    "auth.status",
    "engine.info",
    "engine.shutdown",
    "operation.show_own",
];
struct CredentialSeed {
    client_id: ClientId,
    enrollment_id: EnrollmentId,
    digest: TokenDigest,
}

struct Fixture {
    _parent: TempDir,
    root_path: PathBuf,
    installation_id: dissect3d_api::InstallationId,
    revoked: CredentialSeed,
    active: CredentialSeed,
}

fn seed(client: &str, enrollment: &str, byte: u8) -> CredentialSeed {
    CredentialSeed {
        client_id: ClientId::parse(client).expect("client id"),
        enrollment_id: EnrollmentId::parse(enrollment).expect("enrollment id"),
        digest: TokenDigest::new(Sha256::digest([byte; 32]).into()),
    }
}

fn fixture() -> Fixture {
    let parent = tempfile::tempdir().expect("temporary parent");
    let root_path = parent.path().join("engine-root");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData)
        .expect("private engine root");
    let lease = AuthorityLease::acquire(&root).expect("authority lease");
    let store = Store::open(root, lease, &CorePolicy::default()).expect("initial store");
    let identity = store.identity().expect("initial identity");
    let owner = current_owner_identity().expect("owner identity");
    let revoked = seed(
        "cli_0123456789abcdef0123456789abcdef",
        "enr_0123456789abcdef0123456789abcdef",
        0x11,
    );
    let active = seed(
        "cli_1123456789abcdef0123456789abcdef",
        "enr_1123456789abcdef0123456789abcdef",
        0x22,
    );
    for credential in [&revoked, &active] {
        store
            .enroll(VerifiedEnrollment::new(
                owner.clone(),
                identity.installation_id.clone(),
                identity.instance_id.clone(),
                credential.enrollment_id.clone(),
                credential.client_id.clone(),
                credential.digest.clone(),
            ))
            .expect("core-only enrollment");
    }
    let context = store
        .authenticate(revoked.client_id.clone(), revoked.digest.clone())
        .expect("authenticate before revocation");
    store.revoke_self(context).expect("revoke first client");
    drop(store);
    Fixture {
        _parent: parent,
        root_path,
        installation_id: identity.installation_id,
        revoked,
        active,
    }
}

fn reopen(fixture: &Fixture) -> Result<Store, CoreError> {
    let root = OwnedRoot::open(&fixture.root_path, RootPurpose::EngineData)
        .expect("reopen protected root");
    let lease = AuthorityLease::acquire(&root).expect("reacquire authority");
    Store::open(root, lease, &CorePolicy::default())
}

fn assert_preserved_credentials(fixture: &Fixture) {
    let connection =
        Connection::open(fixture.root_path.join("metadata.sqlite3")).expect("reopened database");
    let mut statement = connection
        .prepare(
            "SELECT client_id,enrollment_id,secret_digest,revoked_at_ms,grant_policy
             FROM credentials ORDER BY client_id",
        )
        .expect("credential query");
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .expect("credential rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("credential values");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, fixture.revoked.client_id.as_str());
    assert_eq!(rows[0].1, fixture.revoked.enrollment_id.as_str());
    assert_eq!(rows[0].2.as_slice(), fixture.revoked.digest.as_bytes());
    assert!(rows[0].3.is_some());
    assert_eq!(rows[0].4, "core-v1");
    assert_eq!(rows[1].0, fixture.active.client_id.as_str());
    assert_eq!(rows[1].1, fixture.active.enrollment_id.as_str());
    assert_eq!(rows[1].2.as_slice(), fixture.active.digest.as_bytes());
    assert_eq!(rows[1].3, None);
    assert_eq!(rows[1].4, "core-v1");
}

#[test]
fn consolidated_v1_reopen_preserves_identity_grants_digests_and_revocation() {
    let fixture = fixture();
    let store = reopen(&fixture).expect("consolidated v1 store reopens");
    let identity = store.identity().expect("reopened identity");
    assert_eq!(identity.installation_id, fixture.installation_id);
    let context = store
        .authenticate(
            fixture.active.client_id.clone(),
            fixture.active.digest.clone(),
        )
        .expect("active core credential remains usable");
    assert_eq!(
        context
            .granted_operations()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        CORE_GRANTS
    );
    assert!(matches!(
        store.authenticate(
            fixture.revoked.client_id.clone(),
            fixture.revoked.digest.clone()
        ),
        Err(CoreError::Unauthorized)
    ));
    drop(store);
    assert_preserved_credentials(&fixture);
}
