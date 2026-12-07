#![expect(
    clippy::disallowed_methods,
    reason = "Fault and migration tests open the SQLite file directly to plant or inspect states \
              the store API cannot express; production opens only via store/schema.rs"
)]
use super::*;
use crate::credentials::{INITIAL_GRANTS, SUBMISSION_GRANTS};
use dissect3d_api::{EnrollmentId, TokenDigest};
use dissect3d_platform::RootPurpose;
use tempfile::{TempDir, tempdir};

#[test]
fn upload_reservations_do_not_promise_the_same_free_bytes_twice() {
    let fixture = new_fixture();
    let mut connection = reopen_database(&fixture.root_path).expect("current database");
    let identity = read_identity(&connection).expect("store identity");
    let context = enroll(
        &mut connection,
        VerifiedEnrollment::new_submission_access(
            current_owner_identity().unwrap(),
            identity.installation_id,
            identity.instance_id,
            EnrollmentId::parse("enr_2223456789abcdef0123456789abcdef").unwrap(),
            ClientId::parse("cli_2223456789abcdef0123456789abcdef").unwrap(),
            TokenDigest::new(Sha256::digest([0x33; 32]).into()),
        ),
    )
    .expect("submission credential");
    let context = authenticate(
        &mut connection,
        context.client_id,
        TokenDigest::new(Sha256::digest([0x33; 32]).into()),
    )
    .unwrap();
    let available =
        STORAGE_FREE_RESERVE_BYTES + MAX_INPUT_BYTES + 2 * UPLOAD_METADATA_RESERVE_BYTES;
    reserve_upload(
        &mut connection,
        context.clone(),
        MAX_INPUT_BYTES,
        "application/octet-stream",
        available,
    )
    .expect("first upload reservation");
    assert!(matches!(
        reserve_upload(
            &mut connection,
            context,
            MAX_INPUT_BYTES,
            "application/octet-stream",
            available
        ),
        Err(CoreError::CapacityExceeded("storage_free_reserve_bytes"))
    ));
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM input_upload_reservations",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "failed admission does not create a reservation");
}

struct CredentialSeed {
    client_id: ClientId,
    enrollment_id: dissect3d_api::EnrollmentId,
    digest: TokenDigest,
}

struct Fixture {
    _parent: TempDir,
    root_path: PathBuf,
    installation_id: InstallationId,
    revoked: CredentialSeed,
    active: CredentialSeed,
}

type CredentialRow = (String, String, Vec<u8>, Option<i64>, String);

fn seed(client: &str, enrollment: &str, byte: u8) -> CredentialSeed {
    CredentialSeed {
        client_id: ClientId::parse(client).expect("client id"),
        enrollment_id: EnrollmentId::parse(enrollment).expect("enrollment id"),
        digest: TokenDigest::new(Sha256::digest([byte; 32]).into()),
    }
}

fn new_fixture() -> Fixture {
    let parent = tempdir().expect("temporary engine root");
    let root_path = parent.path().join("metadata-root");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData)
        .expect("private engine root");
    let mut connection = open_database(&root, &CorePolicy::default()).expect("initial store");
    let identity = read_identity(&connection).expect("store identity");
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
        enroll(
            &mut connection,
            VerifiedEnrollment::new(
                owner.clone(),
                identity.installation_id.clone(),
                identity.instance_id.clone(),
                credential.enrollment_id.clone(),
                credential.client_id.clone(),
                credential.digest.clone(),
            ),
        )
        .expect("core-only enrollment");
    }
    let context = authenticate(
        &mut connection,
        revoked.client_id.clone(),
        revoked.digest.clone(),
    )
    .expect("authenticate before revocation");
    revoke_self(&mut connection, context).expect("revoke one credential");
    drop(connection);
    Fixture {
        _parent: parent,
        root_path,
        installation_id: identity.installation_id,
        revoked,
        active,
    }
}

fn reopen_database(path: &Path) -> Result<Connection, CoreError> {
    let root = OwnedRoot::open(path, RootPurpose::EngineData).expect("reopen protected root");
    open_database(&root, &CorePolicy::default())
}

fn expected_grants(grants: &[&str]) -> Vec<String> {
    grants.iter().map(|grant| (*grant).to_owned()).collect()
}

fn credential_rows(path: &Path) -> Vec<CredentialRow> {
    let connection = Connection::open(path.join(DATABASE_NAME)).expect("database");
    let mut statement = connection
        .prepare(
            "SELECT client_id,enrollment_id,secret_digest,revoked_at_ms,grant_policy
             FROM credentials ORDER BY client_id",
        )
        .expect("credential query");
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .expect("credential rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("credential values")
}

#[test]
fn consolidated_v1_reopens_with_exact_credential_records() {
    let fixture = new_fixture();
    let mut connection = reopen_database(&fixture.root_path).expect("reopen v1 metadata");
    let identity = read_identity(&connection).expect("reopened identity");
    assert_eq!(identity.installation_id, fixture.installation_id);
    let context = authenticate(
        &mut connection,
        fixture.active.client_id.clone(),
        fixture.active.digest.clone(),
    )
    .expect("existing active credential remains usable");
    assert_eq!(
        context.granted_operations(),
        expected_grants(&INITIAL_GRANTS)
    );
    assert!(matches!(
        authenticate(
            &mut connection,
            fixture.revoked.client_id.clone(),
            fixture.revoked.digest.clone()
        ),
        Err(CoreError::Unauthorized)
    ));
    drop(connection);

    let rows = credential_rows(&fixture.root_path);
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
    assert_eq!(
        read_grants_from_path(&fixture.root_path, &fixture.active.client_id),
        expected_grants(&INITIAL_GRANTS)
    );

    let database =
        Connection::open(fixture.root_path.join(DATABASE_NAME)).expect("reopened database");
    let schema_version: i64 = database
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("schema version");
    assert_eq!(schema_version, SCHEMA_VERSION);
}

fn read_grants_from_path(path: &Path, client_id: &ClientId) -> Vec<String> {
    let connection = Connection::open(path.join(DATABASE_NAME)).expect("database");
    read_grants(&connection, client_id).expect("credential grants")
}

#[test]
fn unknown_newer_schema_is_refused_without_mutating_database_bytes() {
    let fixture = new_fixture();
    let database_path = fixture.root_path.join(DATABASE_NAME);
    let connection = Connection::open(&database_path).expect("database");
    connection
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .expect("future version marker");
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint fixture");
    drop(connection);
    let original = std::fs::read(&database_path).expect("original database bytes");
    assert!(matches!(
        reopen_database(&fixture.root_path),
        Err(CoreError::StoreIncompatible)
    ));
    assert_eq!(
        std::fs::read(database_path).expect("database after refusal"),
        original
    );
    assert!(!fixture.root_path.join("recovery").exists());
}

#[test]
fn core_and_submission_clients_have_independent_exact_policy_grants() {
    let parent = tempdir().expect("temporary engine root");
    let root_path = parent.path().join("metadata-root");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData)
        .expect("private engine root");
    let mut connection = open_database(&root, &CorePolicy::default()).expect("store");
    let identity = read_identity(&connection).expect("store identity");
    let owner = current_owner_identity().expect("owner identity");
    let core_client = ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap();
    let core_enrollment = EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap();
    let core_digest = TokenDigest::new(Sha256::digest([0x11; 32]).into());
    let submission_client = ClientId::parse("cli_1123456789abcdef0123456789abcdef").unwrap();
    let submission_enrollment =
        EnrollmentId::parse("enr_1123456789abcdef0123456789abcdef").unwrap();
    let submission_digest = TokenDigest::new(Sha256::digest([0x22; 32]).into());

    let core_receipt = enroll(
        &mut connection,
        VerifiedEnrollment::new(
            owner.clone(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            core_enrollment.clone(),
            core_client.clone(),
            core_digest.clone(),
        ),
    )
    .expect("core enrollment");
    assert_eq!(
        core_receipt.granted_operations,
        expected_grants(&INITIAL_GRANTS)
    );

    let submission_receipt = enroll(
        &mut connection,
        VerifiedEnrollment::new_submission_access(
            owner.clone(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            submission_enrollment.clone(),
            submission_client.clone(),
            submission_digest.clone(),
        ),
    )
    .expect("opt-in enrollment");
    assert_eq!(
        submission_receipt.granted_operations,
        expected_grants(&SUBMISSION_GRANTS)
    );

    let core_context = authenticate(&mut connection, core_client.clone(), core_digest.clone())
        .expect("core authentication");
    let submission_context = authenticate(
        &mut connection,
        submission_client.clone(),
        submission_digest.clone(),
    )
    .expect("submission authentication");
    for operation in ["inputs.create", "jobs.submit", "jobs.list", "jobs.show"] {
        assert!(
            !core_context
                .granted_operations()
                .iter()
                .any(|grant| grant == operation)
        );
        assert!(
            submission_context
                .granted_operations()
                .iter()
                .any(|grant| grant == operation)
        );
    }

    let replay = enroll(
        &mut connection,
        VerifiedEnrollment::new_submission_access(
            owner.clone(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            submission_enrollment.clone(),
            submission_client.clone(),
            submission_digest.clone(),
        ),
    )
    .expect("same-policy enrollment replay");
    assert!(replay.replayed);
    assert_eq!(
        replay.granted_operations,
        expected_grants(&SUBMISSION_GRANTS)
    );
    assert!(matches!(
        enroll(
            &mut connection,
            VerifiedEnrollment::new(
                owner,
                identity.installation_id,
                identity.instance_id,
                submission_enrollment,
                submission_client.clone(),
                submission_digest.clone(),
            )
        ),
        Err(CoreError::Conflict)
    ));

    revoke_self(&mut connection, submission_context).expect("revoke opt-in client");
    assert!(authenticate(&mut connection, core_client, core_digest).is_ok());
    assert!(matches!(
        authenticate(&mut connection, submission_client, submission_digest),
        Err(CoreError::Unauthorized)
    ));
}

#[test]
fn unknown_policy_and_non_exact_grants_fail_closed_on_authentication() {
    let parent = tempdir().expect("temporary engine root");
    let root_path = parent.path().join("metadata-root");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData)
        .expect("private engine root");
    let mut connection = open_database(&root, &CorePolicy::default()).expect("store");
    let identity = read_identity(&connection).expect("store identity");
    let client = ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap();
    let enrollment = EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap();
    let token_digest = TokenDigest::new(Sha256::digest([0x33; 32]).into());
    enroll(
        &mut connection,
        VerifiedEnrollment::new(
            current_owner_identity().expect("owner identity"),
            identity.installation_id,
            identity.instance_id,
            enrollment,
            client.clone(),
            token_digest.clone(),
        ),
    )
    .expect("core enrollment");
    connection
        .execute_batch("PRAGMA ignore_check_constraints=ON;")
        .expect("simulate an unrecognized future policy value");
    connection
        .execute(
            "UPDATE credentials SET grant_policy='future-v9' WHERE client_id=?1",
            [client.as_str()],
        )
        .expect("seed unknown policy");
    assert!(matches!(
        authenticate(&mut connection, client.clone(), token_digest.clone()),
        Err(CoreError::InvalidStore)
    ));

    connection
        .execute(
            "UPDATE credentials SET grant_policy='core-v1' WHERE client_id=?1",
            [client.as_str()],
        )
        .expect("restore recognized policy");
    connection
        .execute(
            "INSERT INTO credential_grants(client_id,operation) VALUES(?1,'jobs.submit')",
            [client.as_str()],
        )
        .expect("seed unauthorized grant");
    assert!(matches!(
        authenticate(&mut connection, client, token_digest),
        Err(CoreError::InvalidStore)
    ));
}
