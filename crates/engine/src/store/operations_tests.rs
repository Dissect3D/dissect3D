//! FEAT-07a T-07: schema v9, `resource-management-v1` authorization and the
//! durable `models.unload` store commands.
#![expect(
    clippy::disallowed_methods,
    reason = "Migration tests open SQLite directly to build the exact v8 shape the store API \
              cannot express; production opens only via store/schema.rs"
)]
use super::*;
use crate::credentials::{GrantPolicy, VerifiedEnrollment};
use crate::store::credentials::{authenticate, enroll};
use crate::store::reauthorization::{self, VerifiedAuthorization};

const CLIENT: &str = "cli_11111111111111111111111111111111";
const OTHER: &str = "cli_22222222222222222222222222222222";

fn database() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    initialize_schema(&mut db).unwrap();
    db
}

fn enrolled(db: &mut Connection, client: &str, digit: u8, policy: GrantPolicy) -> ClientId {
    let id = read_identity(db).unwrap();
    let client = ClientId::parse(client.to_owned()).unwrap();
    let enrollment = format!("enr_{}", char::from(b'0' + digit).to_string().repeat(32));
    enroll(
        db,
        VerifiedEnrollment {
            owner: current_owner_identity().unwrap(),
            installation_id: id.installation_id,
            instance_id: id.instance_id,
            enrollment_id: dissect3d_api::EnrollmentId::parse(enrollment).unwrap(),
            client_id: client.clone(),
            token_digest: TokenDigest::new([digit; 32]),
            grant_policy: policy,
        },
    )
    .unwrap();
    client
}

fn authorization(db: &Connection, client: &ClientId, digit: u8, id: &str) -> VerifiedAuthorization {
    let identity = read_identity(db).unwrap();
    VerifiedAuthorization {
        owner: current_owner_identity().unwrap(),
        installation_id: identity.installation_id,
        instance_id: identity.instance_id,
        client_id: client.clone(),
        token_digest: TokenDigest::new([digit; 32]),
        authorization_id: id.into(),
    }
}

fn context(db: &mut Connection, client: &ClientId, digit: u8) -> AuthContext {
    authenticate(db, client.clone(), TokenDigest::new([digit; 32])).unwrap()
}

fn model(id: &str, selector: &str) -> UnloadTargetRecord {
    UnloadTargetRecord::Model {
        model_id: id.into(),
        selector: selector.into(),
    }
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::parse(value).unwrap()
}

/// A `core-v1` client reauthorized for `resource-management-v1`, authenticated.
fn manager(db: &mut Connection, client: &str, digit: u8) -> AuthContext {
    let client = enrolled(db, client, digit, GrantPolicy::CoreV1);
    let id = format!("aut_{}", format!("{:x}", 15 - digit).repeat(32));
    let request = authorization(db, &client, digit, &id);
    reauthorization::authorize_resource_management(db, request).unwrap();
    context(db, &client, digit)
}

#[test]
fn a_fresh_v9_store_admits_unload_rows_and_resource_authorizations() {
    let db = database();
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    let ddl = |table: &str| -> String {
        db.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(ddl("core_operations").contains("'models.unload'"));
    assert!(ddl("core_operations").contains("target_json"));
    assert!(ddl("client_authorizations").contains("'resource-management-v1'"));
}

#[test]
fn a_v8_store_upgrades_to_v9_keeping_every_row_and_exact_execution_grants() {
    let mut db = database();
    // The exact v8 shape of the two tables v9 changes.
    db.execute_batch(
        "DROP TABLE core_operations; DROP TABLE client_authorizations;
         CREATE TABLE core_operations (
            operation_id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL REFERENCES credentials(client_id),
            idempotency_key TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind='engine.shutdown'),
            instance_id TEXT NOT NULL REFERENCES service_sessions(instance_id),
            fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
            state TEXT NOT NULL CHECK(state IN ('queued','running','succeeded','failed','interrupted')),
            phase TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            error_code TEXT,
            UNIQUE(client_id,kind,idempotency_key)
         );
         CREATE TABLE client_authorizations (
            authorization_id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL REFERENCES credentials(client_id),
            grant_policy TEXT NOT NULL CHECK(grant_policy='execution-v1'),
            created_at_ms INTEGER NOT NULL
         );
         CREATE INDEX client_authorizations_client ON client_authorizations(client_id);
         PRAGMA user_version=8;",
    )
    .unwrap();
    let client = enrolled(&mut db, CLIENT, 1, GrantPolicy::ExecutionV1);
    let instance = read_identity(&db).unwrap().instance_id;
    db.execute(
        "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
         fingerprint,state,phase,created_at_ms,updated_at_ms,error_code)
         VALUES('op_33333333333333333333333333333333',?1,'k1','engine.shutdown',?2,
         zeroblob(32),'succeeded','shutdown_committed',5,6,NULL)",
        rusqlite::params![client.as_str(), instance.as_str()],
    )
    .unwrap();
    let dump = |db: &Connection| -> Vec<String> {
        let mut rows = Vec::new();
        for query in [
            "SELECT operation_id||'|'||client_id||'|'||idempotency_key||'|'||kind||'|'||instance_id
             ||'|'||hex(fingerprint)||'|'||state||'|'||phase||'|'||created_at_ms||'|'
             ||updated_at_ms||'|'||ifnull(error_code,'-') FROM core_operations",
            "SELECT authorization_id||client_id||grant_policy||created_at_ms FROM client_authorizations",
        ] {
            let mut statement = db.prepare(query).unwrap();
            rows.extend(
                statement
                    .query_map([], |r| r.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        rows
    };
    let before = dump(&db);
    assert_eq!(
        before.len(),
        2,
        "one shutdown and one execution authorization"
    );
    let tx = db.transaction().unwrap();
    migrate_v8_to_v9(&tx).unwrap();
    tx.pragma_update(None, "user_version", 9).unwrap();
    tx.commit().unwrap();
    assert_eq!(dump(&db), before);
    let grants = context(&mut db, &client, 1).granted_operations;
    assert_eq!(
        grants,
        crate::credentials::EXECUTION_GRANTS.map(str::to_owned)
    );
    assert!(!grants.iter().any(|g| g == "models.unload"));
}

#[test]
fn resource_authorization_adds_only_models_unload_and_never_widens_execution_replay() {
    let mut db = database();
    let client = enrolled(&mut db, CLIENT, 1, GrantPolicy::ExecutionV1);
    let id = "aut_44444444444444444444444444444444";
    let first = {
        let request = authorization(&db, &client, 1, id);
        reauthorization::authorize_resource_management(&mut db, request)
    }
    .unwrap();
    first.validate().unwrap();
    assert!(!first.replayed);
    let again = {
        let request = authorization(&db, &client, 1, id);
        reauthorization::authorize_resource_management(&mut db, request)
    }
    .unwrap();
    assert!(again.replayed);
    // The same ID under the other policy, or for another client, conflicts.
    assert_eq!(
        {
            let request = authorization(&db, &client, 1, id);
            reauthorization::authorize(&mut db, request)
        },
        Err(CoreError::Conflict)
    );
    let other = enrolled(&mut db, OTHER, 2, GrantPolicy::CoreV1);
    assert_eq!(
        {
            let request = authorization(&db, &other, 2, id);
            reauthorization::authorize_resource_management(&mut db, request)
        }
        .map(|_| ()),
        Err(CoreError::Conflict)
    );
    // A wrong secret never authorizes.
    assert_eq!(
        {
            let request = authorization(&db, &other, 9, "aut_55555555555555555555555555555555");
            reauthorization::authorize_resource_management(&mut db, request)
        }
        .map(|_| ()),
        Err(CoreError::Unauthorized)
    );
    // Authenticated grants gain `models.unload` once.
    let mut expected = crate::credentials::EXECUTION_GRANTS
        .map(str::to_owned)
        .to_vec();
    expected.push("models.unload".into());
    assert_eq!(context(&mut db, &client, 1).granted_operations, expected);
    // The original ExecutionV1 receipt replays its exact grants.
    let id = read_identity(&db).unwrap();
    let replay = enroll(
        &mut db,
        VerifiedEnrollment {
            owner: current_owner_identity().unwrap(),
            installation_id: id.installation_id,
            instance_id: id.instance_id,
            enrollment_id: dissect3d_api::EnrollmentId::parse(format!("enr_{}", "1".repeat(32)))
                .unwrap(),
            client_id: client,
            token_digest: TokenDigest::new([1; 32]),
            grant_policy: GrantPolicy::ExecutionV1,
        },
    )
    .unwrap();
    assert!(replay.replayed);
    assert_eq!(
        replay.granted_operations,
        crate::credentials::EXECUTION_GRANTS.map(str::to_owned)
    );
    // A legacy client gains exactly `models.unload` on its own grants.
    let legacy = manager(&mut db, "cli_66666666666666666666666666666666", 6);
    let mut legacy_expected = crate::credentials::INITIAL_GRANTS
        .map(str::to_owned)
        .to_vec();
    legacy_expected.push("models.unload".into());
    assert_eq!(legacy.granted_operations, legacy_expected);
}

#[test]
fn unload_operations_are_durable_idempotent_and_creator_private() {
    let mut db = database();
    let owner = manager(&mut db, CLIENT, 1);
    let target = model("test.mesh-copy", "test.mesh-copy@fixture-r2");
    let created = match create(
        &mut db,
        &owner,
        &key("u1"),
        &target,
        OperationState::Queued,
        UnloadPhase::Accepted,
        false,
    )
    .unwrap()
    {
        UnloadCreateOutcome::Created(record) => record,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        (created.state, created.phase, &created.target),
        (OperationState::Queued, UnloadPhase::Accepted, &target)
    );
    // An alias of the same model replays the original row.
    let alias = model("test.mesh-copy", "test.mesh-copy");
    let replayed = create(
        &mut db,
        &owner,
        &key("u1"),
        &alias,
        OperationState::Queued,
        UnloadPhase::Accepted,
        false,
    )
    .unwrap();
    assert_eq!(replayed, UnloadCreateOutcome::Replayed(created.clone()));
    // A changed target under the same key conflicts.
    assert_eq!(
        create(
            &mut db,
            &owner,
            &key("u1"),
            &UnloadTargetRecord::AllLoaded,
            OperationState::Queued,
            UnloadPhase::Accepted,
            false,
        ),
        Err(CoreError::Conflict)
    );
    // Lifecycle: terminal outcomes are immutable.
    let id = created.operation_id.clone();
    transition(
        &mut db,
        &id,
        OperationState::Running,
        UnloadPhase::Unloading,
        None,
    )
    .unwrap();
    transition(
        &mut db,
        &id,
        OperationState::Succeeded,
        UnloadPhase::UnloadCommitted,
        None,
    )
    .unwrap();
    assert_eq!(
        transition(
            &mut db,
            &id,
            OperationState::Failed,
            UnloadPhase::Failed,
            None
        ),
        Err(CoreError::Conflict)
    );
    let shown = show(&db, &owner, &id).unwrap();
    assert_eq!(
        (shown.state, shown.phase),
        (OperationState::Succeeded, UnloadPhase::UnloadCommitted)
    );
    // Another client sees nothing, even with its own unload grant.
    let other = manager(&mut db, OTHER, 2);
    assert_eq!(show(&db, &other, &id), Err(CoreError::NotFound));
    // Without the grant, nothing is created.
    let plain = enrolled(
        &mut db,
        "cli_77777777777777777777777777777777",
        7,
        GrantPolicy::CoreV1,
    );
    let plain = context(&mut db, &plain, 7);
    assert_eq!(
        create(
            &mut db,
            &plain,
            &key("u2"),
            &UnloadTargetRecord::AllLoaded,
            OperationState::Queued,
            UnloadPhase::Accepted,
            false,
        ),
        Err(CoreError::Unauthorized)
    );
    // `engine.shutdown`'s reader never serves an unload row.
    assert_eq!(
        super::super::shutdown::show_operation(&db, owner, id).map(|_| ()),
        Err(CoreError::NotFound)
    );
}

#[test]
fn restart_interrupts_unload_operations_left_running() {
    let mut db = database();
    let owner = manager(&mut db, CLIENT, 1);
    let UnloadCreateOutcome::Created(record) = create(
        &mut db,
        &owner,
        &key("u1"),
        &UnloadTargetRecord::AllLoaded,
        OperationState::Running,
        UnloadPhase::Unloading,
        false,
    )
    .unwrap() else {
        panic!("created");
    };
    // A new actor session interrupts accepted work from the previous one.
    initialize_schema(&mut db).unwrap();
    let shown = show(&db, &owner, &record.operation_id).unwrap();
    assert_eq!(
        (shown.state, shown.phase),
        (OperationState::Interrupted, UnloadPhase::Interrupted)
    );
}

/// A committed `engine.shutdown` row for `context`'s client.
fn shutdown_row(db: &Connection, context: &AuthContext) -> OperationId {
    let instance = read_identity(db).unwrap().instance_id;
    db.execute(
        "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
         fingerprint,state,phase,created_at_ms,updated_at_ms)
         VALUES('op_88888888888888888888888888888888',?1,'s1','engine.shutdown',?2,
         zeroblob(32),'succeeded','shutdown_committed',5,6)",
        rusqlite::params![context.client_id.as_str(), instance.as_str()],
    )
    .unwrap();
    OperationId::parse("op_88888888888888888888888888888888".to_owned()).unwrap()
}

#[test]
fn show_maintenance_dispatches_by_kind_and_hides_other_clients_operations() {
    let mut db = database();
    let owner = manager(&mut db, CLIENT, 1);
    let UnloadCreateOutcome::Created(unload) = create(
        &mut db,
        &owner,
        &key("u1"),
        &model("test.mesh-copy", "test.mesh-copy"),
        OperationState::Succeeded,
        UnloadPhase::AlreadyUnloaded,
        false,
    )
    .unwrap() else {
        panic!("created");
    };
    let Ok(StoredOperation::Unload(snapshot)) =
        show_maintenance(&db, owner.clone(), unload.operation_id.clone())
    else {
        panic!("unload snapshot");
    };
    assert_eq!(snapshot.kind, "models.unload");
    assert_eq!(snapshot.phase, "already_unloaded");
    assert_eq!(
        snapshot.target,
        dissect3d_api::MaintenanceOperationTarget::Model {
            selector: "test.mesh-copy".into()
        }
    );
    let shutdown = shutdown_row(&db, &owner);
    assert!(matches!(
        show_maintenance(&db, owner.clone(), shutdown.clone()),
        Ok(StoredOperation::Shutdown(snapshot)) if snapshot.kind == "engine.shutdown"
    ));
    let other = manager(&mut db, OTHER, 2);
    for id in [unload.operation_id, shutdown.clone()] {
        assert_eq!(
            show_maintenance(&db, other.clone(), id),
            Err(CoreError::NotFound)
        );
    }
    let missing = OperationId::parse("op_99999999999999999999999999999999".to_owned()).unwrap();
    assert_eq!(
        show_maintenance(&db, owner, missing),
        Err(CoreError::NotFound)
    );
    // A transition never touches a shutdown row.
    assert_eq!(
        transition(
            &mut db,
            &shutdown,
            OperationState::Failed,
            UnloadPhase::Failed,
            None
        ),
        Err(CoreError::NotFound)
    );
}

#[test]
fn revoked_credentials_unsafe_codes_stopping_and_the_row_cap_are_refused() {
    let mut db = database();
    let owner = manager(&mut db, CLIENT, 1);
    let attempt = |db: &mut Connection, key_value: &str, stopping: bool| {
        create(
            db,
            &owner,
            &key(key_value),
            &UnloadTargetRecord::AllLoaded,
            OperationState::Queued,
            UnloadPhase::Accepted,
            stopping,
        )
        .map(|_| ())
    };
    assert_eq!(attempt(&mut db, "u1", true), Err(CoreError::Busy));
    let UnloadCreateOutcome::Created(record) = create(
        &mut db,
        &owner,
        &key("u2"),
        &UnloadTargetRecord::AllLoaded,
        OperationState::Running,
        UnloadPhase::Reclaiming,
        false,
    )
    .unwrap() else {
        panic!("created");
    };
    // An accepted key still replays while stopping.
    assert_eq!(attempt(&mut db, "u2", true), Ok(()));
    assert_eq!(
        transition(
            &mut db,
            &record.operation_id,
            OperationState::Failed,
            UnloadPhase::Failed,
            Some("/home/someone/stderr text"),
        ),
        Err(CoreError::Conflict)
    );
    transition(
        &mut db,
        &record.operation_id,
        OperationState::Failed,
        UnloadPhase::Failed,
        Some("reclamation_timeout"),
    )
    .unwrap();
    assert_eq!(
        show(&db, &owner, &record.operation_id)
            .unwrap()
            .error_code
            .as_deref(),
        Some("reclamation_timeout")
    );
    // The bounded operation table refuses a new row at its cap.
    db.execute_batch("DROP TRIGGER IF EXISTS core_operations_cap;")
        .unwrap();
    let instance = read_identity(&db).unwrap().instance_id;
    db.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
         INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
         fingerprint,state,phase,created_at_ms,updated_at_ms)
         SELECT printf('op_%032x',i),?2,printf('cap%d',i),'engine.shutdown',?3,zeroblob(32),
         'succeeded','shutdown_committed',1,1 FROM n",
        rusqlite::params![
            MAX_CORE_OPERATION_ROWS,
            owner.client_id.as_str(),
            instance.as_str()
        ],
    )
    .unwrap();
    assert_eq!(attempt(&mut db, "u3", false), Err(CoreError::LimitReached));
    // A revoked credential creates and reads nothing.
    db.execute(
        "UPDATE credentials SET revoked_at_ms=1 WHERE client_id=?1",
        [owner.client_id.as_str()],
    )
    .unwrap();
    assert_eq!(attempt(&mut db, "u4", false), Err(CoreError::Unauthorized));
    assert_eq!(
        show(&db, &owner, &record.operation_id),
        Err(CoreError::Unauthorized)
    );
    // Existing and missing IDs answer alike, so none can be probed.
    let missing = OperationId::parse("op_99999999999999999999999999999999".to_owned()).unwrap();
    for id in [record.operation_id, missing] {
        assert_eq!(
            show_maintenance(&db, owner.clone(), id),
            Err(CoreError::Unauthorized)
        );
    }
}
