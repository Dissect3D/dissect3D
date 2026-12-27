//! Initialize a fresh Store or validate and upgrade an existing database before recovery.

use super::*;

pub(super) const BASELINE_STEP: &str = "baseline-v5";

fn protected_sqlite_open_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

#[expect(
    clippy::disallowed_methods,
    reason = "The single sanctioned SQLite open; every other connection goes through this store."
)]
pub(super) fn open_internal_database(path: &Path) -> Result<Connection, CoreError> {
    Connection::open_with_flags(path, protected_sqlite_open_flags())
        .map_err(|_| CoreError::StoreUnavailable)
}

const INIT_STAGING_NAME: &str = "metadata.sqlite3.init";
const INIT_STAGING_SIDECARS: [&str; 4] = [
    INIT_STAGING_NAME,
    "metadata.sqlite3.init-wal",
    "metadata.sqlite3.init-shm",
    "metadata.sqlite3.init-journal",
];
const MAX_FRESH_INIT_DB_BYTES: usize = 4 * 1024 * 1024;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub(super) fn open_with_plan(
    root: &OwnedRoot,
    policy: &CorePolicy,
    plan: &migrations::Plan,
) -> Result<Connection, CoreError> {
    open_database_inner(root, policy, plan, || Ok(()))
}

/// Open an already initialized Store without starting an engine session,
/// interrupting work, or applying migrations.
pub(super) fn open_for_maintenance(
    root: &OwnedRoot,
    policy: &CorePolicy,
    plan: &migrations::Plan,
) -> Result<Connection, CoreError> {
    match preflight::inspect(root, plan)? {
        preflight::PreflightStatus::Compatible => {}
        preflight::PreflightStatus::FreshMissing | preflight::PreflightStatus::FreshEmpty => {
            return Err(CoreError::NotFound);
        }
        preflight::PreflightStatus::Migratable { .. } => return Err(CoreError::StoreIncompatible),
    }
    let database = RelativePath::parse(DATABASE_NAME).map_err(CoreError::Platform)?;
    open_configured_connection(&root.path_for_native_vfs(&database), policy)
}

#[cfg(test)]
pub(super) fn open_database(
    root: &OwnedRoot,
    policy: &CorePolicy,
) -> Result<Connection, CoreError> {
    open_with_plan(root, policy, &migrations::Plan::default())
}

#[cfg(test)]
pub(super) fn open_database_with_init_hook(
    root: &OwnedRoot,
    policy: &CorePolicy,
    after_wal_before_commit: impl FnOnce() -> Result<(), CoreError>,
) -> Result<Connection, CoreError> {
    open_database_inner(
        root,
        policy,
        &migrations::Plan::default(),
        after_wal_before_commit,
    )
}

fn open_database_inner(
    root: &OwnedRoot,
    policy: &CorePolicy,
    plan: &migrations::Plan,
    after_wal_before_commit: impl FnOnce() -> Result<(), CoreError>,
) -> Result<Connection, CoreError> {
    use super::preflight::PreflightStatus;

    let status = preflight::inspect(root, plan)?;
    let database = RelativePath::parse(DATABASE_NAME).map_err(CoreError::Platform)?;
    if matches!(
        status,
        PreflightStatus::FreshMissing | PreflightStatus::FreshEmpty
    ) {
        if plan.target().version != SCHEMA_VERSION {
            return Err(CoreError::StoreIncompatible);
        }
        return initialize_fresh_database(root, policy, &database, after_wal_before_commit);
    }
    remove_init_staging(root)?;
    // The fixed path is inside the private root held under the authority lease.
    // SQLite's standard VFS also rejects a final-component symlink.
    let path = root.path_for_native_vfs(&database);
    let mut connection = open_configured_connection(&path, policy)?;
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(CoreError::StoreIncompatible);
    }
    if let PreflightStatus::Migratable { from } = status {
        plan.migrate(&mut connection, root, from)?;
    }
    initialize_for(&mut connection, plan.target(), || Ok(()))?;
    verify_pragmas(&connection)?;
    Ok(connection)
}

fn open_configured_connection(path: &Path, policy: &CorePolicy) -> Result<Connection, CoreError> {
    let connection = open_internal_database(path)?;
    connection
        .set_limit(
            limits::Limit::SQLITE_LIMIT_LENGTH,
            policy.maximum_value_bytes as i32,
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    connection
        .busy_timeout(std::time::Duration::from_millis(
            policy.busy_timeout_ms.into(),
        ))
        .map_err(|_| CoreError::StoreUnavailable)?;
    configure_connection(&connection)?;
    Ok(connection)
}

fn remove_init_staging(root: &OwnedRoot) -> Result<(), CoreError> {
    for name in INIT_STAGING_SIDECARS {
        let path = RelativePath::parse(name).map_err(CoreError::Platform)?;
        match root.remove_file(&path) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(CoreError::Platform(error)),
        }
    }
    Ok(())
}

fn verify_staged_header(bytes: &[u8]) -> Result<(), CoreError> {
    if bytes.len() < 100 || &bytes[..16] != SQLITE_MAGIC || bytes[18..20] != [2, 2] {
        return Err(CoreError::StoreUnavailable);
    }
    let version = i64::from(i32::from_be_bytes([
        bytes[60], bytes[61], bytes[62], bytes[63],
    ]));
    let app_id = i64::from(i32::from_be_bytes([
        bytes[68], bytes[69], bytes[70], bytes[71],
    ]));
    if app_id != APPLICATION_ID || version != SCHEMA_VERSION {
        return Err(CoreError::StoreUnavailable);
    }
    Ok(())
}

/// Stage, initialize, checkpoint, close, and verify a fresh database before
/// publishing it atomically into `metadata.sqlite3`.
///
/// An interruption after `PRAGMA journal_mode=WAL` and before the schema
/// markers commit leaves `metadata.sqlite3` absent or empty so restart
/// recovers cleanly, while preflight continues to refuse unidentified
/// non-empty `0/0` stores read-only.
fn initialize_fresh_database(
    root: &OwnedRoot,
    policy: &CorePolicy,
    database: &RelativePath,
    after_wal_before_commit: impl FnOnce() -> Result<(), CoreError>,
) -> Result<Connection, CoreError> {
    remove_init_staging(root)?;
    let staged = RelativePath::parse(INIT_STAGING_NAME).map_err(CoreError::Platform)?;
    root.write_atomic(&staged, &[])
        .map_err(CoreError::Platform)?;
    let staged_path = root.path_for_native_vfs(&staged);
    {
        let mut staged_conn = open_configured_connection(&staged_path, policy)?;
        let journal_mode: String = staged_conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(|_| CoreError::StoreUnavailable)?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(CoreError::StoreIncompatible);
        }
        after_wal_before_commit()?;
        initialize_schema(&mut staged_conn)?;
        verify_pragmas(&staged_conn)?;
        let (busy, _log, _checkpointed): (i64, i64, i64) = staged_conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|_| CoreError::StoreUnavailable)?;
        if busy != 0 {
            return Err(CoreError::StoreUnavailable);
        }
    }
    let bytes = root
        .read_file(&staged, MAX_FRESH_INIT_DB_BYTES)
        .map_err(CoreError::Platform)?;
    verify_staged_header(&bytes)?;
    // Commit the new-root default before publishing the database. A restart
    // can then never mistake an interrupted initialization for a legacy root.
    retention::initialize(root)?;
    root.write_atomic(database, &bytes)
        .map_err(CoreError::Platform)?;
    remove_init_staging(root)?;

    let path = root.path_for_native_vfs(database);
    let connection = open_configured_connection(&path, policy)?;
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(CoreError::StoreIncompatible);
    }
    let app_id: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    if app_id != APPLICATION_ID || version != SCHEMA_VERSION {
        return Err(CoreError::StoreIncompatible);
    }
    verify_pragmas(&connection)?;
    Ok(connection)
}

pub(super) fn configure_connection(connection: &Connection) -> Result<(), CoreError> {
    connection
        .execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA trusted_schema=OFF;
             PRAGMA synchronous=FULL;
             PRAGMA wal_autocheckpoint=256;
             PRAGMA journal_size_limit=4194304;",
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    #[cfg(target_os = "macos")]
    connection
        .execute_batch("PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;")
        .map_err(|_| CoreError::StoreUnavailable)?;
    verify_pragmas(connection)
}

pub(super) fn initialize_schema(connection: &mut Connection) -> Result<(), CoreError> {
    initialize_schema_with_hook(connection, || Ok(()))
}

pub(super) fn initialize_schema_with_hook(
    connection: &mut Connection,
    before_commit: impl FnOnce() -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    initialize_for(connection, &image::BASELINE, before_commit)
}

fn initialize_for(
    connection: &mut Connection,
    target: &image::SchemaDescriptor,
    before_commit: impl FnOnce() -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    let app_id: i64 = sql(connection.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
    let version: i64 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if app_id == APPLICATION_ID && version == target.version {
        let _key = read_installation_key(connection)?;
        // Reconcile prior active sessions under the exclusive lease in the
        // same transaction that creates the new session.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| CoreError::StoreUnavailable)?;
        image::validate_image(&transaction, target)?;
        super::stored_policy::validate(&transaction)?;
        // Retire development-only grants in the session transaction. They must
        // neither consume credential capacity nor reappear on downgrade.
        sql(transaction.execute(
            "DELETE FROM client_authorizations WHERE authorization_id GLOB 'jg_*'
             AND grant_policy GLOB 'job-access-v1:*'",
            [],
        ))?;
        transaction
            .execute(
                "UPDATE service_sessions SET termination='unclean', ended_at_ms=?1
                 WHERE termination='active'",
                [now_ms()?],
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        before_commit()?;
        transaction
            .execute(
                "UPDATE core_operations SET state='interrupted', updated_at_ms=?1,
                 phase='interrupted' WHERE state IN ('queued','running')
                 AND kind IN ('engine.shutdown','models.unload','results.delete','storage.inputs.delete')",
                [now_ms()?],
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        // The exclusive authority lease means no other Phase-2 owner can be
        // alive after reopening. A claim row that survived a crash must not
        // block recovery from finishing the durable `deleting` target.
        transaction
            .execute("DELETE FROM storage_delete_claims", [])
            .map_err(|_| CoreError::StoreUnavailable)?;
        super::preparation::interrupt_unfinished(&transaction)?;
        transaction
            .execute(
                "UPDATE internal_shutdowns SET state='interrupted', phase='interrupted', updated_at_ms=?1
                 WHERE state IN ('queued','running')",
                [now_ms()?],
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        execution::interrupt_active(&transaction)?;
        let instance = new_instance_id()?;
        transaction
            .execute(
                "INSERT INTO service_sessions(instance_id,started_at_ms,ended_at_ms,termination)
                 VALUES(?1,?2,NULL,'active')",
                rusqlite::params![instance.as_str(), now_ms()?],
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        transaction
            .commit()
            .map_err(|_| CoreError::StoreUnavailable)?;
        return Ok(());
    }
    if app_id != 0 || version != 0 {
        return Err(CoreError::StoreIncompatible);
    }
    let installation = new_installation_id()?;
    let instance = new_instance_id()?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    // Schema and its SQLite ownership/version markers commit together; a crash
    // cannot advertise a version whose tables were only partly created.
    create_layout(&transaction)?;
    sql(transaction.execute(
        "INSERT INTO schema_migrations(version,step_id) VALUES(?1,?2)",
        rusqlite::params![SCHEMA_VERSION, BASELINE_STEP],
    ))?;
    transaction
        .execute(
            "INSERT INTO engine_clock(singleton,last_observed_ms) VALUES(1,?1)",
            [now_ms()?],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    transaction
        .execute(
            "INSERT INTO engine_identity(singleton,installation_id,created_at_ms)
             VALUES(1,?1,?2)",
            rusqlite::params![installation.as_str(), now_ms()?],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    transaction
        .execute(
            "INSERT INTO service_sessions(instance_id,started_at_ms,termination)
             VALUES(?1,?2,'active')",
            rusqlite::params![instance.as_str(), now_ms()?],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    let mut hmac_key = [0u8; 32];
    getrandom::fill(&mut hmac_key).map_err(|_| CoreError::StoreUnavailable)?;
    let hmac_key = crate::domain::preparation::InstallationHmacKey::new(hmac_key);
    transaction
        .execute(
            "INSERT INTO installation_secrets(singleton,hmac_key) VALUES(1,?1)",
            [hmac_key.as_bytes()],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|_| CoreError::StoreUnavailable)?;
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|_| CoreError::StoreUnavailable)?;
    super::image::validate_image(&transaction, &super::image::BASELINE)?;
    before_commit()?;
    transaction
        .commit()
        .map_err(|_| CoreError::StoreUnavailable)?;
    Ok(())
}

/// Fresh initialization and preflight both derive the schema from this layout.
pub(super) fn create_layout(transaction: &Transaction<'_>) -> Result<(), CoreError> {
    transaction
        .execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                step_id TEXT NOT NULL UNIQUE
             );
             CREATE TABLE engine_identity (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                installation_id TEXT UNIQUE NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE installation_secrets (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                hmac_key BLOB NOT NULL CHECK(typeof(hmac_key)='blob' AND length(hmac_key)=32)
             );
             CREATE TABLE service_sessions (
                instance_id TEXT PRIMARY KEY,
                started_at_ms INTEGER NOT NULL,
                ended_at_ms INTEGER,
                termination TEXT NOT NULL CHECK(termination IN ('active','clean','unclean'))
             );
             CREATE TABLE credentials (
                client_id TEXT PRIMARY KEY,
                enrollment_id TEXT UNIQUE NOT NULL,
                secret_digest BLOB NOT NULL CHECK(length(secret_digest)=32),
                client_kind TEXT NOT NULL,
                grant_policy TEXT NOT NULL DEFAULT 'core-v1',
                created_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER
             );
             CREATE TABLE credential_grants (
                client_id TEXT NOT NULL REFERENCES credentials(client_id),
                operation TEXT NOT NULL,
                PRIMARY KEY(client_id,operation)
             );
             CREATE TABLE core_operations (
                operation_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES credentials(client_id),
                idempotency_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                instance_id TEXT NOT NULL REFERENCES service_sessions(instance_id),
                fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
                state TEXT NOT NULL CHECK(state IN ('queued','running','succeeded','failed','interrupted')),
                phase TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                error_code TEXT,
                target_json TEXT CHECK(target_json IS NULL OR length(target_json)<=4096),
                UNIQUE(client_id,kind,idempotency_key)
             );
             CREATE TABLE internal_shutdowns (
                operation_id TEXT PRIMARY KEY,
                instance_id TEXT NOT NULL UNIQUE REFERENCES service_sessions(instance_id),
                state TEXT NOT NULL CHECK(state IN ('queued','running','succeeded','failed','interrupted')),
                phase TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE input_upload_reservations (
                reservation_id TEXT PRIMARY KEY,
                input_id TEXT NOT NULL UNIQUE,
                client_id TEXT NOT NULL REFERENCES credentials(client_id),
                declared_length INTEGER NOT NULL CHECK(typeof(declared_length)='integer' AND declared_length>0),
                media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 1 AND 128),
                created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX input_upload_reservations_owner
                ON input_upload_reservations(client_id,created_at_ms);
             CREATE TABLE captured_inputs (
                input_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES credentials(client_id),
                media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 1 AND 128),
                byte_length INTEGER NOT NULL CHECK(typeof(byte_length)='integer' AND byte_length>0),
                sha256 BLOB NOT NULL CHECK(length(sha256)=32),
                completed_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>completed_at_ms),
                cleanup_state TEXT NOT NULL DEFAULT 'complete'
                    CHECK(cleanup_state IN ('complete','deleting','deleted')),
                deleted_at_ms INTEGER,
                deleting_operation_id TEXT REFERENCES core_operations(operation_id)
             );
             CREATE INDEX captured_inputs_owner_expiry
                ON captured_inputs(client_id,expires_at_ms);
             CREATE INDEX captured_inputs_pending_delete ON captured_inputs(input_id)
                WHERE cleanup_state='deleting' AND deleting_operation_id IS NOT NULL;
             CREATE TABLE storage_delete_claims (
                target_kind TEXT NOT NULL,
                target_id TEXT NOT NULL,
                claim_token TEXT NOT NULL,
                claimed_at_ms INTEGER NOT NULL CHECK(claimed_at_ms>=0),
                PRIMARY KEY (target_kind, target_id)
             );
             CREATE TABLE engine_clock (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                last_observed_ms INTEGER NOT NULL CHECK(last_observed_ms>=0)
             );
             ",
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    add_job_tables(transaction)?;
    add_execution_tables(transaction)?;
    add_result_tables(transaction)?;
    super::preparation::add_tables(transaction)?;
    super::allocations::add_allocation_tables(transaction)?;
    Ok(())
}

pub(super) fn read_installation_key(
    connection: &Connection,
) -> Result<crate::domain::preparation::InstallationHmacKey, CoreError> {
    let bytes: [u8; 32] = connection
        .query_row(
            "SELECT hmac_key FROM installation_secrets WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| CoreError::StoreIncompatible)?;
    Ok(crate::domain::preparation::InstallationHmacKey::new(bytes))
}

pub(super) fn verify_pragmas(connection: &Connection) -> Result<(), CoreError> {
    let foreign_keys: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    let trusted_schema: i64 = connection
        .query_row("PRAGMA trusted_schema", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    let wal_autocheckpoint: i64 = connection
        .query_row("PRAGMA wal_autocheckpoint", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    let journal_size_limit: i64 = connection
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    #[cfg(target_os = "macos")]
    let mac_fullsync = {
        let fullfsync: i64 = connection
            .query_row("PRAGMA fullfsync", [], |row| row.get(0))
            .map_err(|_| CoreError::StoreUnavailable)?;
        let checkpoint_fullfsync: i64 = connection
            .query_row("PRAGMA checkpoint_fullfsync", [], |row| row.get(0))
            .map_err(|_| CoreError::StoreUnavailable)?;
        fullfsync == 1 && checkpoint_fullfsync == 1
    };
    #[cfg(not(target_os = "macos"))]
    let mac_fullsync = true;
    if foreign_keys == 1
        && trusted_schema == 0
        && synchronous == 2
        && wal_autocheckpoint == 256
        && journal_size_limit == 4_194_304
        && mac_fullsync
    {
        Ok(())
    } else {
        Err(CoreError::StoreIncompatible)
    }
}

pub(super) fn add_job_tables(transaction: &Transaction<'_>) -> Result<(), CoreError> {
    transaction.execute_batch(
        "CREATE TABLE jobs (
            job_id TEXT PRIMARY KEY,
            client_id TEXT NOT NULL REFERENCES credentials(client_id),
            acceptance_sequence INTEGER NOT NULL UNIQUE CHECK(acceptance_sequence>0),
            created_at_ms INTEGER NOT NULL,
            resolved_json TEXT NOT NULL,
            storage_status TEXT NOT NULL CHECK(storage_status IN ('verified','storage_integrity_fault'))
         );
         CREATE INDEX jobs_creator_sequence ON jobs(client_id,acceptance_sequence);
         CREATE TABLE submission_bindings (
            client_id TEXT NOT NULL REFERENCES credentials(client_id),
            operation TEXT NOT NULL CHECK(operation='jobs.submit'),
            idempotency_key TEXT NOT NULL,
            job_id TEXT NOT NULL REFERENCES jobs(job_id),
            canonicalization_version INTEGER NOT NULL CHECK(typeof(canonicalization_version)='integer' AND canonicalization_version>0),
            fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
            original_inputs_json TEXT NOT NULL,
            PRIMARY KEY(client_id,operation,idempotency_key)
         );
         CREATE TABLE job_inputs (
            job_id TEXT NOT NULL REFERENCES jobs(job_id),
            input_id TEXT NOT NULL REFERENCES captured_inputs(input_id),
            PRIMARY KEY(job_id,input_id)
         );
         CREATE INDEX job_inputs_by_input ON job_inputs(input_id);
         CREATE TABLE job_acceptance_events (
            job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
            acceptance_sequence INTEGER NOT NULL UNIQUE,
            snapshot_revision INTEGER NOT NULL CHECK(snapshot_revision=1)
         );
         CREATE TABLE job_sequence (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            value INTEGER NOT NULL CHECK(value>=0)
         );
         INSERT INTO job_sequence(singleton,value) VALUES(1,0);"
    ).map_err(|_| CoreError::StoreUnavailable)
}

pub(super) fn read_installation_id(connection: &Connection) -> Result<InstallationId, CoreError> {
    let installation: String = connection
        .query_row(
            "SELECT installation_id FROM engine_identity WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?
        .ok_or(CoreError::InvalidStore)?;
    InstallationId::parse(installation).map_err(|_| CoreError::InvalidStore)
}

pub(super) fn read_identity(connection: &Connection) -> Result<StoreIdentity, CoreError> {
    let instance: String = connection
        .query_row(
            "SELECT instance_id FROM service_sessions WHERE termination='active' ORDER BY started_at_ms DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?
        .ok_or(CoreError::InvalidStore)?;
    Ok(StoreIdentity {
        installation_id: read_installation_id(connection)?,
        instance_id: InstanceId::parse(instance).map_err(|_| CoreError::InvalidStore)?,
    })
}
