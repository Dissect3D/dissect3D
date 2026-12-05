//! Durable accelerator allocations and unload membership (FEAT-07b T-03,
//! CR-SM-03, v11).
//!
//! An allocation is one grant of one device: job-bound (it shares its
//! attempt's session, grant and launch identity) or a standalone idle grant
//! with its own launch binding. A new discrete grant is keyed by the private
//! physical identity, never by the obsolete enumeration ordinal; a unified
//! grant keeps the existing `mps:N` slot. Holds that an upgraded v10 store
//! carried are `legacy` rows: their ordinal cannot prove which GPU they hold,
//! so while one is unresolved no new evidence-backed CUDA grant is made.
//!
//! Only test and `test-support` builds create or migrate to v11 while the
//! C-01 retained-data gate is open (`SCHEMA_VERSION`). In a v10 build none of
//! these tables exist and every entry point refuses before SQL.
use super::cleanup::{AttemptRef, CleanupEvidence};
use super::launch_identity::{CleanupBasis, encode};
use super::*;
use crate::domain::resources::{
    DeviceSample, PhysicalDeviceId, SampledMemory, effective_free_bytes, memory_has_reclaimed,
};
use dissect3d_api::MemoryModel;

/// The retained pre-upgrade copy of a v11 migration (CR-SM-03).
pub(super) const V11_BACKUP: &str = "recovery/metadata-v11-upgrade.sqlite3";
/// SQLite writes the online backup here first.
const V11_BACKUP_STAGED: &str = "recovery/metadata-v11-upgrade.staged.sqlite3";
/// The verified bytes are copied here, then published without replacement.
const V11_BACKUP_PUBLISHING: &str = "recovery/metadata-v11-upgrade.publishing";
/// Concurrently held standalone idle grants per isolated host (S-07, S-09).
pub(crate) const MAX_STANDALONE_ALLOCATIONS: i64 = 2;
/// Allocations bound to one unload receipt.
pub(crate) const MAX_UNLOAD_MEMBERS: usize = 2;
/// Most rows one recovery read returns.
pub(crate) const RECOVERY_PAGE: usize = 32;
const fn v11() -> bool {
    SCHEMA_VERSION >= 11
}

/// Additive v11 DDL, shared by fresh initialization and the v10 upgrade.
/// Upgraded v10 holds on `cuda:N` become unresolved `legacy` rows; their
/// reservation rows stay as they are.
pub(super) fn migrate_v10_to_v11(tx: &Transaction<'_>) -> Result<(), CoreError> {
    sql(tx.execute_batch(
        "CREATE TABLE accelerator_allocations (
            allocation_id TEXT PRIMARY KEY
                CHECK(length(allocation_id)=36 AND substr(allocation_id,1,4)='alc_'),
            origin TEXT NOT NULL CHECK(origin IN ('job','standalone','legacy')),
            attempt_id TEXT REFERENCES job_attempts(attempt_id),
            model_id TEXT CHECK(model_id IS NULL OR length(model_id) BETWEEN 1 AND 128),
            profile_ref TEXT CHECK(profile_ref IS NULL OR length(profile_ref) BETWEEN 1 AND 512),
            device_id TEXT NOT NULL CHECK(length(device_id) BETWEEN 1 AND 16),
            device_key TEXT NOT NULL CHECK(length(device_key) BETWEEN 1 AND 64),
            memory_model TEXT NOT NULL CHECK(memory_model IN ('discrete_vram','unified_memory')),
            baseline_total_bytes INTEGER CHECK(baseline_total_bytes IS NULL OR baseline_total_bytes>0),
            baseline_free_bytes INTEGER CHECK(baseline_free_bytes IS NULL
                OR baseline_free_bytes BETWEEN 0 AND baseline_total_bytes),
            tracked_bytes INTEGER CHECK(tracked_bytes IS NULL OR tracked_bytes>=0),
            launch_nonce TEXT CHECK(launch_nonce IS NULL OR length(launch_nonce)=32),
            launch_identity_json TEXT
                CHECK(launch_identity_json IS NULL OR length(launch_identity_json)<=1024),
            occupied_total_bytes INTEGER,
            occupied_free_bytes INTEGER,
            reclaimed_free_bytes INTEGER CHECK(reclaimed_free_bytes IS NULL OR reclaimed_free_bytes>=0),
            state TEXT NOT NULL CHECK(state IN ('held','fault','released')),
            reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 128),
            disposition TEXT CHECK(disposition IS NULL
                OR disposition IN ('reclaimed','never_launched','native_confirmed')),
            created_at_ms INTEGER NOT NULL,
            CHECK((origin='standalone')=(attempt_id IS NULL)),
            CHECK((origin='standalone')=(launch_nonce IS NOT NULL)),
            CHECK(origin='standalone' OR launch_identity_json IS NULL),
            CHECK((origin='standalone')=(profile_ref IS NOT NULL)),
            CHECK((origin='legacy')=(model_id IS NULL)),
            CHECK((state='released')=(disposition IS NOT NULL)),
            CHECK(state<>'fault' OR reason IS NOT NULL),
            CHECK(memory_model='unified_memory' OR origin='legacy'
                OR (baseline_total_bytes IS NOT NULL AND baseline_free_bytes IS NOT NULL
                    AND substr(device_key,1,9)='physical:')),
            CHECK(memory_model='discrete_vram' OR (baseline_total_bytes IS NULL
                AND baseline_free_bytes IS NULL AND device_key=device_id)),
            CHECK((occupied_total_bytes IS NULL)=(occupied_free_bytes IS NULL)),
            CHECK(occupied_total_bytes IS NULL OR
                (occupied_total_bytes>0 AND occupied_free_bytes BETWEEN 0 AND occupied_total_bytes))
         );
         CREATE UNIQUE INDEX accelerator_allocations_held
            ON accelerator_allocations(device_key) WHERE state<>'released';
         CREATE UNIQUE INDEX accelerator_allocations_job
            ON accelerator_allocations(attempt_id) WHERE origin='job';
         CREATE INDEX accelerator_allocations_attempt ON accelerator_allocations(attempt_id);
         CREATE TABLE unload_operation_allocations (
            operation_id TEXT NOT NULL REFERENCES core_operations(operation_id),
            allocation_id TEXT NOT NULL REFERENCES accelerator_allocations(allocation_id),
            PRIMARY KEY(operation_id,allocation_id)
         );
         CREATE INDEX unload_operation_allocations_member
            ON unload_operation_allocations(allocation_id);",
    ))?;
    // Every unreleased v10 hold on a CUDA ordinal: preserved, fail closed.
    let holds: Vec<(String, String)> = {
        let mut statement = sql(tx.prepare(
            "SELECT attempt_id,resource_id FROM resource_reservations
             WHERE released=0 AND resource_id LIKE 'cuda:%' ORDER BY attempt_id,resource_id",
        ))?;
        let rows = sql(statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    let now = now_ms()?;
    for (attempt, resource) in holds {
        // A v10 ordinal is at most `cuda:` plus three digits; anything longer
        // is not a device this engine reserved, so the upgrade fails closed.
        if resource.len() > 16 {
            return Err(CoreError::InvalidStore);
        }
        sql(tx.execute(
            "INSERT INTO accelerator_allocations(allocation_id,origin,attempt_id,device_id,
                device_key,memory_model,state,created_at_ms)
             VALUES(?1,'legacy',?2,?3,'legacy:'||?3,'discrete_vram','held',?4)",
            rusqlite::params![random_id("alc_")?, attempt, resource, now],
        ))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backup-first upgrade (CR-SM-03).

/// Retain a verified, self-contained copy of the effective committed source
/// at [`V11_BACKUP`] before the migration transaction. An existing backup is
/// reused only if it is equivalent to this source; otherwise it is preserved
/// and the upgrade refuses. The durability barriers are repeated either way.
pub(super) fn retain_v11_backup(
    connection: &Connection,
    root: &OwnedRoot,
) -> Result<(), CoreError> {
    let final_path = relative(V11_BACKUP)?;
    let source = logical_digest(connection)?;
    match root.file_metadata(&final_path) {
        Ok(_) => return reuse_backup(root, &final_path, &source),
        Err(PlatformError::NotFound) => {}
        Err(error) => return Err(CoreError::Platform(error)),
    }
    let bytes = staged_backup(connection, root, &source)?;
    let publishing = relative(V11_BACKUP_PUBLISHING)?;
    remove_leftover(root, &publishing)?;
    let mut writer = root.begin_input(&publishing).map_err(CoreError::Platform)?;
    // The writer accepts at most 64 KiB per chunk.
    for chunk in bytes.chunks(1 << 16) {
        writer.write_chunk(chunk).map_err(CoreError::Platform)?;
    }
    match writer.finish(&final_path) {
        Ok(_) => Ok(()),
        // A name that appeared meanwhile, or an ambiguous publication: verify
        // it as an existing backup, never replace it.
        Err(error) => match root.file_metadata(&final_path) {
            Ok(_) => reuse_backup(root, &final_path, &source),
            Err(_) => Err(CoreError::Platform(error)),
        },
    }
}

/// Stage an online backup, verify it, and return its bytes.
fn staged_backup(
    connection: &Connection,
    root: &OwnedRoot,
    source: &[u8; 32],
) -> Result<Vec<u8>, CoreError> {
    let page_count: i64 = sql(connection.query_row("PRAGMA page_count", [], |r| r.get(0)))?;
    let page_size: i64 = sql(connection.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
    if page_count < 0
        || page_size < 0
        || page_count.saturating_mul(page_size) > RECOVERY_BACKUP_LIMIT_BYTES
    {
        return Err(CoreError::StoreIncompatible);
    }
    let size = page_count.saturating_mul(page_size) as u64;
    // Room for the staged copy and its published copy.
    let available = root.available_space_bytes().map_err(CoreError::Platform)?;
    require_recovery_backup_space(available, size.saturating_mul(2))?;
    let staged = relative(V11_BACKUP_STAGED)?;
    // A stale journal beside the staged name would replay into the new copy.
    for suffix in ["", "-journal", "-wal", "-shm"] {
        remove_leftover(root, &relative(&format!("{V11_BACKUP_STAGED}{suffix}"))?)?;
    }
    root.write_atomic(&staged, &[])
        .map_err(CoreError::Platform)?;
    let result = (|| {
        let mut copy = open_internal_database(&root.path_for_native_vfs(&staged))?;
        configure_connection(&copy)?;
        {
            let backup = sql(rusqlite::backup::Backup::new(connection, &mut copy))?;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match sql(backup.step(64))? {
                    rusqlite::backup::StepResult::Done => break,
                    rusqlite::backup::StepResult::More => {}
                    rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked => {
                        if Instant::now() >= deadline {
                            return Err(CoreError::Busy);
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => return Err(CoreError::StoreUnavailable),
                }
            }
        }
        sql(copy.execute_batch("PRAGMA journal_mode=DELETE;"))?;
        verify_copy(&copy, source)?;
        copy.close().map_err(|_| CoreError::StoreUnavailable)?;
        root.read_file(&staged, RECOVERY_BACKUP_LIMIT_BYTES as usize)
            .map_err(CoreError::Platform)
    })();
    // The staged copy is never a retained backup.
    let _ = root.remove_file(&staged);
    result
}

/// Reuse an existing backup only if it is a safe, self-contained copy of
/// the same effective committed source; then repeat its barriers.
fn reuse_backup(root: &OwnedRoot, path: &RelativePath, source: &[u8; 32]) -> Result<(), CoreError> {
    // A rollback journal or WAL beside it would make it not self-contained.
    for suffix in ["-wal", "-journal", "-shm"] {
        let side = relative(&format!("{}{suffix}", path.as_str()))?;
        match root.file_metadata(&side) {
            Err(PlatformError::NotFound) => {}
            _ => return Err(CoreError::StoreIncompatible),
        }
    }
    let length = root
        .file_metadata(path)
        .map_err(CoreError::Platform)?
        .length;
    if length == 0 || length > RECOVERY_BACKUP_LIMIT_BYTES as u64 {
        return Err(CoreError::StoreIncompatible);
    }
    let copy = open_read_only_image(&root.path_for_native_vfs(path))?;
    let mode: String = sql(copy.query_row("PRAGMA journal_mode", [], |r| r.get(0)))
        .map_err(|_| CoreError::StoreIncompatible)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(CoreError::StoreIncompatible);
    }
    verify_copy(&copy, source).map_err(|_| CoreError::StoreIncompatible)?;
    copy.close().map_err(|_| CoreError::StoreUnavailable)?;
    root.sync_published(path).map_err(CoreError::Platform)?;
    // An intermediate left by the ambiguous attempt is never a backup.
    remove_leftover(root, &relative(V11_BACKUP_PUBLISHING)?)
}

/// The copy is intact and logically equal to the source: identity, format
/// markers, schema and every row.
fn verify_copy(copy: &Connection, source: &[u8; 32]) -> Result<(), CoreError> {
    let integrity: String = sql(copy.query_row("PRAGMA integrity_check", [], |r| r.get(0)))?;
    if integrity != "ok" || logical_digest(copy)? != *source {
        return Err(CoreError::InvalidStore);
    }
    Ok(())
}

/// SHA-256 over the format markers, every schema entry and every row in
/// rowid order. The upgrade source and its copy must agree exactly.
pub(super) fn logical_digest(connection: &Connection) -> Result<[u8; 32], CoreError> {
    let mut hasher = Sha256::new();
    let mut absorb = |value: rusqlite::types::ValueRef<'_>| {
        use rusqlite::types::ValueRef::*;
        let (tag, bytes): (u8, Vec<u8>) = match value {
            Null => (0, Vec::new()),
            Integer(v) => (1, v.to_be_bytes().to_vec()),
            Real(v) => (2, v.to_bits().to_be_bytes().to_vec()),
            Text(v) => (3, v.to_vec()),
            Blob(v) => (4, v.to_vec()),
        };
        hasher.update([tag]);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    };
    for pragma in ["application_id", "user_version"] {
        let value: i64 = sql(connection.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get(0)))?;
        absorb(rusqlite::types::ValueRef::Integer(value));
    }
    let mut schema = sql(connection.prepare(
        "SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema ORDER BY type,name",
    ))?;
    let entries: Vec<(String, String, String, String)> = {
        let rows = sql(schema.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    for (kind, name, table, ddl) in &entries {
        for text in [kind, name, table, ddl] {
            absorb(rusqlite::types::ValueRef::Text(text.as_bytes()));
        }
    }
    for (kind, name, _, _) in &entries {
        if kind != "table" || name.starts_with("sqlite_") {
            continue;
        }
        let quoted = name.replace('"', "\"\"");
        let mut rows =
            sql(connection.prepare(&format!("SELECT * FROM \"{quoted}\" ORDER BY rowid")))?;
        let width = rows.column_count();
        let mut cursor = sql(rows.query([]))?;
        while let Some(row) = sql(cursor.next())? {
            for index in 0..width {
                absorb(sql(row.get_ref(index))?);
            }
        }
    }
    Ok(hasher.finalize().into())
}

fn relative(path: &str) -> Result<RelativePath, CoreError> {
    RelativePath::parse(path).map_err(CoreError::Platform)
}

/// Remove an engine-owned intermediate left by an interrupted attempt.
fn remove_leftover(root: &OwnedRoot, path: &RelativePath) -> Result<(), CoreError> {
    match root.remove_durable(path) {
        Ok(()) | Err(PlatformError::NotFound) => Ok(()),
        Err(error) => Err(CoreError::Platform(error)),
    }
}

// ---------------------------------------------------------------------------
// Typed records.

/// A Store-assigned, never reused allocation identity (`alc_` + 32 hex).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AllocationId(String);
impl AllocationId {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let hex = value.strip_prefix("alc_")?;
        (hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(value.to_owned()))
    }
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
    /// The owned per-allocation directory, under the engine root, that a
    /// standalone macOS guardian verdict lives in.
    pub(crate) fn locator(&self) -> Result<RelativePath, CoreError> {
        relative(&format!("allocations/{}", self.0))
    }
}

/// Fresh evidence for one device of a job dispatch (CR-RM-01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchEvidence {
    /// The canonical model the job loads.
    pub(crate) model_id: String,
    /// A sample taken by this dispatch, for one of its requested devices.
    pub(crate) sample: DeviceSample,
    pub(crate) deadline: Instant,
    pub(crate) required_bytes: Option<u64>,
    pub(crate) tracked_on_device: u64,
}

/// What a dispatch or idle preparation granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocationGrant {
    pub(crate) allocation_id: AllocationId,
    pub(crate) device_id: String,
    pub(crate) memory_model: MemoryModel,
    /// `(total, free)` bytes for a discrete grant.
    pub(crate) baseline: Option<(u64, u64)>,
    pub(crate) physical_id: Option<PhysicalDeviceId>,
    pub(crate) tracked_bytes: Option<u64>,
}

/// A standalone idle grant to prepare.
#[derive(Clone, Debug)]
pub(crate) struct NewIdleAllocation {
    pub(crate) model_id: String,
    /// The exact profile, so discovery can rebuild its loaded status.
    pub(crate) profile_ref: String,
    pub(crate) sample: DeviceSample,
    /// Known reserved bytes for the controlled device, if supplied.
    pub(crate) tracked_bytes: Option<u64>,
}

/// A prepared standalone grant and the nonce its launch must carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdleGrant {
    pub(crate) grant: AllocationGrant,
    pub(crate) launch_nonce: [u8; 16],
}

/// How a standalone idle grant ends.
#[derive(Debug)]
pub(crate) enum IdleRelease {
    /// Native whole-tree evidence for the recorded launch identity.
    Confirmed(CleanupEvidence),
    /// No process was created: no launch identity may be recorded.
    NeverLaunched,
    /// Termination or reclamation uncertain: the hold stays (safe code).
    Fault(String),
}

/// One unresolved allocation, as restart reconciliation reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocationRecovery {
    pub(crate) allocation_id: AllocationId,
    pub(crate) origin: &'static str,
    pub(crate) attempt_id: Option<String>,
    pub(crate) device_id: String,
    pub(crate) memory_model: MemoryModel,
    pub(crate) state: &'static str,
    pub(crate) launch_nonce: Option<[u8; 16]>,
    pub(crate) launch_identity: Option<dissect3d_platform::WorkerIdentity>,
    /// A sealed occupied anchor exists (T-05 may reuse it after restart).
    pub(crate) anchored: bool,
    pub(crate) locator: RelativePath,
    /// The grant as recovery re-probes it; `None` for a legacy ordinal hold,
    /// which no memory evidence can map to a GPU.
    pub(crate) grant: Option<AllocationGrant>,
    /// Free bytes of the sealed occupied anchor.
    pub(crate) occupied_free: Option<u64>,
    /// The recorded fault reason, if any.
    pub(crate) reason: Option<String>,
    pub(crate) profile_ref: Option<String>,
}

/// Rebuild a stored grant; a malformed row is a corrupt store.
fn stored_grant(
    id: &str,
    device_id: String,
    key: &str,
    model: &str,
    baseline: (Option<i64>, Option<i64>),
    tracked: Option<i64>,
) -> Result<AllocationGrant, CoreError> {
    let unsigned = |value: Option<i64>| -> Result<Option<u64>, CoreError> {
        value
            .map(|v| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
            .transpose()
    };
    let (memory_model, physical_id, baseline) = match model {
        "discrete_vram" => {
            let physical = key
                .strip_prefix("physical:")
                .and_then(PhysicalDeviceId::parse)
                .ok_or(CoreError::InvalidStore)?;
            let baseline = unsigned(baseline.0)?
                .zip(unsigned(baseline.1)?)
                .ok_or(CoreError::InvalidStore)?;
            (MemoryModel::DiscreteVram, Some(physical), Some(baseline))
        }
        "unified_memory" => (MemoryModel::UnifiedMemory, None, None),
        _ => return Err(CoreError::InvalidStore),
    };
    Ok(AllocationGrant {
        allocation_id: AllocationId::parse(id).ok_or(CoreError::InvalidStore)?,
        device_id,
        memory_model,
        baseline,
        physical_id,
        tracked_bytes: unsigned(tracked)?,
    })
}

fn model_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && value.bytes().all(|b| b.is_ascii_graphic())
}

/// The device's private key and validated memory values.
struct Keyed {
    physical_id: Option<PhysicalDeviceId>,
    tracked_bytes: Option<u64>,
    device_id: String,
    key: String,
    memory_model: MemoryModel,
    baseline: Option<(u64, u64)>,
}
fn keyed(sample: &DeviceSample) -> Result<Keyed, CoreError> {
    let ordinal = |kind: &str| {
        sample
            .device_id
            .strip_prefix(kind)
            .is_some_and(|i| !i.is_empty() && i.len() <= 3 && i.bytes().all(|b| b.is_ascii_digit()))
    };
    match &sample.memory {
        SampledMemory::Discrete {
            physical_id,
            total_bytes,
            free_bytes,
        } if ordinal("cuda:") && *total_bytes > 0 && free_bytes <= total_bytes => {
            i64::try_from(*total_bytes).map_err(|_| CoreError::Conflict)?;
            Ok(Keyed {
                physical_id: Some(physical_id.clone()),
                tracked_bytes: None,
                device_id: sample.device_id.clone(),
                key: format!("physical:{}", physical_id.as_str()),
                memory_model: sample.memory.memory_model(),
                baseline: Some((*total_bytes, *free_bytes)),
            })
        }
        SampledMemory::Unified if ordinal("mps:") => Ok(Keyed {
            physical_id: None,
            tracked_bytes: None,
            device_id: sample.device_id.clone(),
            key: sample.device_id.clone(),
            memory_model: sample.memory.memory_model(),
            baseline: None,
        }),
        _ => Err(CoreError::Conflict),
    }
}
fn model_name(model: MemoryModel) -> &'static str {
    match model {
        MemoryModel::DiscreteVram => "discrete_vram",
        MemoryModel::UnifiedMemory => "unified_memory",
    }
}

/// Every hold the new grant could collide with, independent of any
/// inventory or loaded-worker projection.
fn check_free(tx: &Transaction<'_>, keyed: &Keyed) -> Result<(), CoreError> {
    let held: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM accelerator_allocations WHERE device_key=?1 AND state<>'released')",
        [&keyed.key],
        |r| r.get(0),
    ))?;
    // A held ordinal cannot be mapped to a GPU: every CUDA device stays
    // excluded while one is unresolved (legacy or accounting-only).
    let ordinal_conflict: bool = match keyed.memory_model {
        MemoryModel::DiscreteVram => sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM resource_reservations
                           WHERE released=0 AND resource_id LIKE 'cuda:%')",
            [],
            |r| r.get(0),
        ))?,
        MemoryModel::UnifiedMemory => sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM resource_reservations WHERE released=0 AND resource_id=?1)",
            [&keyed.key],
            |r| r.get(0),
        ))?,
    };
    if held || ordinal_conflict {
        Err(CoreError::Busy)
    } else {
        Ok(())
    }
}

fn insert_allocation(
    tx: &Transaction<'_>,
    origin: &str,
    attempt: Option<&str>,
    model_id: &str,
    profile_ref: Option<&str>,
    nonce: Option<&str>,
    keyed: &Keyed,
) -> Result<AllocationGrant, CoreError> {
    let id = AllocationId(random_id("alc_")?);
    let (total, free) = keyed
        .baseline
        .map(|(t, f)| (Some(t as i64), Some(f as i64)))
        .unwrap_or((None, None));
    sql(tx.execute(
        "INSERT INTO accelerator_allocations(allocation_id,origin,attempt_id,model_id,profile_ref,
            device_id,device_key,memory_model,baseline_total_bytes,baseline_free_bytes,launch_nonce,
            state,created_at_ms,tracked_bytes)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'held',?12,?13)",
        rusqlite::params![
            id.as_str(),
            origin,
            attempt,
            model_id,
            profile_ref,
            keyed.device_id,
            keyed.key,
            model_name(keyed.memory_model),
            total,
            free,
            nonce,
            now_ms()?,
            keyed
                .tracked_bytes
                .map(i64::try_from)
                .transpose()
                .map_err(|_| CoreError::Conflict)?
        ],
    ))?;
    Ok(AllocationGrant {
        allocation_id: id,
        device_id: keyed.device_id.clone(),
        memory_model: keyed.memory_model,
        baseline: keyed.baseline,
        physical_id: keyed.physical_id.clone(),
        tracked_bytes: keyed.tracked_bytes,
    })
}

/// The reservation key and allocation of a job dispatch, inside its
/// transaction. Without evidence the existing ordinal reservations are kept
/// (accounting-only), but never beside a held evidence-backed grant.
pub(super) struct DispatchGrant {
    /// `(public resource id, reservation key)` in request order.
    pub(super) keys: Vec<(String, String)>,
    pub(super) grant: Option<AllocationGrant>,
}
pub(super) fn grant_job(
    tx: &Transaction<'_>,
    attempt: &str,
    resources: &[String],
    evidence: Option<&DispatchEvidence>,
) -> Result<DispatchGrant, CoreError> {
    if !v11() {
        return match evidence {
            Some(_) => Err(CoreError::Conflict),
            None => Ok(DispatchGrant {
                keys: resources.iter().map(|r| (r.clone(), r.clone())).collect(),
                grant: None,
            }),
        };
    }
    let Some(evidence) = evidence else {
        for resource in resources {
            let held: bool = if resource.starts_with("cuda:") {
                sql(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accelerator_allocations
                       WHERE state<>'released' AND memory_model='discrete_vram')",
                    [],
                    |r| r.get(0),
                ))?
            } else {
                sql(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accelerator_allocations
                       WHERE state<>'released' AND device_key=?1)",
                    [resource],
                    |r| r.get(0),
                ))?
            };
            if held {
                return Err(CoreError::Busy);
            }
        }
        return Ok(DispatchGrant {
            keys: resources.iter().map(|r| (r.clone(), r.clone())).collect(),
            grant: None,
        });
    };
    let mut keyed = keyed(&evidence.sample)?;
    keyed.tracked_bytes = evidence.required_bytes;
    if let (Some((total, free)), Some(required)) = (keyed.baseline, evidence.required_bytes)
        && effective_free_bytes(Some(total), Some(free), evidence.tracked_on_device)
            .is_some_and(|available| available < required)
    {
        return Err(CoreError::Conflict);
    }
    // One evidenced accelerator per attempt in this slice.
    let accelerators = resources
        .iter()
        .filter(|r| r.starts_with("cuda:") || r.starts_with("mps:"))
        .collect::<Vec<_>>();
    if !model_text(&evidence.model_id, 128) || accelerators != [&keyed.device_id] {
        return Err(CoreError::Conflict);
    }
    check_free(tx, &keyed)?;
    let grant = insert_allocation(
        tx,
        "job",
        Some(attempt),
        &evidence.model_id,
        None,
        None,
        &keyed,
    )?;
    let keys = resources
        .iter()
        .map(|r| {
            let key = if *r == keyed.device_id {
                keyed.key.clone()
            } else {
                r.clone()
            };
            (r.clone(), key)
        })
        .collect();
    Ok(DispatchGrant {
        keys,
        grant: Some(grant),
    })
}

// ---------------------------------------------------------------------------
// Cleanup integration (the single writer stays `cleanup::write_cleanup_facts`).

/// Allocation facts for one attempt's cleanup write, before its reservations
/// change. Returns the reservation keys that must stay held: unresolved
/// legacy ordinals, which an old ordinal cannot release. An evidenced job
/// grant is released only when the confirming evidence carries a qualifying
/// same-allocation reclamation sample taken after the termination; otherwise
/// confirmation rejects before any write.
pub(super) fn settle_for_cleanup(
    tx: &Transaction<'_>,
    attempt: &AttemptRef,
    basis: CleanupBasis<'_>,
) -> Result<Vec<String>, CoreError> {
    if !v11() {
        return Ok(Vec::new());
    }
    type Held = (
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    );
    let rows: Vec<Held> = {
        let mut statement = sql(tx.prepare(
            "SELECT allocation_id,origin,device_key,memory_model,baseline_total_bytes,
                    baseline_free_bytes,occupied_free_bytes,tracked_bytes
             FROM accelerator_allocations
             WHERE attempt_id=?1 AND state<>'released' ORDER BY allocation_id",
        ))?;
        let rows = sql(statement.query_map([attempt.attempt_id.as_str()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        }))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    let mut keep = Vec::new();
    for (id, origin, key, model, total, free, occupied, tracked) in rows {
        let (disposition, reclaimed) = match (basis, origin.as_str(), model.as_str()) {
            (CleanupBasis::Fault(reason), _, _) => {
                sql(tx.execute(
                    "UPDATE accelerator_allocations SET state='fault',reason=?2 WHERE allocation_id=?1",
                    rusqlite::params![id, reason],
                ))?;
                continue;
            }
            (_, "legacy", _) => {
                keep.push(key.trim_start_matches("legacy:").to_owned());
                continue;
            }
            (CleanupBasis::NeverLaunched, _, _) => ("never_launched", None),
            (CleanupBasis::Confirmed(evidence), _, "discrete_vram") => {
                let occupied = occupied.zip(tracked).and_then(|(free, tracked)| {
                    Some((u64::try_from(free).ok()?, u64::try_from(tracked).ok()?))
                });
                let reclaimed = reclaimed_free(&key, total, free, occupied, evidence.reclamation())
                    .ok_or(CoreError::Conflict)?;
                ("reclaimed", Some(reclaimed))
            }
            (CleanupBasis::Confirmed(evidence), _, "unified_memory")
                if unified_observed(evidence, &key) =>
            {
                ("native_confirmed", None)
            }
            (CleanupBasis::Confirmed(_), _, _) => return Err(CoreError::Conflict),
        };
        sql(tx.execute(
            "UPDATE accelerator_allocations SET state='released',disposition=?2,
                    reclaimed_free_bytes=?3
             WHERE allocation_id=?1",
            rusqlite::params![id, disposition, reclaimed],
        ))?;
    }
    Ok(keep)
}

fn unified_observed(evidence: &CleanupEvidence, slot: &str) -> bool {
    evidence.reclamation().is_some_and(|sample| {
        sample.device_id == slot && matches!(sample.memory, SampledMemory::Unified)
    })
}

/// The reclaimed free bytes, if `sample` is a qualifying reading of the
/// grant's own GPU: same physical key and total, and free within
/// `min(64 MiB, total / 20)` of the baseline (CR-RM-01).
fn reclaimed_free(
    key: &str,
    baseline_total: Option<i64>,
    baseline_free: Option<i64>,
    occupied: Option<(u64, u64)>,
    sample: Option<&DeviceSample>,
) -> Option<i64> {
    let SampledMemory::Discrete {
        physical_id,
        total_bytes,
        free_bytes,
    } = &sample?.memory
    else {
        return None;
    };
    let (total, free) = (
        i64::try_from(*total_bytes).ok()?,
        i64::try_from(*free_bytes).ok()?,
    );
    if key != format!("physical:{}", physical_id.as_str())
        || Some(total) != baseline_total
        || free > total
    {
        return None;
    }
    memory_has_reclaimed(
        *total_bytes,
        u64::try_from(baseline_free?).ok()?,
        *free_bytes,
        occupied,
    )
    .then_some(free)
}

// ---------------------------------------------------------------------------
// Store entry points.

#[derive(Debug)]
pub(super) enum AllocationCommand {
    PrepareIdle(NewIdleAllocation, SyncSender<Result<IdleGrant, CoreError>>),
    IdleLaunch(
        AllocationId,
        dissect3d_platform::WorkerIdentity,
        SyncSender<Result<(), CoreError>>,
    ),
    Anchor(
        AllocationId,
        DeviceSample,
        SyncSender<Result<(), CoreError>>,
    ),
    ReleaseIdle(AllocationId, IdleRelease, SyncSender<Result<(), CoreError>>),
    ReleaseRecoveredIdle(AllocationId, IdleRelease, SyncSender<Result<(), CoreError>>),
    Recovery(
        Option<AllocationId>,
        usize,
        SyncSender<Result<Vec<AllocationRecovery>, CoreError>>,
    ),
    Read(
        AllocationId,
        SyncSender<Result<Option<AllocationRecovery>, CoreError>>,
    ),
}

impl Store {
    /// Grant a standalone idle allocation from a fresh sample. At most
    /// [`MAX_STANDALONE_ALLOCATIONS`] are held at once.
    pub(crate) fn prepare_idle_allocation(
        &self,
        request: NewIdleAllocation,
    ) -> Result<IdleGrant, CoreError> {
        self.allocation(|reply| AllocationCommand::PrepareIdle(request, reply))
    }
    /// Bind a standalone grant to its native launch, once, before the worker
    /// may proceed. The identity must carry the grant's nonce.
    pub(crate) fn record_idle_launch(
        &self,
        allocation: AllocationId,
        identity: dissect3d_platform::WorkerIdentity,
    ) -> Result<(), CoreError> {
        self.allocation(|reply| AllocationCommand::IdleLaunch(allocation, identity, reply))
    }
    /// Seal the occupied observation of a held discrete grant, once.
    pub(crate) fn record_occupied_anchor(
        &self,
        allocation: AllocationId,
        sample: DeviceSample,
    ) -> Result<(), CoreError> {
        self.allocation_before(Instant::now() + CONTROL_WRITE_WINDOW, |reply| {
            AllocationCommand::Anchor(allocation, sample, reply)
        })
    }
    /// End a standalone grant. Discrete confirmation needs a qualifying
    /// reclamation sample attached to the evidence after termination.
    pub(crate) fn release_idle_allocation(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
    ) -> Result<(), CoreError> {
        self.release_idle_allocation_before(
            allocation,
            release,
            Instant::now() + CONTROL_WRITE_WINDOW,
        )
    }
    pub(crate) fn release_idle_allocation_before(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.allocation_before(deadline, |reply| {
            AllocationCommand::ReleaseIdle(allocation, release, reply)
        })
    }
    pub(crate) fn release_recovered_idle_allocation(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.allocation_before(deadline, |reply| {
            AllocationCommand::ReleaseRecoveredIdle(allocation, release, reply)
        })
    }
    /// Unresolved allocations after `after`, by allocation ID.
    pub(crate) fn allocation_recovery_page(
        &self,
        after: Option<AllocationId>,
        limit: usize,
    ) -> Result<Vec<AllocationRecovery>, CoreError> {
        if limit == 0 || limit > RECOVERY_PAGE {
            return Err(CoreError::Conflict);
        }
        self.allocation(|reply| AllocationCommand::Recovery(after, limit, reply))
    }
    /// One unreleased allocation, as recovery reads it (T-06 releases).
    pub(crate) fn unreleased_allocation(
        &self,
        allocation: AllocationId,
    ) -> Result<Option<AllocationRecovery>, CoreError> {
        self.unreleased_allocation_before(allocation, Instant::now() + CONTROL_WRITE_WINDOW)
    }
    pub(crate) fn unreleased_allocation_before(
        &self,
        allocation: AllocationId,
        deadline: Instant,
    ) -> Result<Option<AllocationRecovery>, CoreError> {
        self.allocation_before(deadline, |reply| AllocationCommand::Read(allocation, reply))
    }
    fn allocation_before<T>(
        &self,
        deadline: Instant,
        command: impl FnOnce(SyncSender<Result<T, CoreError>>) -> AllocationCommand,
    ) -> Result<T, CoreError> {
        if !v11() {
            return Err(CoreError::Conflict);
        }
        self.request_before(deadline, |reply| Command::Allocation(command(reply)))
    }
    fn allocation<T>(
        &self,
        command: impl FnOnce(SyncSender<Result<T, CoreError>>) -> AllocationCommand,
    ) -> Result<T, CoreError> {
        if !v11() {
            return Err(CoreError::Conflict);
        }
        self.request(|reply| Command::Allocation(command(reply)))
    }
}

/// Allocation commands write no job revision, so they run while stopping:
/// shutdown and recovery must be able to record launches and releases.
pub(super) fn handle(
    db: &mut Connection,
    command: AllocationCommand,
    stopping: bool,
    deadline: Option<&WriteDeadline>,
) {
    match command {
        AllocationCommand::PrepareIdle(request, reply) => {
            let result = if stopping {
                Err(CoreError::Busy)
            } else {
                prepare_idle(db, &request)
            };
            let _ = reply.send(result);
        }
        AllocationCommand::IdleLaunch(id, identity, reply) => {
            let _ = reply.send(idle_launch(db, &id, &identity));
        }
        AllocationCommand::Anchor(id, sample, reply) => {
            let _ = reply.send(anchor(db, &id, &sample, deadline));
        }
        AllocationCommand::ReleaseRecoveredIdle(_, _, reply) if stopping => {
            let _ = reply.send(Err(CoreError::Busy));
        }
        AllocationCommand::ReleaseIdle(id, release, reply)
        | AllocationCommand::ReleaseRecoveredIdle(id, release, reply) => {
            let _ = reply.send(release_idle(db, &id, &release, deadline));
        }
        AllocationCommand::Recovery(after, limit, reply) => {
            let _ = reply.send(recovery_page(db, after.as_ref(), limit, None));
        }
        AllocationCommand::Read(id, reply) => {
            let _ = reply.send(recovery_page(db, None, 1, Some(&id)).map(|mut rows| rows.pop()));
        }
    }
}

fn prepare_idle(db: &mut Connection, request: &NewIdleAllocation) -> Result<IdleGrant, CoreError> {
    let mut keyed = keyed(&request.sample)?;
    if request.tracked_bytes.is_some_and(|required| {
        keyed
            .baseline
            .is_none_or(|(_, free)| required == 0 || required > free)
    }) {
        return Err(CoreError::Conflict);
    }
    keyed.tracked_bytes = request.tracked_bytes;
    if !model_text(&request.model_id, 128) || !model_text(&request.profile_ref, 512) {
        return Err(CoreError::Conflict);
    }
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let standalone: i64 = sql(tx.query_row(
        "SELECT count(*) FROM accelerator_allocations WHERE origin='standalone' AND state<>'released'",
        [],
        |r| r.get(0),
    ))?;
    if standalone >= MAX_STANDALONE_ALLOCATIONS {
        return Err(CoreError::LimitReached);
    }
    check_free(&tx, &keyed)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| CoreError::StoreUnavailable)?;
    let hex = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let grant = insert_allocation(
        &tx,
        "standalone",
        None,
        &request.model_id,
        Some(&request.profile_ref),
        Some(&hex),
        &keyed,
    )?;
    sql(tx.commit())?;
    Ok(IdleGrant {
        grant,
        launch_nonce: nonce,
    })
}

struct Row {
    origin: String,
    device_id: String,
    device_key: String,
    memory_model: String,
    baseline_total: Option<i64>,
    baseline_free: Option<i64>,
    nonce: Option<String>,
    launch: Option<String>,
    occupied: Option<(i64, i64)>,
    tracked: Option<i64>,
    state: String,
}
fn read_row(tx: &Transaction<'_>, id: &AllocationId) -> Result<Row, CoreError> {
    sql(tx
        .query_row(
            "SELECT origin,device_key,memory_model,baseline_total_bytes,baseline_free_bytes,
                    launch_nonce,launch_identity_json,occupied_total_bytes,occupied_free_bytes,
                    state,tracked_bytes,device_id
             FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
            |r| {
                let occupied: (Option<i64>, Option<i64>) = (r.get(7)?, r.get(8)?);
                Ok(Row {
                    origin: r.get(0)?,
                    device_key: r.get(1)?,
                    memory_model: r.get(2)?,
                    baseline_total: r.get(3)?,
                    baseline_free: r.get(4)?,
                    nonce: r.get(5)?,
                    launch: r.get(6)?,
                    occupied: occupied.0.zip(occupied.1),
                    state: r.get(9)?,
                    tracked: r.get(10)?,
                    device_id: r.get(11)?,
                })
            },
        )
        .optional())?
    .ok_or(CoreError::NotFound)
}

fn decode_nonce(hex: &str) -> Option<[u8; 16]> {
    let mut nonce = [0_u8; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(nonce)
}

fn idle_launch(
    db: &mut Connection,
    id: &AllocationId,
    identity: &dissect3d_platform::WorkerIdentity,
) -> Result<(), CoreError> {
    let encoded = encode(identity).ok_or(CoreError::Conflict)?;
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    let nonce = row.nonce.as_deref().and_then(decode_nonce);
    if row.origin != "standalone" || row.state != "held" || nonce != Some(identity.session_nonce) {
        return Err(CoreError::Conflict);
    }
    match row.launch {
        Some(recorded) if recorded == encoded => Ok(()),
        Some(_) => Err(CoreError::Conflict),
        None => {
            sql(tx.execute(
                "UPDATE accelerator_allocations SET launch_identity_json=?2 WHERE allocation_id=?1",
                rusqlite::params![id.as_str(), encoded],
            ))?;
            sql(tx.commit())
        }
    }
}

/// The sample's discrete counters, if they come from the grant's own GPU
/// with the baseline's total.
fn same_device(row: &Row, sample: &DeviceSample) -> Result<(i64, i64), CoreError> {
    match &sample.memory {
        SampledMemory::Discrete {
            physical_id,
            total_bytes,
            free_bytes,
        } if row.memory_model == "discrete_vram"
            && row.origin != "legacy"
            && row.device_key == format!("physical:{}", physical_id.as_str())
            && row.baseline_total == i64::try_from(*total_bytes).ok()
            && free_bytes <= total_bytes =>
        {
            Ok((*total_bytes as i64, *free_bytes as i64))
        }
        _ => Err(CoreError::Conflict),
    }
}

fn anchor(
    db: &mut Connection,
    id: &AllocationId,
    sample: &DeviceSample,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    if row.state != "held" {
        return Err(CoreError::Conflict);
    }
    let observed = same_device(&row, sample)?;
    match row.occupied {
        Some(sealed) if sealed == observed => Ok(()),
        Some(_) => Err(CoreError::Conflict),
        None => {
            sql(tx.execute(
                "UPDATE accelerator_allocations SET occupied_total_bytes=?2,occupied_free_bytes=?3
                 WHERE allocation_id=?1",
                rusqlite::params![id.as_str(), observed.0, observed.1],
            ))?;
            control_commit(deadline)?;
            control_sql(tx.commit())
        }
    }
}

/// Allocation-only release of a standalone grant. A released grant that no
/// receipt names is deleted in the same transaction; members are retained,
/// and the unfinished receipts naming them are settled in it (T-06).
fn release_idle(
    db: &mut Connection,
    id: &AllocationId,
    release: &IdleRelease,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    if row.origin != "standalone" {
        return Err(CoreError::Conflict);
    }
    let (disposition, reclaimed) = match release {
        IdleRelease::Fault(reason) => {
            if !super::execution::is_safe_code(reason) {
                return Err(CoreError::Conflict);
            }
            return match row.state.as_str() {
                "released" => Err(CoreError::Conflict),
                _ => {
                    sql(tx.execute(
                        "UPDATE accelerator_allocations SET state='fault',reason=?2 WHERE allocation_id=?1",
                        rusqlite::params![id.as_str(), reason],
                    ))?;
                    // Affected unfinished receipts fail with this release.
                    super::unload_release::settle_operations(&tx, id)?;
                    control_commit(deadline)?;
                    control_sql(tx.commit())
                }
            };
        }
        IdleRelease::NeverLaunched if row.launch.is_none() => ("never_launched", None),
        IdleRelease::Confirmed(evidence)
            if row.launch.is_some() && encode(evidence.identity()) == row.launch =>
        {
            match row.memory_model.as_str() {
                "discrete_vram" => (
                    "reclaimed",
                    Some(
                        reclaimed_free(
                            &row.device_key,
                            row.baseline_total,
                            row.baseline_free,
                            row.occupied
                                .zip(row.tracked)
                                .and_then(|((_, free), tracked)| {
                                    Some((u64::try_from(free).ok()?, u64::try_from(tracked).ok()?))
                                }),
                            evidence.reclamation(),
                        )
                        .ok_or(CoreError::Conflict)?,
                    ),
                ),
                "unified_memory" if unified_observed(evidence, &row.device_id) => {
                    ("native_confirmed", None)
                }
                _ => return Err(CoreError::Conflict),
            }
        }
        _ => return Err(CoreError::Conflict),
    };
    if row.state == "released" {
        return Err(CoreError::Conflict);
    }
    let members: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM unload_operation_allocations WHERE allocation_id=?1)",
        [id.as_str()],
        |r| r.get(0),
    ))?;
    if members {
        sql(tx.execute(
            "UPDATE accelerator_allocations SET state='released',disposition=?2,
                    reclaimed_free_bytes=?3
             WHERE allocation_id=?1",
            rusqlite::params![id.as_str(), disposition, reclaimed],
        ))?;
        super::unload_release::settle_operations(&tx, id)?;
    } else {
        sql(tx.execute(
            "DELETE FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
        ))?;
    }
    control_commit(deadline)?;
    let committed = control_sql(tx.commit());
    if committed == Err(CoreError::StoreUnavailable) && db.is_autocommit() {
        // Resolve an uncertain COMMIT on the owning connection. A release
        // named by a receipt remains in the ledger; an unnamed one is removed.
        let state: Option<String> = control_sql(
            db.query_row(
                "SELECT state FROM accelerator_allocations WHERE allocation_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional(),
        )?;
        if (members && state.as_deref() == Some("released")) || (!members && state.is_none()) {
            return Ok(());
        }
    }
    committed
}

fn recovery_page(
    db: &mut Connection,
    after: Option<&AllocationId>,
    limit: usize,
    exact: Option<&AllocationId>,
) -> Result<Vec<AllocationRecovery>, CoreError> {
    type Raw = (
        (String, String, Option<String>, String, String, String),
        (Option<String>, Option<String>, Option<i64>),
        (
            String,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
        ),
    );
    let raw: Vec<Raw> = {
        let mut statement = sql(db.prepare(
            "SELECT allocation_id,origin,attempt_id,device_id,memory_model,state,launch_nonce,
                    launch_identity_json,occupied_free_bytes,device_key,baseline_total_bytes,
                    baseline_free_bytes,tracked_bytes,reason,profile_ref
             FROM accelerator_allocations
             WHERE state<>'released' AND allocation_id>?1 AND (?3 IS NULL OR allocation_id=?3)
             ORDER BY allocation_id LIMIT ?2",
        ))?;
        let rows = sql(statement.query_map(
            rusqlite::params![
                after.map_or("", AllocationId::as_str),
                limit as i64,
                exact.map(AllocationId::as_str)
            ],
            |r| {
                Ok((
                    (
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ),
                    (r.get(6)?, r.get(7)?, r.get(8)?),
                    (
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                        r.get(14)?,
                    ),
                ))
            },
        ))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    raw.into_iter()
        .map(
            |(
                (id, origin, attempt, device, model, state),
                (nonce, launch, occupied),
                (key, total, free, tracked, reason, profile_ref),
            )| {
                let allocation_id = AllocationId::parse(&id).ok_or(CoreError::InvalidStore)?;
                let grant = match origin.as_str() {
                    "legacy" => None,
                    _ => Some(stored_grant(
                        &id,
                        device.clone(),
                        &key,
                        &model,
                        (total, free),
                        tracked,
                    )?),
                };
                let occupied_free = occupied
                    .map(|v| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
                    .transpose()?;
                let launch_identity = match launch {
                    Some(json) => {
                        Some(super::launch_identity::decode(&json).ok_or(CoreError::InvalidStore)?)
                    }
                    None => None,
                };
                let launch_nonce = match nonce {
                    Some(hex) => Some(decode_nonce(&hex).ok_or(CoreError::InvalidStore)?),
                    None => None,
                };
                Ok(AllocationRecovery {
                    locator: allocation_id.locator()?,
                    allocation_id,
                    origin: match origin.as_str() {
                        "job" => "job",
                        "standalone" => "standalone",
                        "legacy" => "legacy",
                        _ => return Err(CoreError::InvalidStore),
                    },
                    attempt_id: attempt,
                    device_id: device,
                    memory_model: match model.as_str() {
                        "discrete_vram" => MemoryModel::DiscreteVram,
                        "unified_memory" => MemoryModel::UnifiedMemory,
                        _ => return Err(CoreError::InvalidStore),
                    },
                    state: match state.as_str() {
                        "held" => "held",
                        "fault" => "fault",
                        _ => return Err(CoreError::InvalidStore),
                    },
                    launch_nonce,
                    launch_identity,
                    anchored: occupied_free.is_some(),
                    grant,
                    occupied_free,
                    reason,
                    profile_ref,
                })
            },
        )
        .collect()
}

/// The unreleased evidence-backed grant of one job attempt, as restart
/// recovery needs it (FEAT-07b T-05). Legacy ordinal holds are excluded:
/// no memory evidence can map them to a GPU, so they stay held.
pub(super) fn held_job_grant(
    db: &Connection,
    attempt_id: &str,
) -> Result<Option<super::recovery::HeldGrant>, CoreError> {
    if !v11() {
        return Ok(None);
    }
    type Raw = (
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<String>,
        String,
    );
    let raw: Option<Raw> = sql(db
        .query_row(
            "SELECT l.allocation_id,l.device_id,l.device_key,l.memory_model,
                    l.baseline_total_bytes,l.baseline_free_bytes,l.tracked_bytes,
                    l.occupied_free_bytes,l.reason,j.resolved_json
             FROM accelerator_allocations l
             JOIN job_attempts a ON a.attempt_id=l.attempt_id
             JOIN jobs j ON j.job_id=a.job_id
             WHERE l.attempt_id=?1 AND l.origin='job' AND l.state<>'released'",
            [attempt_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )
        .optional())?;
    let Some((id, device_id, key, model, total, free, tracked, occupied, reason, resolved)) = raw
    else {
        return Ok(None);
    };
    Ok(Some(super::recovery::HeldGrant {
        grant: stored_grant(&id, device_id, &key, &model, (total, free), tracked)?,
        occupied_free: occupied
            .map(|v| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
            .transpose()?,
        reason,
        resolved_json: resolved,
    }))
}

/// Bind an unload receipt's immutable original membership, in the caller's
/// receipt transaction (CT-OPERATIONS ยง2). Members are held standalone
/// grants; they are retained with the receipt.
pub(super) fn bind_unload_members(
    tx: &Transaction<'_>,
    operation_id: &str,
    members: &[AllocationId],
) -> Result<(), CoreError> {
    if !v11() || members.len() > MAX_UNLOAD_MEMBERS {
        return Err(CoreError::Conflict);
    }
    let unload: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM core_operations WHERE operation_id=?1 AND kind='models.unload')",
        [operation_id],
        |r| r.get(0),
    ))?;
    if !unload {
        return Err(CoreError::Conflict);
    }
    for member in members {
        let eligible: bool = sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM accelerator_allocations
               WHERE allocation_id=?1 AND origin='standalone' AND state<>'released')",
            [member.as_str()],
            |r| r.get(0),
        ))?;
        if !eligible {
            return Err(CoreError::Conflict);
        }
        sql(tx.execute(
            "INSERT INTO unload_operation_allocations(operation_id,allocation_id) VALUES(?1,?2)",
            rusqlite::params![operation_id, member.as_str()],
        ))?;
    }
    Ok(())
}

/// Test-support accounting idle (`--fixture-hold-idle-loaded`, FEAT-07b
/// T-06): in the caller's unload acceptance transaction, retain the released
/// grant of an attempt whose cleanup is already confirmed as a standalone
/// row, so the receipt can name it. The row binds the attempt's recorded,
/// already-exited launch identity (its nonce included) and is labelled
/// `accounting:` in `profile_ref`; no live tree or new identity is minted.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn seed_accounting(
    tx: &Transaction<'_>,
    attempt_id: &str,
) -> Result<Option<AllocationId>, CoreError> {
    type Grant = (
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        String,
    );
    let grant: Option<Grant> = sql(tx
        .query_row(
            "SELECT al.model_id,al.device_id,al.device_key,al.memory_model,al.baseline_total_bytes,
                    al.baseline_free_bytes,al.tracked_bytes,a.native_identity_json
             FROM accelerator_allocations al JOIN job_attempts a ON a.attempt_id=al.attempt_id
             WHERE al.attempt_id=?1 AND al.origin='job' AND al.state='released'
               AND a.cleanup_status='confirmed' AND a.native_identity_json IS NOT NULL",
            [attempt_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional())?;
    let Some((model, device, key, memory, total, free, tracked, identity)) = grant else {
        return Ok(None);
    };
    let standalone: i64 = sql(tx.query_row(
        "SELECT count(*) FROM accelerator_allocations WHERE origin='standalone' AND state<>'released'",
        [],
        |r| r.get(0),
    ))?;
    if standalone >= MAX_STANDALONE_ALLOCATIONS {
        return Err(CoreError::LimitReached);
    }
    let decoded = super::launch_identity::decode(&identity).ok_or(CoreError::InvalidStore)?;
    let nonce = decoded
        .session_nonce
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let id = AllocationId(random_id("alc_")?);
    sql(tx.execute(
        "INSERT INTO accelerator_allocations(allocation_id,origin,model_id,profile_ref,device_id,
            device_key,memory_model,baseline_total_bytes,baseline_free_bytes,tracked_bytes,
            launch_nonce,launch_identity_json,state,created_at_ms)
         VALUES(?1,'standalone',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'held',?12)",
        rusqlite::params![
            id.as_str(),
            model,
            format!("accounting:{attempt_id}"),
            device,
            key,
            memory,
            total,
            free,
            tracked,
            nonce,
            identity,
            now_ms()?,
        ],
    ))?;
    Ok(Some(id))
}

/// Whether an attempt ended with natively confirmed cleanup (an accounting
/// hold without a retained grant may then be released from the projection).
#[cfg(any(test, feature = "test-support"))]
pub(super) fn attempt_cleanup_confirmed(
    tx: &Transaction<'_>,
    attempt_id: &str,
) -> Result<bool, CoreError> {
    sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM job_attempts WHERE attempt_id=?1 AND cleanup_status='confirmed')",
        [attempt_id],
        |r| r.get(0),
    ))
}
