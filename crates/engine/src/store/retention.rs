//! Owner-managed policy for captured inputs retained by completed jobs.

use super::{Command, CoreError, Store, migrations, preflight};
use crate::CorePolicy;
use dissect3d_platform::{AuthorityLease, OwnedRoot, PlatformError, RelativePath};
use serde::{Deserialize, Serialize};

const POLICY_FILE: &str = "input-retention.json";
const POLICY_VERSION: u32 = 1;
const DEFAULT_RETENTION: InputRetention = InputRetention::Days(30);
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputRetention {
    Keep,
    Days(u32),
}

impl InputRetention {
    pub const MAX_DAYS: u32 = 3650;

    /// A negative cutoff naturally excludes any valid captured input.
    pub(super) fn cutoff(self, now_ms: i64) -> Option<i64> {
        match self {
            Self::Keep => None,
            Self::Days(days) => Some(now_ms - i64::from(days) * DAY_MS),
        }
    }

    fn valid(self) -> bool {
        matches!(self, Self::Keep | Self::Days(1..=Self::MAX_DAYS))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InputRetentionPreview {
    pub current: InputRetention,
    pub requested: InputRetention,
    pub eligible_captures: u64,
    pub eligible_bytes: u64,
    pub active_job_captures: u64,
    pub unconfirmed_cleanup_captures: u64,
    pub pending_deletion_captures: u64,
}

// `c` is the captured input considered by each caller. Keep the protection
// categories identical between the preview and the authoritative sweep.
pub(super) const BLOCKER_SQL: &str = "CASE
    WHEN EXISTS (
        SELECT 1 FROM job_inputs ji LEFT JOIN job_execution e ON e.job_id=ji.job_id
        WHERE ji.input_id=c.input_id AND (e.job_id IS NULL OR e.state NOT IN
            ('succeeded','partial','failed','canceled','interrupted'))
    ) THEN 'active_job'
    WHEN EXISTS (
        SELECT 1 FROM job_inputs ji JOIN job_execution e ON e.job_id=ji.job_id
        WHERE ji.input_id=c.input_id AND (e.cleanup_status<>'confirmed' OR EXISTS (
            SELECT 1 FROM job_attempts a WHERE a.job_id=ji.job_id AND a.cleanup_status<>'confirmed'
        ))
    ) THEN 'unconfirmed_cleanup'
    ELSE NULL END";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRecord {
    version: u32,
    retention: InputRetention,
}

impl Store {
    /// Read the effective policy for the selected managed root.
    pub fn input_retention(root: &OwnedRoot) -> Result<InputRetention, CoreError> {
        if let Some(policy) = read(root)? {
            return Ok(policy);
        }
        let database = RelativePath::parse(super::DATABASE_NAME).map_err(CoreError::Platform)?;
        match root.file_metadata(&database) {
            Ok(metadata) if metadata.length != 0 => Ok(InputRetention::Keep),
            Ok(_) | Err(PlatformError::NotFound) => match inspect(root)? {
                preflight::PreflightStatus::FreshMissing
                | preflight::PreflightStatus::FreshEmpty => Ok(DEFAULT_RETENTION),
                _ => Ok(InputRetention::Keep),
            },
            Err(error) => Err(CoreError::Platform(error)),
        }
    }

    /// Update future cleanup policy while the engine is stopped.
    pub fn set_input_retention(root: &OwnedRoot, policy: InputRetention) -> Result<(), CoreError> {
        let _lease = AuthorityLease::acquire(root).map_err(CoreError::Platform)?;
        inspect(root)?;
        write(root, policy)
    }

    /// Inspect retained inputs for a proposed policy without changing it or
    /// starting normal engine recovery. Requires exclusive root authority.
    pub fn preview_input_retention(
        root: OwnedRoot,
        requested: Option<InputRetention>,
    ) -> Result<InputRetentionPreview, CoreError> {
        if requested.is_some_and(|requested| !requested.valid()) {
            return Err(CoreError::Conflict);
        }
        let lease = AuthorityLease::acquire(&root).map_err(CoreError::Platform)?;
        let current = Self::input_retention(&root)?;
        let requested = requested.unwrap_or(current);
        let database = RelativePath::parse(super::DATABASE_NAME).map_err(CoreError::Platform)?;
        if matches!(root.file_metadata(&database), Ok(metadata) if metadata.length != 0) {
            let store = Self::start_with_mode(
                root,
                lease,
                &CorePolicy::default(),
                None,
                migrations::Plan::default(),
                true,
            )?;
            return store.request(|reply| Command::PreviewInputRetention(requested, reply));
        }
        match inspect(&root)? {
            preflight::PreflightStatus::FreshMissing | preflight::PreflightStatus::FreshEmpty => {
                Ok(InputRetentionPreview {
                    current,
                    requested,
                    eligible_captures: 0,
                    eligible_bytes: 0,
                    active_job_captures: 0,
                    unconfirmed_cleanup_captures: 0,
                    pending_deletion_captures: 0,
                })
            }
            _ => Err(CoreError::StoreIncompatible),
        }
    }
}

pub(super) fn preview(
    connection: &rusqlite::Connection,
    current: InputRetention,
    requested: InputRetention,
) -> Result<InputRetentionPreview, CoreError> {
    let now = super::inputs::read_observed_wall_time_at(connection, super::now_ms()?)?;
    let query = format!(
        "WITH due AS (
            SELECT c.byte_length,
                CASE WHEN c.cleanup_state='deleting' THEN 'pending_deletion' ELSE ({BLOCKER_SQL}) END AS blocker
            FROM captured_inputs c
            WHERE EXISTS (SELECT 1 FROM job_inputs WHERE input_id=c.input_id)
              AND (c.cleanup_state='deleting' OR (c.cleanup_state='complete'
                   AND c.deleting_operation_id IS NULL AND c.expires_at_ms<=?1 AND c.completed_at_ms<=?2))
         )
         SELECT count(*) FILTER (WHERE blocker IS NULL),
                coalesce(sum(byte_length) FILTER (WHERE blocker IS NULL),0),
                count(*) FILTER (WHERE blocker='active_job'),
                count(*) FILTER (WHERE blocker='unconfirmed_cleanup'),
                count(*) FILTER (WHERE blocker='pending_deletion')
         FROM due"
    );
    let [
        eligible_captures,
        eligible_bytes,
        active_jobs,
        unconfirmed_cleanup,
        pending_deletion,
    ] = super::sql(connection.query_row(
        &query,
        rusqlite::params![now, requested.cutoff(now)],
        |row| {
            Ok([
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ])
        },
    ))?;
    let count = |value: i64| u64::try_from(value).map_err(|_| CoreError::InvalidStore);
    Ok(InputRetentionPreview {
        current,
        requested,
        eligible_captures: count(eligible_captures)?,
        eligible_bytes: count(eligible_bytes)?,
        active_job_captures: count(active_jobs)?,
        unconfirmed_cleanup_captures: count(unconfirmed_cleanup)?,
        pending_deletion_captures: count(pending_deletion)?,
    })
}

pub(super) fn initialize(root: &OwnedRoot) -> Result<(), CoreError> {
    if read(root)?.is_none() {
        write(root, DEFAULT_RETENTION)?;
    }
    Ok(())
}

pub(super) fn load(root: &OwnedRoot) -> Result<InputRetention, CoreError> {
    Ok(read(root)?.unwrap_or(InputRetention::Keep))
}

fn inspect(root: &OwnedRoot) -> Result<preflight::PreflightStatus, CoreError> {
    preflight::inspect(root, &migrations::Plan::default())
}

fn read(root: &OwnedRoot) -> Result<Option<InputRetention>, CoreError> {
    let file = RelativePath::parse(POLICY_FILE).map_err(CoreError::Platform)?;
    let bytes = match root.read_file(&file, 256) {
        Ok(bytes) => bytes,
        Err(PlatformError::NotFound) => return Ok(None),
        Err(error) => return Err(CoreError::Platform(error)),
    };
    let record: PolicyRecord =
        dissect3d_api::decode_json(&bytes).map_err(|_| CoreError::InvalidStore)?;
    if record.version != POLICY_VERSION {
        return Err(CoreError::StoreIncompatible);
    }
    if !record.retention.valid() {
        return Err(CoreError::InvalidStore);
    }
    Ok(Some(record.retention))
}

fn write(root: &OwnedRoot, policy: InputRetention) -> Result<(), CoreError> {
    if !policy.valid() {
        return Err(CoreError::Conflict);
    }
    let bytes = serde_json::to_vec(&PolicyRecord {
        version: POLICY_VERSION,
        retention: policy,
    })
    .map_err(|_| CoreError::StoreUnavailable)?;
    let file = RelativePath::parse(POLICY_FILE).map_err(CoreError::Platform)?;
    root.write_atomic(&file, &bytes)
        .map_err(CoreError::Platform)
}
