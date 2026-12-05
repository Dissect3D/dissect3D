//! WE-P07/4 restart reconciliation reads (WE-005, ENG-031/035). Startup has
//! already marked formerly running work `interrupted` and kept durable
//! cancellation intent. What remains is ownership: every attempt of an
//! earlier engine instance whose cleanup is not confirmed still holds its
//! reservations. Each is offered with its recorded launch identity, so
//! recovery can establish cleanup (user decision 2026-11-24) and report it
//! through `cleanup::record_cleanup`, the only writer of cleanup facts.
use super::cleanup::AttemptRef;
use super::execution::ExecutionCommand;
use super::*;
use dissect3d_api::JobId;
use dissect3d_platform::WorkerIdentity;

/// Most attempts one recovery pass reads; the rest wait for the next pass.
/// Unit tests page with a small batch so the paging proof needs few jobs
/// (each admission holds one of the two process-wide validation slots).
pub(crate) const RECOVERY_BATCH: usize = if cfg!(test) { 4 } else { 128 };

/// One earlier instance's attempt with unconfirmed cleanup.
#[derive(Clone, Debug)]
pub(crate) struct RecoveryCandidate {
    pub(crate) attempt: AttemptRef,
    /// The launch record; `None` when the engine died before writing it
    /// (or before launch): no evidence can be established then.
    pub(crate) identity: Option<WorkerIdentity>,
    /// Keyset position: the next page starts after it.
    pub(crate) cursor: RecoveryCursor,
    /// The attempt's unreleased evidence-backed accelerator grant (v11,
    /// FEAT-07b CR-RM-01). Its release needs memory evidence besides the
    /// native verdict; legacy ordinal holds are not offered here.
    pub(crate) grant: Option<HeldGrant>,
}

/// `(dispatched_at_ms, attempt_id)` of the last candidate read.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RecoveryCursor(pub(super) i64, pub(super) String);

/// What restart recovery needs about one held job grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldGrant {
    pub(crate) grant: super::allocations::AllocationGrant,
    /// Free bytes of the sealed occupied anchor, if one was sealed.
    pub(crate) occupied_free: Option<u64>,
    /// The recorded allocation fault, if any.
    pub(crate) reason: Option<String>,
    /// The job's captured resolution, for the loaded-worker projection.
    pub(crate) resolved_json: String,
}

impl Store {
    /// Attempts of earlier engine instances whose cleanup is pending or
    /// faulted, oldest dispatch first, after `after`, at most
    /// `RECOVERY_BATCH`. Paging past a persistent fault reaches later ones.
    pub(crate) fn recovery_candidates(
        &self,
        after: Option<RecoveryCursor>,
    ) -> Result<Vec<RecoveryCandidate>, CoreError> {
        self.request(|reply| Command::Execution(ExecutionCommand::Recovery(after, reply)))
    }
}

pub(super) fn candidates(
    db: &Connection,
    after: Option<&RecoveryCursor>,
) -> Result<Vec<RecoveryCandidate>, CoreError> {
    let mut statement = sql(db.prepare(
        "SELECT a.job_id,a.attempt_id,a.session_id,a.grant_id,a.native_identity_json,
                a.dispatched_at_ms
         FROM job_attempts a
         WHERE a.cleanup_status<>'confirmed'
           AND a.instance_id<>coalesce(
               (SELECT instance_id FROM service_sessions WHERE termination='active'),'')
           AND (a.dispatched_at_ms>?2 OR (a.dispatched_at_ms=?2 AND a.attempt_id>?3))
         ORDER BY a.dispatched_at_ms,a.attempt_id LIMIT ?1",
    ))?;
    let (after_ms, after_id) = after.map_or((i64::MIN, ""), |c| (c.0, c.1.as_str()));
    let rows = sql(statement.query_map(
        rusqlite::params![RECOVERY_BATCH as i64, after_ms, after_id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
            ))
        },
    ))?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(|_| CoreError::StoreUnavailable)?;
    rows.into_iter()
        .map(
            |(job, attempt_id, session_id, grant_id, identity, dispatched_at_ms)| {
                let identity = match identity {
                    // A recorded identity that does not decode is a corrupt record.
                    Some(json) => {
                        Some(super::launch_identity::decode(&json).ok_or(CoreError::InvalidStore)?)
                    }
                    None => None,
                };
                let grant = super::allocations::held_job_grant(db, &attempt_id)?;
                Ok(RecoveryCandidate {
                    cursor: RecoveryCursor(dispatched_at_ms, attempt_id.clone()),
                    attempt: AttemptRef {
                        job_id: JobId::parse(job).map_err(|_| CoreError::InvalidStore)?,
                        attempt_id,
                        session_id,
                        grant_id,
                    },
                    identity,
                    grant,
                })
            },
        )
        .collect()
}
