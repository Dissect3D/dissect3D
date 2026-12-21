//! Durable live unload acceptance and release.
//!
//! Acceptance is one transaction: an exact replay of the retained binding
//! wins, then active and unconfirmed matching work is re-checked, and the
//! immutable original set of matching held standalone allocations is bound
//! to the new receipt. A member another unfinished receipt already names is
//! *joined*: its release is in flight and this receipt shares it. Any other
//! member is *started*: the caller owns its one cleanup sequence.
//!
//! Settlement is part of the allocation release transaction
//! ([`settle_operations`]): an unfinished receipt fails as soon as one of its
//! members faults and succeeds only when every member is released. Terminal
//! receipts, including those restart interrupted, are never settled again.
use super::allocations::{AllocationId, bind_unload_members};
use super::operations::{authorize, existing, insert_unload, read_record};
use super::*;
use crate::domain::operations::unload_fingerprint;
use crate::domain::operations::{MaintenanceOperationRecord, UnloadPhase, UnloadTargetRecord};

/// Which work a target names: a model by its canonical ID (allocations) and
/// its support reference (jobs), or everything (both `None`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnloadMatch {
    pub(crate) model_id: Option<String>,
    pub(crate) support_ref: Option<String>,
    /// Test-support accounting idle holds the target names. One with a
    /// released job grant is retained as a standalone member in the
    /// acceptance transaction (`allocations::seed_accounting`).
    pub(crate) accounting: Vec<AccountingHold>,
}

/// A test-support accounting idle hold, keyed by its attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountingHold {
    pub(crate) attempt_id: String,
    /// Whether the projection tracks accelerator memory for it. Without a
    /// retained grant such a hold can never be shown reclaimed, so the
    /// unload is refused as unconfirmed.
    pub(crate) device_memory: bool,
}

/// The outcome of an acceptance transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnloadAcceptance {
    /// The same `(client, key)` and canonical target: the original receipt.
    Replayed(MaintenanceOperationRecord),
    /// Matching work is executing; nothing was accepted.
    ActiveExecutionProtected { active_attempt_count: usize },
    /// Matching cleanup is unresolved; nothing was accepted.
    CleanupUnconfirmed,
    /// A new receipt with its original members.
    Created {
        record: MaintenanceOperationRecord,
        /// Members whose release this receipt starts.
        started: Vec<AllocationId>,
        /// Members whose in-flight release it joins.
        joined: Vec<AllocationId>,
        /// Accounting holds retained in this transaction: `(attempt, allocation)`.
        seeded: Vec<(String, AllocationId)>,
        /// Accounting holds with no accelerator grant and confirmed attempt
        /// cleanup: released from the projection with this commit.
        unbacked: Vec<String>,
    },
}

pub(super) fn accept(
    db: &mut Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    target: &UnloadTargetRecord,
    matching: &UnloadMatch,
    (stopping, deadline): (bool, Option<&WriteDeadline>),
    policy: crate::policy::AllocationPolicy,
) -> Result<UnloadAcceptance, CoreError> {
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    authorize(&tx, context, dissect3d_api::RESOURCE_MANAGEMENT_GRANT)?;
    if let Some(record) = existing(&tx, context, key, &unload_fingerprint(target))? {
        tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
        return Ok(UnloadAcceptance::Replayed(record));
    }
    let active = active_attempts(&tx, matching)?;
    if active > 0 {
        return Ok(UnloadAcceptance::ActiveExecutionProtected {
            active_attempt_count: active,
        });
    }
    if unconfirmed(&tx, matching)? {
        return Ok(UnloadAcceptance::CleanupUnconfirmed);
    }
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            unused_mut,
            reason = "accounting holds exist only on the test-support host"
        )
    )]
    let (mut seeded, mut unbacked) = (Vec::new(), Vec::new());
    #[cfg(any(test, feature = "test-support"))]
    for hold in &matching.accounting {
        match super::allocations::seed_accounting(&tx, &hold.attempt_id, policy)? {
            Some(id) => seeded.push((hold.attempt_id.clone(), id)),
            None if !hold.device_memory
                && super::allocations::attempt_cleanup_confirmed(&tx, &hold.attempt_id)? =>
            {
                unbacked.push(hold.attempt_id.clone());
            }
            None => return Ok(UnloadAcceptance::CleanupUnconfirmed),
        }
    }
    #[cfg(not(any(test, feature = "test-support")))]
    if !matching.accounting.is_empty() {
        return Err(CoreError::Conflict);
    }
    let mut members = held_members(&tx, matching, policy.unload_members.get())?;
    // A retained accounting hold is always this receipt's member.
    for (_, id) in &seeded {
        if !members.iter().any(|(member, _)| member == id) {
            members.push((id.clone(), false));
        }
    }
    if members.len() > policy.unload_members.get() {
        return Err(CoreError::LimitReached);
    }
    let (state, phase) = if members.is_empty() && unbacked.is_empty() {
        (OperationState::Succeeded, UnloadPhase::AlreadyUnloaded)
    } else if members.is_empty() {
        // Nothing accelerator-backed to wait for.
        (OperationState::Succeeded, UnloadPhase::UnloadCommitted)
    } else {
        (OperationState::Queued, UnloadPhase::Accepted)
    };
    let operation_id = insert_unload(&tx, context, key, target, state, phase, stopping)?;
    let ids: Vec<AllocationId> = members.iter().map(|(id, _)| id.clone()).collect();
    bind_unload_members(&tx, operation_id.as_str(), &ids)?;
    let record = read_record(&tx, operation_id.as_str())?;
    control_commit(deadline)?;
    if tx.commit().is_err() {
        // The Store retains the release claims from this transaction only
        // when their exact receipt is visible after the commit attempt.
        if !db.is_autocommit()
            || !matches!(binding(db, context, key), Ok(Some(bound)) if bound.operation_id == operation_id)
        {
            return Err(CoreError::StoreUnavailable);
        }
    }
    let (joined, started): (Vec<_>, Vec<_>) =
        members.into_iter().partition(|(_, claimed)| *claimed);
    Ok(UnloadAcceptance::Created {
        record,
        started: started.into_iter().map(|(id, _)| id).collect(),
        joined: joined.into_iter().map(|(id, _)| id).collect(),
        seeded,
        unbacked,
    })
}

/// The receipt already bound to `(client, key)`, whatever its target, so a
/// retained exact selector replays without a current catalog entry.
pub(super) fn binding(
    db: &Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
) -> Result<Option<MaintenanceOperationRecord>, CoreError> {
    let tx = sql(db.unchecked_transaction())?;
    authorize(&tx, context, dissect3d_api::RESOURCE_MANAGEMENT_GRANT)?;
    let id: Option<String> = sql(tx
        .query_row(
            "SELECT operation_id FROM core_operations
             WHERE client_id=?1 AND kind=?2 AND idempotency_key=?3",
            rusqlite::params![
                context.client_id.as_str(),
                dissect3d_api::MODELS_UNLOAD_KIND,
                key.as_str()
            ],
            |r| r.get(0),
        )
        .optional())?;
    id.map(|id| read_record(&tx, &id)).transpose()
}

/// Mark every unfinished receipt naming `allocation` as `running/phase`.
pub(super) fn release_phase(
    db: &mut Connection,
    allocation: &AllocationId,
    phase: UnloadPhase,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    if !matches!(phase, UnloadPhase::Unloading | UnloadPhase::Reclaiming) {
        return Err(CoreError::Conflict);
    }
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    sql(tx.execute(
        "UPDATE core_operations SET state='running',phase=?2,updated_at_ms=?3
         WHERE state IN ('queued','running') AND operation_id IN
            (SELECT operation_id FROM unload_operation_allocations WHERE allocation_id=?1)",
        rusqlite::params![allocation.as_str(), phase.as_str(), now_ms()?],
    ))?;
    control_commit(deadline)?;
    control_sql(tx.commit())
}

/// In the caller's release transaction: settle every unfinished receipt
/// naming `allocation`. One faulted member fails the receipt with that
/// member's reason; every member released succeeds it; otherwise it waits.
pub(super) fn settle_operations(
    tx: &Transaction<'_>,
    allocation: &AllocationId,
) -> Result<(), CoreError> {
    let operations: Vec<String> = {
        let mut statement = sql(tx.prepare(
            "SELECT o.operation_id FROM core_operations o
               JOIN unload_operation_allocations m ON m.operation_id=o.operation_id
             WHERE m.allocation_id=?1 AND o.state IN ('queued','running')
             ORDER BY o.operation_id",
        ))?;
        let rows = sql(statement.query_map([allocation.as_str()], |r| r.get(0)))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    let now = now_ms()?;
    for operation in operations {
        let members: Vec<(String, Option<String>)> = {
            let mut statement = sql(tx.prepare(
                "SELECT a.state,a.reason FROM unload_operation_allocations m
                   JOIN accelerator_allocations a ON a.allocation_id=m.allocation_id
                 WHERE m.operation_id=?1 ORDER BY a.allocation_id",
            ))?;
            let rows =
                sql(statement.query_map([operation.as_str()], |r| Ok((r.get(0)?, r.get(1)?))))?;
            sql(rows.collect::<rusqlite::Result<_>>())?
        };
        let failed = members
            .iter()
            .find(|(state, _)| state == "fault")
            .map(|(_, reason)| {
                reason
                    .clone()
                    .unwrap_or_else(|| "cleanup_unconfirmed".into())
            });
        let (state, phase, code) = match failed {
            Some(reason) => ("failed", UnloadPhase::Failed, Some(reason)),
            None if members.iter().all(|(state, _)| state == "released") => {
                ("succeeded", UnloadPhase::UnloadCommitted, None)
            }
            None => continue,
        };
        sql(tx.execute(
            "UPDATE core_operations SET state=?2,phase=?3,error_code=?4,updated_at_ms=?5
             WHERE operation_id=?1",
            rusqlite::params![operation, state, phase.as_str(), code, now],
        ))?;
    }
    Ok(())
}

/// Matching attempts that are executing (or canceling) now.
fn active_attempts(tx: &Transaction<'_>, matching: &UnloadMatch) -> Result<usize, CoreError> {
    let resolutions = resolutions(
        tx,
        "SELECT j.resolved_json FROM job_execution e JOIN jobs j ON j.job_id=e.job_id
         JOIN job_attempts a ON a.job_id=e.job_id
         WHERE e.state IN ('running','cancel_requested')",
    )?;
    Ok(resolutions
        .iter()
        .filter(|resolved| matches_support(resolved, matching))
        .count())
}

/// A matching hold whose cleanup is unresolved: a faulted or interrupted
/// standalone release, or an ended attempt whose cleanup is not confirmed.
fn unconfirmed(tx: &Transaction<'_>, matching: &UnloadMatch) -> Result<bool, CoreError> {
    let faulted: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM accelerator_allocations a
           WHERE a.origin='standalone' AND (?1 IS NULL OR a.model_id=?1)
             AND (a.state='fault' OR (a.state='held' AND EXISTS (
               SELECT 1 FROM unload_operation_allocations m
               JOIN core_operations o ON o.operation_id=m.operation_id
               WHERE m.allocation_id=a.allocation_id AND o.state='interrupted'))))",
        [matching.model_id.as_deref()],
        |r| r.get(0),
    ))?;
    if faulted {
        return Ok(true);
    }
    let ended = resolutions(
        tx,
        "SELECT j.resolved_json FROM job_execution e JOIN jobs j ON j.job_id=e.job_id
         JOIN job_attempts a ON a.job_id=e.job_id
         WHERE e.state NOT IN ('queued','running','cancel_requested')
           AND a.cleanup_status<>'confirmed'",
    )?;
    Ok(ended
        .iter()
        .any(|resolved| matches_support(resolved, matching)))
}

/// Held standalone grants of the target, each with whether its release has
/// been claimed. A receipt failing on another member leaves this claim intact.
fn held_members(
    tx: &Transaction<'_>,
    matching: &UnloadMatch,
    limit: usize,
) -> Result<Vec<(AllocationId, bool)>, CoreError> {
    let mut statement = sql(tx.prepare(
        "SELECT a.allocation_id, EXISTS(SELECT 1 FROM unload_operation_allocations m
              WHERE m.allocation_id=a.allocation_id)
         FROM accelerator_allocations a
         WHERE a.origin='standalone' AND a.state='held' AND (?1 IS NULL OR a.model_id=?1)
         ORDER BY a.allocation_id LIMIT ?2",
    ))?;
    let rows = sql(statement.query_map(
        rusqlite::params![
            matching.model_id.as_deref(),
            limit
                .checked_add(1)
                .and_then(|n| i64::try_from(n).ok())
                .ok_or(CoreError::LimitReached)?
        ],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
    ))?;
    let raw: Vec<(String, bool)> = sql(rows.collect::<rusqlite::Result<_>>())?;
    raw.into_iter()
        .map(|(id, claimed)| {
            Ok((
                AllocationId::parse(&id).ok_or(CoreError::InvalidStore)?,
                claimed,
            ))
        })
        .collect()
}

fn resolutions(tx: &Transaction<'_>, query: &str) -> Result<Vec<String>, CoreError> {
    let mut statement = sql(tx.prepare(query))?;
    let rows = sql(statement.query_map([], |r| r.get(0)))?;
    sql(rows.collect::<rusqlite::Result<_>>())
}

/// A job serves the target if the target is everything or its captured
/// resolution names the target's support. An unreadable resolution matches:
/// protection fails closed.
fn matches_support(resolved: &str, matching: &UnloadMatch) -> bool {
    let Some(wanted) = matching.support_ref.as_deref() else {
        return true;
    };
    serde_json::from_str::<dissect3d_api::ResolvedJob>(resolved)
        .map(|job| job.selection.support_ref == wanted)
        .unwrap_or(true)
}
