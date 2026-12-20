//! Exclusive removal claims and atomic Phase-2 settlement.

use super::*;

/// Record the filesystem failure of the operation bound to this claim and
/// drop that claim in one token-checked transaction.
///
/// A stale claim token is refused (`Conflict`) and changes nothing, so a
/// former owner can never settle or release another owner's work. The target
/// stays `deleting`: later recovery may remove the files and release the
/// charge, but it can never rewrite this terminal receipt.
pub(super) fn fail_result_delete_claim(
    connection: &mut Connection,
    claim_token: &str,
    result_id: &str,
    error_code: &'static str,
) -> Result<(), CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    require_claim(&tx, "result", result_id, claim_token)?;
    let now = now_ms()?;
    tx.execute(
        "UPDATE core_operations SET state='failed', phase='failed', error_code=?2,
                updated_at_ms=max(updated_at_ms,?3)
         WHERE kind='results.delete' AND state IN ('queued','running')
           AND target_json IS NOT NULL
           AND json_extract(target_json,'$.result_id')=?1",
        rusqlite::params![result_id, error_code, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    let removed = tx
        .execute(
            "DELETE FROM storage_delete_claims
             WHERE target_kind='result' AND target_id=?1 AND claim_token=?2",
            rusqlite::params![result_id, claim_token],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    if removed != 1 {
        return Err(CoreError::Conflict);
    }
    tx.commit().map_err(|_| CoreError::StoreUnavailable)
}

/// Record the filesystem failure of the operation bound to this input claim
/// and drop that claim in one token-checked transaction. Preserves an already
/// terminal (`interrupted`/`failed`) receipt and leaves the input `deleting`.
pub(super) fn fail_input_delete_claim(
    connection: &mut Connection,
    claim_token: &str,
    input_id: &InputId,
    error_code: &'static str,
) -> Result<(), CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    require_claim(&tx, "input", input_id.as_str(), claim_token)?;
    let operation_id: Option<String> = tx
        .query_row(
            "SELECT deleting_operation_id FROM captured_inputs
             WHERE input_id=?1 AND cleanup_state='deleting'
               AND deleting_operation_id IS NOT NULL",
            [input_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let Some(operation_id) = operation_id else {
        return Err(CoreError::Conflict);
    };
    let now = now_ms()?;
    tx.execute(
        "UPDATE core_operations SET state='failed', phase='failed', error_code=?2,
                updated_at_ms=max(updated_at_ms,?3)
         WHERE operation_id=?1 AND kind='storage.inputs.delete'
           AND state IN ('queued','running')",
        rusqlite::params![operation_id, error_code, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    let removed = tx
        .execute(
            "DELETE FROM storage_delete_claims
             WHERE target_kind='input' AND target_id=?1 AND claim_token=?2",
            rusqlite::params![input_id.as_str(), claim_token],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    if removed != 1 {
        return Err(CoreError::Conflict);
    }
    tx.commit().map_err(|_| CoreError::StoreUnavailable)
}

/// Claim one `deleting` result for Phase 2 (the same path for live execution
/// and recovery). `None` means another claimant already owns it or the target
/// is no longer `deleting`.
pub(super) fn claim_deleting_result(
    connection: &mut Connection,
    result_id: &str,
) -> Result<Option<ResultDeleteClaim>, CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    let claim = insert_result_claim(&tx, result_id)?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok(claim)
}

fn insert_result_claim(
    tx: &Transaction<'_>,
    result_id: &str,
) -> Result<Option<ResultDeleteClaim>, CoreError> {
    let deletion_state: Option<String> = tx
        .query_row(
            "SELECT deletion_state FROM results WHERE result_id=?1",
            [result_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    if deletion_state.as_deref() != Some("deleting") {
        return Ok(None);
    }
    let token = random_id("cld_")?;
    let inserted = tx
        .execute(
            "INSERT INTO storage_delete_claims(target_kind,target_id,claim_token,claimed_at_ms)
             VALUES('result',?1,?2,?3)
             ON CONFLICT(target_kind,target_id) DO NOTHING",
            rusqlite::params![result_id, token, now_ms()?],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    if inserted != 1 {
        return Ok(None);
    }
    let objects = {
        let mut statement = tx
            .prepare("SELECT object_name FROM result_files WHERE result_id=?1 ORDER BY object_name")
            .map_err(|_| CoreError::StoreUnavailable)?;
        let rows = statement
            .query_map([result_id], |row| row.get::<_, String>(0))
            .map_err(|_| CoreError::StoreUnavailable)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| CoreError::StoreUnavailable)?
    };
    Ok(Some(ResultDeleteClaim {
        claim_token: token,
        result_id: result_id.to_owned(),
        objects,
    }))
}

pub(super) fn claim_deleting_results(
    connection: &mut Connection,
    after_id: Option<&str>,
) -> Result<Vec<ResultDeleteClaim>, CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    let ids = {
        let mut statement = tx
            .prepare(
                "SELECT r.result_id FROM results r
                 WHERE r.deletion_state='deleting'
                   AND NOT EXISTS (
                       SELECT 1 FROM storage_delete_claims c
                       WHERE c.target_kind='result' AND c.target_id=r.result_id
                   )
                   AND r.result_id > ?2
                 ORDER BY r.result_id LIMIT ?1",
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        let rows = statement
            .query_map(
                rusqlite::params![MAX_RECOVERY_CLAIM_BATCH, after_id.unwrap_or("")],
                |row| row.get::<_, String>(0),
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| CoreError::StoreUnavailable)?
    };
    let mut claims = Vec::with_capacity(ids.len());
    for result_id in ids {
        if let Some(claim) = insert_result_claim(&tx, &result_id)? {
            claims.push(claim);
        }
    }
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok(claims)
}

/// Claim one explicitly `deleting` captured input. TTL cleanup rows have no
/// `deleting_operation_id` and never enter this claim path.
pub(super) fn claim_deleting_input(
    connection: &mut Connection,
    input_id: &InputId,
) -> Result<Option<InputDeleteClaim>, CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    let claim = insert_input_claim(&tx, input_id)?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok(claim)
}

fn insert_input_claim(
    tx: &Transaction<'_>,
    input_id: &InputId,
) -> Result<Option<InputDeleteClaim>, CoreError> {
    let cleanup_state: Option<String> = tx
        .query_row(
            "SELECT cleanup_state FROM captured_inputs
             WHERE input_id=?1 AND deleting_operation_id IS NOT NULL",
            [input_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    if cleanup_state.as_deref() != Some("deleting") {
        return Ok(None);
    }
    let token = random_id("cld_")?;
    let inserted = tx
        .execute(
            "INSERT INTO storage_delete_claims(target_kind,target_id,claim_token,claimed_at_ms)
             VALUES('input',?1,?2,?3)
             ON CONFLICT(target_kind,target_id) DO NOTHING",
            rusqlite::params![input_id.as_str(), token, now_ms()?],
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    if inserted != 1 {
        return Ok(None);
    }
    Ok(Some(InputDeleteClaim {
        claim_token: token,
        input_id: input_id.clone(),
    }))
}

pub(super) fn claim_deleting_inputs(
    connection: &mut Connection,
    after_id: Option<&str>,
) -> Result<Vec<InputDeleteClaim>, CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    let raw_ids = {
        let mut statement = tx
            .prepare(
                "SELECT c.input_id FROM captured_inputs c
                 WHERE c.cleanup_state='deleting'
                   AND c.deleting_operation_id IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM storage_delete_claims k
                       WHERE k.target_kind='input' AND k.target_id=c.input_id
                   )
                   AND c.input_id > ?2
                 ORDER BY c.input_id LIMIT ?1",
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        let rows = statement
            .query_map(
                rusqlite::params![MAX_RECOVERY_CLAIM_BATCH, after_id.unwrap_or("")],
                |row| row.get::<_, String>(0),
            )
            .map_err(|_| CoreError::StoreUnavailable)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| CoreError::StoreUnavailable)?
    };
    let mut claims = Vec::with_capacity(raw_ids.len());
    for raw_id in raw_ids {
        let input_id = InputId::parse(raw_id).map_err(|_| CoreError::InvalidStore)?;
        if let Some(claim) = insert_input_claim(&tx, &input_id)? {
            claims.push(claim);
        }
    }
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok(claims)
}

/// Verify that `claim_token` still owns this target inside the confirming
/// transaction; a stale owner must never settle another claimant's work.
fn require_claim(
    tx: &Transaction<'_>,
    target_kind: &str,
    target_id: &str,
    claim_token: &str,
) -> Result<(), CoreError> {
    let owned: Option<String> = tx
        .query_row(
            "SELECT claim_token FROM storage_delete_claims
             WHERE target_kind=?1 AND target_id=?2",
            rusqlite::params![target_kind, target_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    if owned.as_deref() != Some(claim_token) {
        return Err(CoreError::Conflict);
    }
    Ok(())
}

/// Confirm durable result-file removal, release its byte charge, settle the
/// applicable live receipt, and drop the claim in one transaction. An
/// `interrupted` or `failed` receipt is preserved unchanged.
pub(super) fn confirm_deleting_result_removed(
    connection: &mut Connection,
    claim_token: &str,
    result_id: &str,
) -> Result<(), CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    require_claim(&tx, "result", result_id, claim_token)?;
    let now = now_ms()?;
    tx.execute(
        "UPDATE results SET deletion_state='deleted', deleted_at_ms=coalesce(deleted_at_ms,?2)
         WHERE result_id=?1 AND deletion_state='deleting'",
        rusqlite::params![result_id, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.execute(
        "UPDATE publication_allocations SET state='deleted', updated_at_ms=max(updated_at_ms,?2)
         WHERE result_id=?1 AND state='deleting'",
        rusqlite::params![result_id, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.execute(
        "UPDATE core_operations SET state='succeeded', phase='delete_committed',
                updated_at_ms=max(updated_at_ms,?2)
         WHERE kind='results.delete' AND state IN ('queued','running')
           AND target_json IS NOT NULL
           AND json_extract(target_json,'$.result_id')=?1",
        rusqlite::params![result_id, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.execute(
        "DELETE FROM storage_delete_claims WHERE target_kind='result' AND target_id=?1
           AND claim_token=?2",
        rusqlite::params![result_id, claim_token],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)
}

/// Confirm durable input-file removal, release its byte charge, settle the
/// live receipt bound to `deleting_operation_id`, and drop the claim in one
/// transaction. An `interrupted` receipt is preserved unchanged.
pub(super) fn confirm_deleting_input_removed(
    connection: &mut Connection,
    claim_token: &str,
    input_id: &InputId,
) -> Result<(), CoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    require_claim(&tx, "input", input_id.as_str(), claim_token)?;
    let operation_id: Option<String> = tx
        .query_row(
            "SELECT deleting_operation_id FROM captured_inputs
             WHERE input_id=?1 AND cleanup_state='deleting'
               AND deleting_operation_id IS NOT NULL",
            [input_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let Some(operation_id) = operation_id else {
        return Err(CoreError::Conflict);
    };
    let now = now_ms()?;
    tx.execute(
        "UPDATE captured_inputs
         SET cleanup_state='deleted', deleted_at_ms=coalesce(deleted_at_ms,?2)
         WHERE input_id=?1 AND cleanup_state='deleting' AND deleting_operation_id IS NOT NULL",
        rusqlite::params![input_id.as_str(), now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.execute(
        "UPDATE core_operations SET state='succeeded', phase='delete_committed',
                updated_at_ms=max(updated_at_ms,?2)
         WHERE operation_id=?1 AND kind='storage.inputs.delete'
           AND state IN ('queued','running')",
        rusqlite::params![operation_id, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.execute(
        "DELETE FROM storage_delete_claims WHERE target_kind='input' AND target_id=?1
           AND claim_token=?2",
        rusqlite::params![input_id.as_str(), claim_token],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)
}
