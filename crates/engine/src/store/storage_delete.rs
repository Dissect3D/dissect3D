//! Actor-owned durable two-phase deletion ledger for published results and
//! captured inputs (`results.delete`, `storage.inputs.delete`).
//!
//! Phase 1 commits the `core_operations` row (`queued`/`accepted`) and marks
//! the target durably `deleting` in one `IMMEDIATE` transaction before any
//! external file is touched. Phase 2 commits `deleting → deleted` and releases
//! storage byte charges only after the caller confirms durable file removal.
//! Refusals (`409 reference_protected`, `404 not_found`, `403 forbidden`) leave
//! the `Idempotency-Key` unbound and create zero operation rows.

use super::inputs::InputPinCounts;
use super::results::generated_name;
use super::*;
use dissect3d_api::{
    INPUTS_DELETE_GRANT, RESULTS_DELETE_GRANT, RESULTS_DELETE_KIND, STORAGE_INPUTS_DELETE_KIND,
    StorageDeleteOperationReceipt, StorageDeleteOperationSnapshot, StorageDeleteTarget,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use subtle::ConstantTimeEq;

mod claims;
use claims::{
    claim_deleting_input, claim_deleting_inputs, claim_deleting_result, claim_deleting_results,
    confirm_deleting_input_removed, confirm_deleting_result_removed, fail_input_delete_claim,
    fail_result_delete_claim,
};

pub(crate) const MAX_RECOVERY_CLAIM_BATCH: i64 = 64;

/// Typed Store-layer failure for `results.delete` and `storage.inputs.delete`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageDeleteError {
    Unauthorized,
    NotFound,
    IdempotencyConflict,
    ReferenceProtected {
        reason: &'static str,
        blocking_job_count: u64,
        retryable: bool,
    },
    Busy,
    LimitReached,
    StoreUnavailable,
    InvalidStore,
}

impl From<CoreError> for StorageDeleteError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Unauthorized => Self::Unauthorized,
            CoreError::NotFound => Self::NotFound,
            CoreError::Conflict => Self::IdempotencyConflict,
            CoreError::Busy => Self::Busy,
            CoreError::LimitReached => Self::LimitReached,
            CoreError::InvalidStore | CoreError::StoreIncompatible => Self::InvalidStore,
            _ => Self::StoreUnavailable,
        }
    }
}

/// Phase-1 result returned to the storage-lifecycle service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeleteAccepted {
    pub(crate) receipt: StorageDeleteOperationReceipt,
    /// When `true`, the service must execute Phase-2 external file removal
    /// and settle it through the Store. When `false`, the operation was either
    /// an exact replay or settled immediately as `succeeded`/`already_deleted`.
    pub(crate) execute_phase2: bool,
}

/// Exclusive Phase-2 ownership of one `deleting` result.
///
/// A claim is acquired through the Store actor by either the live request
/// worker or recovery; only the holder may remove files or confirm removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResultDeleteClaim {
    pub(crate) claim_token: String,
    pub(crate) result_id: String,
    pub(crate) objects: Vec<String>,
}

/// Exclusive Phase-2 ownership of one explicitly `deleting` captured input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InputDeleteClaim {
    pub(crate) claim_token: String,
    pub(crate) input_id: InputId,
}

pub(super) enum StorageDeleteCommand {
    Begin {
        auth: AuthContext,
        key: IdempotencyKey,
        target: StorageDeleteTarget,
        phase2_slot_reserved: bool,
        reply: SyncSender<Result<DeleteAccepted, StorageDeleteError>>,
    },
    ClaimResult {
        result_id: String,
        reply: SyncSender<Result<Option<ResultDeleteClaim>, CoreError>>,
    },
    ClaimInput {
        input_id: InputId,
        reply: SyncSender<Result<Option<InputDeleteClaim>, CoreError>>,
    },
    ConfirmResult {
        claim_token: String,
        result_id: String,
        reply: SyncSender<Result<(), CoreError>>,
    },
    FailResultClaim {
        claim_token: String,
        result_id: String,
        error_code: &'static str,
        reply: SyncSender<Result<(), CoreError>>,
    },
    ConfirmInput {
        claim_token: String,
        input_id: InputId,
        reply: SyncSender<Result<(), CoreError>>,
    },
    FailInputClaim {
        claim_token: String,
        input_id: InputId,
        error_code: &'static str,
        reply: SyncSender<Result<(), CoreError>>,
    },
    ClaimDeletingResults {
        after_id: Option<String>,
        reply: SyncSender<Result<Vec<ResultDeleteClaim>, CoreError>>,
    },
    ClaimDeletingInputs {
        after_id: Option<String>,
        reply: SyncSender<Result<Vec<InputDeleteClaim>, CoreError>>,
    },
}

impl StorageDeleteCommand {
    /// True for the transactions that confirm Phase-2 removal (settlement).
    #[cfg(all(test, feature = "test-support"))]
    pub(super) fn is_settlement(&self) -> bool {
        matches!(self, Self::ConfirmResult { .. } | Self::ConfirmInput { .. })
    }

    /// Answer a failed settlement as if the Store transaction rolled back.
    #[cfg(all(test, feature = "test-support"))]
    pub(super) fn reply_settlement_failure(self) {
        match self {
            Self::ConfirmResult { reply, .. } | Self::ConfirmInput { reply, .. } => {
                let _ = reply.send(Err(CoreError::StoreUnavailable));
            }
            _ => {}
        }
    }
}

pub(super) fn handle(
    connection: &mut Connection,
    command: StorageDeleteCommand,
    stopping: bool,
    shutdown_expired: bool,
    pin_counts: &InputPinCounts,
) {
    match command {
        StorageDeleteCommand::Begin {
            auth,
            key,
            target,
            phase2_slot_reserved,
            reply,
        } => {
            let admission = DeleteAdmission {
                stopping,
                phase2_slot_reserved,
            };
            let result = match target {
                StorageDeleteTarget::Result { result_id } => {
                    begin_result_delete(connection, &auth, &key, &result_id, admission)
                }
                StorageDeleteTarget::Input { input_id } => {
                    begin_input_delete(connection, &auth, &key, &input_id, admission, pin_counts)
                }
            };
            let _ = reply.send(result);
        }
        // A live owner of already-accepted work may still claim during the
        // shutdown drain, until the shared deadline. Recovery uses the batch
        // claim commands below and is refused as soon as shutdown starts.
        StorageDeleteCommand::ClaimResult { result_id, reply } => {
            let _ = reply.send(if shutdown_expired {
                Ok(None)
            } else {
                claim_deleting_result(connection, &result_id)
            });
        }
        StorageDeleteCommand::ClaimInput { input_id, reply } => {
            let _ = reply.send(if shutdown_expired {
                Ok(None)
            } else {
                claim_deleting_input(connection, &input_id)
            });
        }
        StorageDeleteCommand::ConfirmResult {
            claim_token,
            result_id,
            reply,
        } => {
            let _ = reply.send(confirm_deleting_result_removed(
                connection,
                &claim_token,
                &result_id,
            ));
        }

        StorageDeleteCommand::FailResultClaim {
            claim_token,
            result_id,
            error_code,
            reply,
        } => {
            let _ = reply.send(fail_result_delete_claim(
                connection,
                &claim_token,
                &result_id,
                error_code,
            ));
        }
        StorageDeleteCommand::ConfirmInput {
            claim_token,
            input_id,
            reply,
        } => {
            let _ = reply.send(confirm_deleting_input_removed(
                connection,
                &claim_token,
                &input_id,
            ));
        }

        StorageDeleteCommand::FailInputClaim {
            claim_token,
            input_id,
            error_code,
            reply,
        } => {
            let _ = reply.send(fail_input_delete_claim(
                connection,
                &claim_token,
                &input_id,
                error_code,
            ));
        }
        StorageDeleteCommand::ClaimDeletingResults { after_id, reply } => {
            let _ = reply.send(if stopping || shutdown_expired {
                Ok(Vec::new())
            } else {
                claim_deleting_results(connection, after_id.as_deref())
            });
        }
        StorageDeleteCommand::ClaimDeletingInputs { after_id, reply } => {
            let _ = reply.send(if stopping || shutdown_expired {
                Ok(Vec::new())
            } else {
                claim_deleting_inputs(connection, after_id.as_deref())
            });
        }
    }
}

impl Store {
    pub(crate) fn begin_storage_delete(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        target: StorageDeleteTarget,
        phase2_slot_reserved: bool,
    ) -> Result<DeleteAccepted, StorageDeleteError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::Begin {
                auth,
                key,
                target,
                phase2_slot_reserved,
                reply,
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn begin_result_delete(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        result_id: String,
    ) -> Result<DeleteAccepted, StorageDeleteError> {
        self.begin_storage_delete(auth, key, StorageDeleteTarget::Result { result_id }, true)
    }

    pub(crate) fn claim_deleting_result(
        &self,
        result_id: String,
    ) -> Result<Option<ResultDeleteClaim>, CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ClaimResult { result_id, reply })
        })
    }

    pub(crate) fn claim_deleting_input(
        &self,
        input_id: InputId,
    ) -> Result<Option<InputDeleteClaim>, CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ClaimInput { input_id, reply })
        })
    }

    pub(crate) fn confirm_deleting_result_removed(
        &self,
        claim: &ResultDeleteClaim,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ConfirmResult {
                claim_token: claim.claim_token.clone(),
                result_id: claim.result_id.clone(),
                reply,
            })
        })
    }

    pub(crate) fn fail_result_delete_claim(
        &self,
        claim: &ResultDeleteClaim,
        error_code: &'static str,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::FailResultClaim {
                claim_token: claim.claim_token.clone(),
                result_id: claim.result_id.clone(),
                error_code,
                reply,
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn begin_input_delete(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        input_id: String,
    ) -> Result<DeleteAccepted, StorageDeleteError> {
        self.begin_storage_delete(auth, key, StorageDeleteTarget::Input { input_id }, true)
    }

    pub(crate) fn confirm_deleting_input_removed(
        &self,
        claim: &InputDeleteClaim,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ConfirmInput {
                claim_token: claim.claim_token.clone(),
                input_id: claim.input_id.clone(),
                reply,
            })
        })
    }

    pub(crate) fn fail_input_delete_claim(
        &self,
        claim: &InputDeleteClaim,
        error_code: &'static str,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::FailInputClaim {
                claim_token: claim.claim_token.clone(),
                input_id: claim.input_id.clone(),
                error_code,
                reply,
            })
        })
    }

    pub(crate) fn claim_deleting_results(
        &self,
        after_id: Option<String>,
    ) -> Result<Vec<ResultDeleteClaim>, CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ClaimDeletingResults { after_id, reply })
        })
    }

    pub(crate) fn claim_deleting_inputs(
        &self,
        after_id: Option<String>,
    ) -> Result<Vec<InputDeleteClaim>, CoreError> {
        self.request(|reply| {
            Command::StorageDelete(StorageDeleteCommand::ClaimDeletingInputs { after_id, reply })
        })
    }

    #[cfg(test)]
    pub(crate) fn show_storage_delete_operation(
        &self,
        auth: AuthContext,
        operation_id: OperationId,
    ) -> Result<StorageDeleteOperationSnapshot, CoreError> {
        match self.show_maintenance_operation(&auth, operation_id)? {
            super::operations::StoredOperation::StorageDelete(snapshot) => Ok(snapshot),
            _ => Err(CoreError::NotFound),
        }
    }
}

pub(super) fn stored_target(kind: &str, json: &str) -> Result<StorageDeleteTarget, CoreError> {
    let target: StorageDeleteTarget =
        dissect3d_api::decode_json(json.as_bytes()).map_err(|_| CoreError::InvalidStore)?;
    if target.operation_kind() != kind
        || !match &target {
            StorageDeleteTarget::Result { result_id } => generated_name(result_id, "res_"),
            StorageDeleteTarget::Input { input_id } => InputId::parse(input_id).is_ok(),
        }
    {
        return Err(CoreError::InvalidStore);
    }
    Ok(target)
}

fn result_delete_fingerprint(result_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"results-delete-v1\n");
    hasher.update(result_id.as_bytes());
    hasher.update(b"\n");
    hasher.finalize().into()
}

fn input_delete_fingerprint(input_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"storage-inputs-delete-v1\n");
    hasher.update(input_id.as_bytes());
    hasher.update(b"\n");
    hasher.finalize().into()
}

struct BindingRow {
    op_id: String,
    fp: Vec<u8>,
    state: String,
    phase: String,
    created_at_ms: i64,
    updated_at_ms: i64,
    target_json: Option<String>,
}

fn check_existing_binding(
    tx: &Transaction<'_>,
    client_id: &ClientId,
    kind: &str,
    key: &IdempotencyKey,
    expected_fp: &[u8; 32],
) -> Result<Option<StorageDeleteOperationReceipt>, StorageDeleteError> {
    let row = tx
        .query_row(
            "SELECT operation_id, fingerprint, state, phase, created_at_ms, updated_at_ms, target_json
             FROM core_operations
             WHERE client_id=?1 AND kind=?2 AND idempotency_key=?3",
            rusqlite::params![client_id.as_str(), kind, key.as_str()],
            |r| {
                Ok(BindingRow {
                    op_id: r.get(0)?,
                    fp: r.get(1)?,
                    state: r.get(2)?,
                    phase: r.get(3)?,
                    created_at_ms: r.get(4)?,
                    updated_at_ms: r.get(5)?,
                    target_json: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let Some(BindingRow {
        op_id,
        fp,
        state,
        phase,
        created_at_ms,
        updated_at_ms,
        target_json,
    }) = row
    else {
        return Ok(None);
    };
    let stored_fp: [u8; 32] = fp
        .try_into()
        .map_err(|_| StorageDeleteError::InvalidStore)?;
    if stored_fp.ct_eq(expected_fp).unwrap_u8() != 1 {
        return Err(StorageDeleteError::IdempotencyConflict);
    }
    let target_json = target_json.ok_or(StorageDeleteError::InvalidStore)?;
    let target = stored_target(kind, &target_json).map_err(|_| StorageDeleteError::InvalidStore)?;
    Ok(Some(StorageDeleteOperationReceipt {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        operation_id: OperationId::parse(op_id).map_err(|_| StorageDeleteError::InvalidStore)?,
        kind: kind.to_owned(),
        target,
        state: parse_operation_state(&state).map_err(|_| StorageDeleteError::InvalidStore)?,
        phase,
        accepted: true,
        replayed: true,
        created_at_ms: ts_from_i64(created_at_ms)?,
        updated_at_ms: ts_from_i64(updated_at_ms)?,
    }))
}

fn check_operation_capacity(tx: &Transaction<'_>) -> Result<(), StorageDeleteError> {
    let count: i64 = tx
        .query_row("SELECT count(*) FROM core_operations", [], |r| r.get(0))
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    if count >= MAX_CORE_OPERATION_ROWS {
        return Err(StorageDeleteError::LimitReached);
    }
    Ok(())
}

struct DeleteAdmission {
    stopping: bool,
    phase2_slot_reserved: bool,
}

fn begin_result_delete(
    connection: &mut Connection,
    auth: &AuthContext,
    key: &IdempotencyKey,
    result_id: &str,
    admission: DeleteAdmission,
) -> Result<DeleteAccepted, StorageDeleteError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    require_active_grant(&tx, auth, RESULTS_DELETE_GRANT)?;

    let fp = result_delete_fingerprint(result_id);
    if let Some(receipt) =
        check_existing_binding(&tx, &auth.client_id, RESULTS_DELETE_KIND, key, &fp)?
    {
        tx.commit()
            .map_err(|_| StorageDeleteError::StoreUnavailable)?;
        return Ok(DeleteAccepted {
            receipt,
            execute_phase2: false,
        });
    }
    if admission.stopping {
        return Err(StorageDeleteError::Busy);
    }
    if !generated_name(result_id, "res_") {
        return Err(StorageDeleteError::NotFound);
    }

    let deletion_state: Option<String> = tx
        .query_row(
            "SELECT r.deletion_state FROM results r
             JOIN jobs j USING(job_id)
             WHERE r.result_id=?1 AND j.client_id=?2",
            rusqlite::params![result_id, auth.client_id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let Some(deletion_state) = deletion_state else {
        return Err(StorageDeleteError::NotFound);
    };

    if deletion_state == "deleting" {
        return Err(StorageDeleteError::ReferenceProtected {
            reason: "deletion_in_progress",
            blocking_job_count: 0,
            retryable: true,
        });
    }

    if deletion_state == "active" && !admission.phase2_slot_reserved {
        return Err(StorageDeleteError::Busy);
    }
    check_operation_capacity(&tx)?;
    let identity = read_identity(&tx)?;
    let op_id =
        OperationId::parse(random_id("op_")?).map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let now = now_ms()?;
    let target = StorageDeleteTarget::Result {
        result_id: result_id.to_owned(),
    };
    let target_json =
        serde_json::to_string(&target).map_err(|_| StorageDeleteError::StoreUnavailable)?;

    let (state, phase, execute_phase2) = match deletion_state.as_str() {
        "deleted" => (OperationState::Succeeded, "already_deleted", false),
        "active" => (OperationState::Queued, "accepted", true),
        _ => return Err(StorageDeleteError::InvalidStore),
    };

    tx.execute(
        "INSERT INTO core_operations(
            operation_id, client_id, idempotency_key, kind, instance_id, fingerprint,
            state, phase, created_at_ms, updated_at_ms, error_code, target_json
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,NULL,?10)",
        rusqlite::params![
            op_id.as_str(),
            auth.client_id.as_str(),
            key.as_str(),
            RESULTS_DELETE_KIND,
            identity.instance_id.as_str(),
            fp.as_slice(),
            operation_state_str(state),
            phase,
            now,
            target_json,
        ],
    )
    .map_err(|_| StorageDeleteError::StoreUnavailable)?;

    if execute_phase2 {
        tx.execute(
            "UPDATE results SET deletion_state='deleting' WHERE result_id=?1 AND deletion_state='active'",
            [result_id],
        )
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
        tx.execute(
            "UPDATE publication_allocations SET state='deleting', updated_at_ms=max(updated_at_ms,?2)
             WHERE result_id=?1 AND state='published'",
            rusqlite::params![result_id, now],
        )
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    }

    tx.commit()
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let ts = ts_from_i64(now)?;
    Ok(DeleteAccepted {
        receipt: StorageDeleteOperationReceipt {
            api_version: dissect3d_api::API_VERSION.to_owned(),
            operation_id: op_id,
            kind: RESULTS_DELETE_KIND.to_owned(),
            target,
            state,
            phase: phase.to_owned(),
            accepted: true,
            replayed: false,
            created_at_ms: ts,
            updated_at_ms: ts,
        },
        execute_phase2,
    })
}

fn begin_input_delete(
    connection: &mut Connection,
    auth: &AuthContext,
    key: &IdempotencyKey,
    raw_input_id: &str,
    admission: DeleteAdmission,
    pin_counts: &InputPinCounts,
) -> Result<DeleteAccepted, StorageDeleteError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    require_active_grant(&tx, auth, INPUTS_DELETE_GRANT)?;

    let fp = input_delete_fingerprint(raw_input_id);
    if let Some(receipt) =
        check_existing_binding(&tx, &auth.client_id, STORAGE_INPUTS_DELETE_KIND, key, &fp)?
    {
        tx.commit()
            .map_err(|_| StorageDeleteError::StoreUnavailable)?;
        return Ok(DeleteAccepted {
            receipt,
            execute_phase2: false,
        });
    }
    if admission.stopping {
        return Err(StorageDeleteError::Busy);
    }
    let Ok(input_id) = InputId::parse(raw_input_id.to_owned()) else {
        return Err(StorageDeleteError::NotFound);
    };

    let cleanup_state: Option<String> = tx
        .query_row(
            "SELECT cleanup_state FROM captured_inputs
             WHERE input_id=?1 AND client_id=?2",
            rusqlite::params![input_id.as_str(), auth.client_id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let Some(cleanup_state) = cleanup_state else {
        return Err(StorageDeleteError::NotFound);
    };

    if cleanup_state == "deleting" {
        return Err(StorageDeleteError::ReferenceProtected {
            reason: "deletion_in_progress",
            blocking_job_count: 0,
            retryable: true,
        });
    }

    if cleanup_state == "complete" {
        // Check active in-process admission validation pin first.
        if pin_counts
            .get(input_id.as_str())
            .is_some_and(|count| count.load(Ordering::Acquire) != 0)
        {
            return Err(StorageDeleteError::ReferenceProtected {
                reason: "active_submission_pin",
                blocking_job_count: 0,
                retryable: false,
            });
        }
        // Check any nonterminal referencing job.
        let nonterminal: i64 = tx
            .query_row(
                "SELECT count(*) FROM job_inputs ji
                 JOIN job_execution e USING(job_id)
                 WHERE ji.input_id=?1
                   AND e.state IN ('queued','running','cancel_requested')",
                [input_id.as_str()],
                |r| r.get(0),
            )
            .map_err(|_| StorageDeleteError::StoreUnavailable)?;
        if nonterminal > 0 {
            return Err(StorageDeleteError::ReferenceProtected {
                reason: "nonterminal_job_reference",
                blocking_job_count: u64::try_from(nonterminal).unwrap_or(0),
                retryable: false,
            });
        }
        // Check unresolved attempt cleanup on any referencing job.
        let unresolved_cleanup: i64 = tx
            .query_row(
                "SELECT count(*) FROM job_inputs ji
                 JOIN job_execution e USING(job_id)
                 WHERE ji.input_id=?1
                   AND (e.cleanup_status IN ('pending','fault')
                        OR EXISTS(SELECT 1 FROM job_attempts a
                                  WHERE a.job_id=ji.job_id
                                    AND a.cleanup_status IN ('pending','fault')))",
                [input_id.as_str()],
                |r| r.get(0),
            )
            .map_err(|_| StorageDeleteError::StoreUnavailable)?;
        if unresolved_cleanup > 0 {
            return Err(StorageDeleteError::ReferenceProtected {
                reason: "cleanup_unconfirmed",
                blocking_job_count: u64::try_from(unresolved_cleanup).unwrap_or(0),
                retryable: false,
            });
        }
    } else if cleanup_state != "deleted" {
        return Err(StorageDeleteError::InvalidStore);
    }

    if cleanup_state == "complete" && !admission.phase2_slot_reserved {
        return Err(StorageDeleteError::Busy);
    }
    check_operation_capacity(&tx)?;
    let identity = read_identity(&tx)?;
    let op_id =
        OperationId::parse(random_id("op_")?).map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let now = now_ms()?;
    let target = StorageDeleteTarget::Input {
        input_id: input_id.as_str().to_owned(),
    };
    let target_json =
        serde_json::to_string(&target).map_err(|_| StorageDeleteError::StoreUnavailable)?;

    let (state, phase, execute_phase2) = if cleanup_state == "deleted" {
        (OperationState::Succeeded, "already_deleted", false)
    } else {
        (OperationState::Queued, "accepted", true)
    };

    tx.execute(
        "INSERT INTO core_operations(
            operation_id, client_id, idempotency_key, kind, instance_id, fingerprint,
            state, phase, created_at_ms, updated_at_ms, error_code, target_json
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,NULL,?10)",
        rusqlite::params![
            op_id.as_str(),
            auth.client_id.as_str(),
            key.as_str(),
            STORAGE_INPUTS_DELETE_KIND,
            identity.instance_id.as_str(),
            fp.as_slice(),
            operation_state_str(state),
            phase,
            now,
            target_json,
        ],
    )
    .map_err(|_| StorageDeleteError::StoreUnavailable)?;

    if execute_phase2 {
        tx.execute(
            "UPDATE captured_inputs
             SET cleanup_state='deleting', deleting_operation_id=?2
             WHERE input_id=?1 AND cleanup_state='complete'",
            rusqlite::params![input_id.as_str(), op_id.as_str()],
        )
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    }

    tx.commit()
        .map_err(|_| StorageDeleteError::StoreUnavailable)?;
    let ts = ts_from_i64(now)?;
    Ok(DeleteAccepted {
        receipt: StorageDeleteOperationReceipt {
            api_version: dissect3d_api::API_VERSION.to_owned(),
            operation_id: op_id,
            kind: STORAGE_INPUTS_DELETE_KIND.to_owned(),
            target,
            state,
            phase: phase.to_owned(),
            accepted: true,
            replayed: false,
            created_at_ms: ts,
            updated_at_ms: ts,
        },
        execute_phase2,
    })
}

struct OperationRow {
    kind: String,
    state: String,
    phase: String,
    created_at_ms: i64,
    updated_at_ms: i64,
    error: Option<String>,
    target_json: Option<String>,
}

pub(super) fn show_operation(
    connection: &Connection,
    auth: &AuthContext,
    operation_id: &OperationId,
) -> Result<StorageDeleteOperationSnapshot, CoreError> {
    require_active_grant(connection, auth, "operation.show_own")?;
    let row = connection
        .query_row(
            "SELECT kind, state, phase, created_at_ms, updated_at_ms, error_code, target_json
             FROM core_operations
             WHERE operation_id=?1 AND client_id=?2
               AND kind IN ('results.delete','storage.inputs.delete')",
            rusqlite::params![operation_id.as_str(), auth.client_id.as_str()],
            |r| {
                Ok(OperationRow {
                    kind: r.get(0)?,
                    state: r.get(1)?,
                    phase: r.get(2)?,
                    created_at_ms: r.get(3)?,
                    updated_at_ms: r.get(4)?,
                    error: r.get(5)?,
                    target_json: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let Some(OperationRow {
        kind,
        state,
        phase,
        created_at_ms,
        updated_at_ms,
        error,
        target_json,
    }) = row
    else {
        return Err(CoreError::NotFound);
    };
    let target_json = target_json.ok_or(CoreError::InvalidStore)?;
    let target = stored_target(&kind, &target_json)?;
    Ok(StorageDeleteOperationSnapshot {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        operation_id: operation_id.clone(),
        kind,
        target,
        state: parse_operation_state(&state)?,
        phase,
        created_at_ms: ts_from_i64_core(created_at_ms)?,
        updated_at_ms: ts_from_i64_core(updated_at_ms)?,
        error,
    })
}

fn ts_from_i64(value: i64) -> Result<TimestampMs, StorageDeleteError> {
    let raw = u64::try_from(value).map_err(|_| StorageDeleteError::InvalidStore)?;
    TimestampMs::new(raw).map_err(|_| StorageDeleteError::InvalidStore)
}

fn ts_from_i64_core(value: i64) -> Result<TimestampMs, CoreError> {
    let raw = u64::try_from(value).map_err(|_| CoreError::InvalidStore)?;
    TimestampMs::new(raw).map_err(|_| CoreError::InvalidStore)
}

fn operation_state_str(state: OperationState) -> &'static str {
    match state {
        OperationState::Queued => "queued",
        OperationState::Running => "running",
        OperationState::Succeeded => "succeeded",
        OperationState::Failed => "failed",
        OperationState::Interrupted => "interrupted",
    }
}

fn parse_operation_state(raw: &str) -> Result<OperationState, CoreError> {
    match raw {
        "queued" => Ok(OperationState::Queued),
        "running" => Ok(OperationState::Running),
        "succeeded" => Ok(OperationState::Succeeded),
        "failed" => Ok(OperationState::Failed),
        "interrupted" => Ok(OperationState::Interrupted),
        _ => Err(CoreError::InvalidStore),
    }
}

#[cfg(test)]
#[path = "storage_delete_tests.rs"]
mod tests;

#[cfg(all(test, feature = "test-support"))]
#[path = "storage_delete_recovery_tests.rs"]
mod recovery_tests;
