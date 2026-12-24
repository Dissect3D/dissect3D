//! Durable `models.unload` operations.
//!
//! An unload shares `core_operations` with `engine.shutdown`: the same
//! creator-private idempotency `(client_id, kind, idempotency_key)`, the same
//! restart interruption of non-terminal rows, and its resolved target kept in
//! `target_json`. This module imports no service (`resources`, `execution`):
//! the unload service drives it through these commands only.
use super::*;
use crate::domain::operations::{
    MaintenanceOperationRecord, UnloadPhase, UnloadTargetRecord, unload_fingerprint,
};
use std::sync::mpsc::SyncSender;

const UNLOAD_KIND: &str = dissect3d_api::MODELS_UNLOAD_KIND;
const TARGET_JSON_MAX: usize = 4_096;

/// The result of creating an unload operation.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnloadCreateOutcome {
    Created(MaintenanceOperationRecord),
    /// The same `(client, key)` with the same target: the original row.
    Replayed(MaintenanceOperationRecord),
}

/// Store commands for `models.unload` operations.
pub(super) enum OperationCommand {
    /// Read an exact replay in Store tests. `Accept` handles live requests.
    #[cfg(all(test, feature = "test-support"))]
    Find {
        context: AuthContext,
        key: IdempotencyKey,
        target: UnloadTargetRecord,
        reply: SyncSender<Result<Option<MaintenanceOperationRecord>, CoreError>>,
    },
    Show {
        context: AuthContext,
        operation_id: OperationId,
        reply: SyncSender<Result<StoredOperation, CoreError>>,
    },
    /// Accept a live unload with its original members.
    Accept {
        context: AuthContext,
        key: IdempotencyKey,
        target: UnloadTargetRecord,
        matching: super::unload_release::UnloadMatch,
        reply: SyncSender<Result<super::unload_release::UnloadAcceptance, CoreError>>,
    },
    /// The receipt bound to `(client, key)`, whatever its target.
    Binding {
        context: AuthContext,
        key: IdempotencyKey,
        reply: SyncSender<Result<Option<MaintenanceOperationRecord>, CoreError>>,
    },
    /// Advance every unfinished receipt naming an allocation.
    ReleasePhase {
        allocation: super::allocations::AllocationId,
        phase: UnloadPhase,
        reply: SyncSender<Result<(), CoreError>>,
    },
}

pub(super) fn handle(
    connection: &mut Connection,
    command: OperationCommand,
    policy: crate::policy::AllocationPolicy,
    stopping: bool,
    deadline: Option<&WriteDeadline>,
) {
    match command {
        #[cfg(all(test, feature = "test-support"))]
        OperationCommand::Find {
            context,
            key,
            target,
            reply,
        } => {
            let _ = reply.send(find(connection, &context, &key, &target));
        }
        OperationCommand::Show {
            context,
            operation_id,
            reply,
        } => {
            let _ = reply.send(show_maintenance(connection, context, operation_id));
        }
        OperationCommand::Accept {
            context,
            key,
            target,
            matching,
            reply,
        } => {
            let _ = reply.send(super::unload_release::accept(
                connection,
                &context,
                &key,
                &target,
                &matching,
                (stopping, deadline),
                policy,
            ));
        }
        OperationCommand::Binding {
            context,
            key,
            reply,
        } => {
            let _ = reply.send(super::unload_release::binding(connection, &context, &key));
        }
        OperationCommand::ReleasePhase {
            allocation,
            phase,
            reply,
        } => {
            let _ = reply.send(super::unload_release::release_phase(
                connection,
                &allocation,
                phase,
                deadline,
            ));
        }
    }
}

/// The caller's credential is current, of this installation, and holds `grant`.
pub(super) fn authorize(
    tx: &Connection,
    context: &AuthContext,
    grant: &str,
) -> Result<(), CoreError> {
    if read_identity(tx)?.installation_id != context.installation_id {
        return Err(CoreError::Unauthorized);
    }
    let active: Option<Option<i64>> = tx
        .query_row(
            "SELECT revoked_at_ms FROM credentials WHERE client_id=?1",
            [context.client_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    if !matches!(active, Some(None)) {
        return Err(CoreError::Unauthorized);
    }
    let grants = read_validated_grants(tx, &context.client_id)?;
    if !grants.iter().any(|held| held == grant) {
        return Err(CoreError::Unauthorized);
    }
    Ok(())
}

fn target_json(target: &UnloadTargetRecord) -> String {
    match target {
        UnloadTargetRecord::Model { model_id, selector } => {
            serde_json::json!({"kind": "model", "model_id": model_id, "selector": selector})
        }
        UnloadTargetRecord::AllLoaded => serde_json::json!({"kind": "all_loaded"}),
    }
    .to_string()
}

pub(super) fn parse_target(json: &str) -> Result<UnloadTargetRecord, CoreError> {
    if json.len() > TARGET_JSON_MAX {
        return Err(CoreError::InvalidStore);
    }
    let value: serde_json::Value =
        dissect3d_api::decode_json(json.as_bytes()).map_err(|_| CoreError::InvalidStore)?;
    let text = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or(CoreError::InvalidStore)
    };
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("model") if value.as_object().is_some_and(|o| o.len() == 3) => {
            Ok(UnloadTargetRecord::Model {
                model_id: text("model_id")?,
                selector: text("selector")?,
            })
        }
        Some("all_loaded") if value.as_object().is_some_and(|o| o.len() == 1) => {
            Ok(UnloadTargetRecord::AllLoaded)
        }
        _ => Err(CoreError::InvalidStore),
    }
}

pub(super) fn state_text(state: OperationState) -> &'static str {
    match state {
        OperationState::Queued => "queued",
        OperationState::Running => "running",
        OperationState::Succeeded => "succeeded",
        OperationState::Failed => "failed",
        OperationState::Interrupted => "interrupted",
    }
}

pub(super) fn parse_state(value: &str) -> Result<OperationState, CoreError> {
    [
        OperationState::Queued,
        OperationState::Running,
        OperationState::Succeeded,
        OperationState::Failed,
        OperationState::Interrupted,
    ]
    .into_iter()
    .find(|state| state_text(*state) == value)
    .ok_or(CoreError::InvalidStore)
}

#[cfg(test)]
fn is_terminal(state: OperationState) -> bool {
    !matches!(state, OperationState::Queued | OperationState::Running)
}

pub(super) fn read_record(
    tx: &Connection,
    operation_id: &str,
) -> Result<MaintenanceOperationRecord, CoreError> {
    type Row = (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        i64,
    );
    let row: Option<Row> = tx
        .query_row(
            "SELECT client_id,kind,state,phase,target_json,error_code,created_at_ms,updated_at_ms
             FROM core_operations WHERE operation_id=?1",
            [operation_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let (client, kind, state, phase, target, error_code, created, updated) =
        row.ok_or(CoreError::NotFound)?;
    if kind != UNLOAD_KIND {
        return Err(CoreError::NotFound);
    }
    let error_code = match error_code {
        Some(code) if execution::is_safe_code(&code) => Some(code),
        Some(_) => return Err(CoreError::InvalidStore),
        None => None,
    };
    let timestamp = |ms: i64| u64::try_from(ms).map(TimestampMs::saturating);
    Ok(MaintenanceOperationRecord {
        operation_id: OperationId::parse(operation_id.to_owned())
            .map_err(|_| CoreError::InvalidStore)?,
        client_id: ClientId::parse(client).map_err(|_| CoreError::InvalidStore)?,
        target: parse_target(&target)?,
        state: parse_state(&state)?,
        phase: UnloadPhase::parse(&phase).ok_or(CoreError::InvalidStore)?,
        error_code,
        created_at_ms: timestamp(created).map_err(|_| CoreError::InvalidStore)?,
        updated_at_ms: timestamp(updated).map_err(|_| CoreError::InvalidStore)?,
    })
}

/// The row already accepted under `(client, key)`: `None` if absent,
/// `Conflict` if it was accepted for another target.
pub(super) fn existing(
    tx: &Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    fingerprint: &[u8; 32],
) -> Result<Option<MaintenanceOperationRecord>, CoreError> {
    use subtle::ConstantTimeEq as _;
    let row: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT operation_id,fingerprint FROM core_operations
             WHERE client_id=?1 AND kind=?2 AND idempotency_key=?3",
            rusqlite::params![context.client_id.as_str(), UNLOAD_KIND, key.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let Some((operation_id, stored)) = row else {
        return Ok(None);
    };
    // A changed target under the same key is an idempotency conflict.
    if stored.len() != fingerprint.len()
        || stored.as_slice().ct_eq(fingerprint.as_slice()).unwrap_u8() != 1
    {
        return Err(CoreError::Conflict);
    }
    read_record(tx, &operation_id).map(Some)
}

/// An exact replay of `(client, key, target)` without writing anything.
#[cfg(all(test, feature = "test-support"))]
fn find(
    connection: &Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    target: &UnloadTargetRecord,
) -> Result<Option<MaintenanceOperationRecord>, CoreError> {
    let tx = connection
        .unchecked_transaction()
        .map_err(|_| CoreError::StoreUnavailable)?;
    authorize(&tx, context, dissect3d_api::RESOURCE_MANAGEMENT_GRANT)?;
    existing(&tx, context, key, &unload_fingerprint(target))
}

#[cfg(test)]
fn create(
    connection: &mut Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    target: &UnloadTargetRecord,
    state: OperationState,
    phase: UnloadPhase,
    stopping: bool,
) -> Result<UnloadCreateOutcome, CoreError> {
    let json = target_json(target);
    if json.len() > TARGET_JSON_MAX {
        return Err(CoreError::CapacityExceeded("target_bytes"));
    }
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    authorize(&tx, context, dissect3d_api::RESOURCE_MANAGEMENT_GRANT)?;
    parse_target(&json).map_err(|_| CoreError::Conflict)?;
    let fingerprint = unload_fingerprint(target);
    if let Some(record) = existing(&tx, context, key, &fingerprint)? {
        tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
        return Ok(UnloadCreateOutcome::Replayed(record));
    }
    let operation_id = insert_unload(&tx, context, key, target, state, phase, stopping)?;
    let record = read_record(&tx, operation_id.as_str())?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok(UnloadCreateOutcome::Created(record))
}

/// Insert a new receipt in the caller's transaction, after its replay check.
pub(super) fn insert_unload(
    tx: &Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    target: &UnloadTargetRecord,
    state: OperationState,
    phase: UnloadPhase,
    stopping: bool,
) -> Result<OperationId, CoreError> {
    let json = target_json(target);
    if json.len() > TARGET_JSON_MAX {
        return Err(CoreError::CapacityExceeded("target_bytes"));
    }
    parse_target(&json).map_err(|_| CoreError::Conflict)?;
    let fingerprint = unload_fingerprint(target);
    let total: i64 = tx
        .query_row("SELECT count(*) FROM core_operations", [], |row| row.get(0))
        .map_err(|_| CoreError::StoreUnavailable)?;
    if total >= MAX_CORE_OPERATION_ROWS {
        return Err(CoreError::LimitReached);
    }
    if stopping {
        return Err(CoreError::Busy);
    }
    let identity = read_identity(tx)?;
    let operation_id =
        OperationId::parse(random_id("op_")?).map_err(|_| CoreError::StoreUnavailable)?;
    let now = now_ms()?;
    tx.execute(
        "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
         fingerprint,state,phase,created_at_ms,updated_at_ms,target_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10)",
        rusqlite::params![
            operation_id.as_str(),
            context.client_id.as_str(),
            key.as_str(),
            UNLOAD_KIND,
            identity.instance_id.as_str(),
            fingerprint.as_slice(),
            state_text(state),
            phase.as_str(),
            now,
            json,
        ],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    Ok(operation_id)
}

#[cfg(test)]
fn transition(
    connection: &mut Connection,
    operation_id: &OperationId,
    state: OperationState,
    phase: UnloadPhase,
    error_code: Option<&str>,
) -> Result<(), CoreError> {
    if error_code.is_some_and(|code| !execution::is_safe_code(code)) {
        return Err(CoreError::Conflict);
    }
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    // Terminal outcomes are immutable; restart interruption is final too.
    if is_terminal(read_record(&tx, operation_id.as_str())?.state) {
        return Err(CoreError::Conflict);
    }
    tx.execute(
        "UPDATE core_operations SET state=?2,phase=?3,error_code=?4,updated_at_ms=?5
         WHERE operation_id=?1 AND kind=?6",
        rusqlite::params![
            operation_id.as_str(),
            state_text(state),
            phase.as_str(),
            error_code,
            now_ms()?,
            UNLOAD_KIND,
        ],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    tx.commit().map_err(|_| CoreError::StoreUnavailable)
}

fn show(
    connection: &Connection,
    context: &AuthContext,
    operation_id: &OperationId,
) -> Result<MaintenanceOperationRecord, CoreError> {
    let tx = connection
        .unchecked_transaction()
        .map_err(|_| CoreError::StoreUnavailable)?;
    authorize(&tx, context, "operation.show_own")?;
    let record = read_record(&tx, operation_id.as_str())?;
    // Creator-private: another client's operation does not exist for it.
    if record.client_id != context.client_id {
        return Err(CoreError::NotFound);
    }
    Ok(record)
}

/// A maintenance operation as its creator reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoredOperation {
    Shutdown(OperationSnapshot),
    Unload(dissect3d_api::MaintenanceOperationSnapshot),
    StorageDelete(dissect3d_api::StorageDeleteOperationSnapshot),
}

fn snapshot(record: MaintenanceOperationRecord) -> dissect3d_api::MaintenanceOperationSnapshot {
    let target = record.target.wire();
    dissect3d_api::MaintenanceOperationSnapshot {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        operation_id: record.operation_id,
        kind: UNLOAD_KIND.to_owned(),
        target,
        state: record.state,
        phase: record.phase.as_str().to_owned(),
        created_at_ms: record.created_at_ms,
        updated_at_ms: record.updated_at_ms,
        error: record.error_code,
    }
}

/// Dispatch by the stored kind; another client's operation is `NotFound`.
pub(super) fn show_maintenance(
    connection: &Connection,
    context: AuthContext,
    operation_id: OperationId,
) -> Result<StoredOperation, CoreError> {
    // Authorize first, so an unauthorized caller cannot probe which IDs exist.
    authorize(connection, &context, "operation.show_own")?;
    let kind: Option<String> = connection
        .query_row(
            "SELECT kind FROM core_operations WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    match kind.as_deref() {
        Some(dissect3d_api::RESULTS_DELETE_KIND | dissect3d_api::STORAGE_INPUTS_DELETE_KIND) => {
            super::storage_delete::show_operation(connection, &context, &operation_id)
                .map(StoredOperation::StorageDelete)
        }
        Some(UNLOAD_KIND) => {
            show(connection, &context, &operation_id).map(|r| StoredOperation::Unload(snapshot(r)))
        }
        Some("engine.shutdown") => {
            super::shutdown::show_operation(connection, context, operation_id)
                .map(StoredOperation::Shutdown)
        }
        _ => Err(CoreError::NotFound),
    }
}

impl Store {
    /// The unload already accepted under `(client, key)` for `target`.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn find_unload_operation(
        &self,
        context: &AuthContext,
        key: IdempotencyKey,
        target: UnloadTargetRecord,
    ) -> Result<Option<MaintenanceOperationRecord>, CoreError> {
        let context = context.clone();
        self.request(|reply| {
            Command::Operations(OperationCommand::Find {
                context,
                key,
                target,
                reply,
            })
        })
    }

    /// Accept a live unload atomically with its original members.
    pub(crate) fn accept_unload_operation(
        &self,
        context: &AuthContext,
        key: IdempotencyKey,
        target: UnloadTargetRecord,
        matching: super::unload_release::UnloadMatch,
    ) -> Result<super::unload_release::UnloadAcceptance, CoreError> {
        let context = context.clone();
        self.request_before(Instant::now() + CONTROL_WRITE_WINDOW, |reply| {
            Command::Operations(OperationCommand::Accept {
                context,
                key,
                target,
                matching,
                reply,
            })
        })
    }

    /// The receipt bound to `(client, key)` for any target.
    pub(crate) fn unload_binding(
        &self,
        context: &AuthContext,
        key: IdempotencyKey,
    ) -> Result<Option<MaintenanceOperationRecord>, CoreError> {
        let context = context.clone();
        self.request_before(Instant::now() + CONTROL_WRITE_WINDOW, |reply| {
            Command::Operations(OperationCommand::Binding {
                context,
                key,
                reply,
            })
        })
    }

    /// Mark the unfinished receipts naming `allocation` as `running/phase`.
    pub(crate) fn unload_release_phase(
        &self,
        allocation: super::allocations::AllocationId,
        phase: UnloadPhase,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.request_before(deadline, |reply| {
            Command::Operations(OperationCommand::ReleasePhase {
                allocation,
                phase,
                reply,
            })
        })
    }

    /// The caller's own maintenance operation.
    pub(crate) fn show_maintenance_operation(
        &self,
        context: &AuthContext,
        operation_id: OperationId,
    ) -> Result<StoredOperation, CoreError> {
        let context = context.clone();
        self.request(|reply| {
            Command::Operations(OperationCommand::Show {
                context,
                operation_id,
                reply,
            })
        })
    }
}

#[cfg(test)]
#[path = "operations_tests.rs"]
mod tests;
