//! Preparation metadata owned by the SQLite actor.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "some Store preparation helpers are used only by tests"
    )
)]

use super::*;
use crate::domain::preparation::{
    DispatchReadinessWitness, PreparedBlobRecord, PreparedRealizationRecord,
    ReadinessInvalidationReason, ReadinessRecord, ReadinessScopeV2, ResolvedPreparationTarget,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dissect3d_api::{
    ContentDigest, ErrorCode, ObservationReason, OperationListItem, OperationListQuery,
    OperationPage, PreparationOperationKind as Kind, PreparationOperationPhase as Phase,
    PreparationOperationReceipt, PreparationOperationSnapshot, decode_json,
};
use serde::{Deserialize, Serialize};

mod installations;
mod removal;
use installations::{
    activate, active_readiness, latest_readiness, read_active, record_blob, record_readiness,
};
pub(super) use installations::{
    invalidate_job_readiness_in_tx, matches_dispatch_witness, matches_installed_job,
    validate_attempt_device,
};
pub use removal::remove_installation;

pub(super) fn add_tables(tx: &Transaction<'_>) -> Result<(), CoreError> {
    sql(tx.execute_batch(
        "CREATE TABLE prepared_blobs (
            sha256 TEXT PRIMARY KEY NOT NULL CHECK(length(sha256)=64),
            byte_length INTEGER NOT NULL CHECK(byte_length>=0),
            verified_at_ms INTEGER NOT NULL CHECK(verified_at_ms>=0)
         );
         CREATE TABLE prepared_realizations (
            realization_id TEXT PRIMARY KEY NOT NULL,
            target_kind TEXT NOT NULL,
            target_id TEXT NOT NULL,
            target_json TEXT NOT NULL CHECK(length(CAST(target_json AS BLOB))<=4096),
            sha256 TEXT NOT NULL CHECK(length(sha256)=64),
            UNIQUE(target_kind,target_id,realization_id)
         );
         CREATE TABLE prepared_blob_refs (
            realization_id TEXT NOT NULL REFERENCES prepared_realizations(realization_id),
            sha256 TEXT NOT NULL REFERENCES prepared_blobs(sha256),
            PRIMARY KEY(realization_id,sha256)
         );
         CREATE INDEX prepared_blob_refs_digest ON prepared_blob_refs(sha256);
         CREATE TABLE active_installations (
            target_kind TEXT NOT NULL,
            target_id TEXT NOT NULL,
            realization_id TEXT NOT NULL,
            activated_at_ms INTEGER NOT NULL CHECK(activated_at_ms>=0),
            PRIMARY KEY(target_kind,target_id),
            FOREIGN KEY(target_kind,target_id,realization_id)
                REFERENCES prepared_realizations(target_kind,target_id,realization_id)
         );
         CREATE TABLE readiness_records (
            sequence INTEGER PRIMARY KEY,
            check_id TEXT NOT NULL UNIQUE CHECK(length(check_id) BETWEEN 1 AND 128),
            operation_id TEXT UNIQUE REFERENCES preparation_operations(operation_id),
            configuration_id TEXT NOT NULL CHECK(length(configuration_id)=64),
            realization_id TEXT NOT NULL REFERENCES prepared_realizations(realization_id),
            checked_at_ms INTEGER NOT NULL CHECK(checked_at_ms>=0),
            record_json TEXT NOT NULL CHECK(length(CAST(record_json AS BLOB))<=16384)
         );
         CREATE INDEX readiness_configuration ON readiness_records(configuration_id,sequence DESC);
         CREATE TABLE preparation_operations (
            operation_id TEXT PRIMARY KEY NOT NULL REFERENCES core_operations(operation_id),
            resolved_target_json TEXT NOT NULL CHECK(length(CAST(resolved_target_json AS BLOB))<=4096),
            evaluation_consent INTEGER CHECK(evaluation_consent IN (0,1)),
            findings_json TEXT NOT NULL DEFAULT '[]' CHECK(length(CAST(findings_json AS BLOB))<=16384),
            active_realization_id TEXT REFERENCES prepared_realizations(realization_id),
            progress_json TEXT CHECK(length(CAST(progress_json AS BLOB))<=16384)
         );
         CREATE TABLE job_preparation_refs (
            job_id TEXT NOT NULL REFERENCES jobs(job_id),
            realization_id TEXT NOT NULL REFERENCES prepared_realizations(realization_id),
            PRIMARY KEY(job_id,realization_id)
         );
         CREATE INDEX job_preparation_refs_realization ON job_preparation_refs(realization_id);",
    ))
}

pub(crate) struct VerificationSettlement {
    pub(crate) operation_id: OperationId,
    pub(crate) error: Option<ErrorCode>,
}

pub(crate) struct ActiveReadiness {
    pub(crate) installation: PreparedRealizationRecord,
    pub(crate) readiness: Option<ReadinessRecord>,
}

pub(crate) struct DispatchVerification {
    pub(crate) original: ReadinessRecord,
    pub(crate) selected: ReadinessRecord,
    pub(crate) sequence: i64,
}

pub(super) struct JobPreparationBind {
    job: dissect3d_api::JobId,
    attempt: String,
    target: ResolvedPreparationTarget,
    revision: String,
    admitted: dissect3d_api::PreparedReadiness,
    physical_scope: Option<ReadinessScopeV2>,
}

pub(crate) struct OperationUpdate {
    pub(crate) phase: Phase,
    pub(crate) findings: Vec<ObservationReason>,
    pub(crate) progress: Option<serde_json::Value>,
    pub(crate) error: Option<ErrorCode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivationOutcome {
    Activated,
    AlreadyPreparedActiveReady,
    AlreadyPreparedConflict,
}

#[derive(Debug)]
pub(crate) enum ListError {
    Store(CoreError),
    InvalidQuery,
    CursorExpired,
}

impl std::fmt::Display for ListError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(formatter, "{error:?}"),
            Self::InvalidQuery => formatter.write_str("invalid operation list query"),
            Self::CursorExpired => formatter.write_str("operation cursor expired"),
        }
    }
}

impl std::error::Error for ListError {}

impl From<CoreError> for ListError {
    fn from(error: CoreError) -> Self {
        Self::Store(error)
    }
}

pub(crate) enum PreparationAcceptance {
    LicenseRequired,
    Receipt(PreparationOperationReceipt),
    AlreadyPrepared,
}

type Reply<T> = SyncSender<Result<T, CoreError>>;

pub(crate) struct ManagedPreparationGuard {
    pub(crate) catalog_revision: String,
    pub(crate) expected: Option<(ContentDigest, ContentDigest)>,
    pub(crate) requires_current_physical_scope: bool,
}

pub(crate) struct PreparationAdmission {
    pub(crate) context: AuthContext,
    pub(crate) key: IdempotencyKey,
    pub(crate) kind: Kind,
    pub(crate) target: ResolvedPreparationTarget,
    pub(crate) consent: Option<bool>,
    pub(crate) managed_guard: Option<ManagedPreparationGuard>,
    pub(crate) license: Option<(String, bool)>,
}

pub(super) enum PreparationCommand {
    RemoveInstallation(String, String, bool, Reply<serde_json::Value>),
    ReadInstallationKey(Reply<crate::domain::preparation::InstallationHmacKey>),
    AcceptOperation(PreparationAdmission, Reply<PreparationAcceptance>),
    ReplayOperation(
        AuthContext,
        IdempotencyKey,
        Kind,
        ResolvedPreparationTarget,
        Option<bool>,
        Reply<Option<PreparationOperationReceipt>>,
    ),
    ListOperations(
        AuthContext,
        OperationListQuery,
        SyncSender<Result<OperationPage, ListError>>,
    ),
    ShowOperation(
        AuthContext,
        OperationId,
        Reply<PreparationOperationSnapshot>,
    ),
    UpdatePhase(OperationId, OperationUpdate, Reply<()>),
    RecordVerifiedBlob(PreparedBlobRecord, Reply<()>),
    ActivateFirstTime(
        OperationId,
        PreparedRealizationRecord,
        ReadinessRecord,
        Option<String>,
        bool,
        Reply<ActivationOutcome>,
    ),
    RecordReadiness(ReadinessRecord, Option<VerificationSettlement>, Reply<()>),
    InvalidateBoundInstallation(
        Box<DispatchReadinessWitness>,
        ReadinessInvalidationReason,
        Reply<()>,
    ),
    QueryActiveInstallation(
        ResolvedPreparationTarget,
        Reply<Option<PreparedRealizationRecord>>,
    ),
    QueryActiveModelTarget(String, Reply<Option<ResolvedPreparationTarget>>),
    QueryActiveReadiness(
        ResolvedPreparationTarget,
        String,
        Reply<Option<ActiveReadiness>>,
    ),
    QueryDispatchVerification(
        ResolvedPreparationTarget,
        String,
        dissect3d_api::PreparedReadiness,
        Reply<Option<DispatchVerification>>,
    ),
    BindJobPreparationRefs(
        Box<JobPreparationBind>,
        Option<Arc<DispatchReadinessWitness>>,
        Reply<()>,
    ),
    QueryLatestReadiness(String, Reply<Option<ReadinessRecord>>),
    InterruptUnfinishedOnStartup(Reply<()>),
    HasNonterminalJobRef(String, Reply<bool>),
}

fn sql<T>(result: rusqlite::Result<T>) -> Result<T, CoreError> {
    result.map_err(|_| CoreError::StoreUnavailable)
}

fn transaction(db: &mut Connection) -> Result<Transaction<'_>, CoreError> {
    sql(db.transaction_with_behavior(TransactionBehavior::Immediate))
}

fn encode(value: &impl Serialize, max: usize) -> Result<String, CoreError> {
    let encoded = serde_json::to_string(value).map_err(|_| CoreError::Conflict)?;
    if encoded.len() > max {
        return Err(CoreError::LimitReached);
    }
    Ok(encoded)
}

fn read_json<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, CoreError> {
    decode_json(value.as_bytes()).map_err(|_| CoreError::InvalidStore)
}

fn kind_from_text(kind: &str) -> Option<Kind> {
    [
        Kind::ModelsPrepare,
        Kind::ModelsVerify,
        Kind::RuntimesPrepare,
        Kind::RuntimesVerify,
    ]
    .into_iter()
    .find(|value| value.as_str() == kind)
}

fn phase_text(phase: Phase) -> &'static str {
    match phase {
        Phase::Accepted => "accepted",
        Phase::Resolving => "resolving",
        Phase::Staging => "staging",
        Phase::Verifying => "verifying",
        Phase::Activating => "activating",
        Phase::Activated => "activated",
        Phase::AlreadyPrepared => "already_prepared",
        Phase::Verified => "verified",
        Phase::Failed => "failed",
        Phase::Interrupted => "interrupted",
    }
}

fn parse_phase(phase: &str) -> Result<Phase, CoreError> {
    [
        Phase::Accepted,
        Phase::Resolving,
        Phase::Staging,
        Phase::Verifying,
        Phase::Activating,
        Phase::Activated,
        Phase::AlreadyPrepared,
        Phase::Verified,
        Phase::Failed,
        Phase::Interrupted,
    ]
    .into_iter()
    .find(|value| phase_text(*value) == phase)
    .ok_or(CoreError::InvalidStore)
}

fn timestamp(value: i64) -> Result<TimestampMs, CoreError> {
    u64::try_from(value)
        .map(TimestampMs::saturating)
        .map_err(|_| CoreError::InvalidStore)
}

pub(super) fn stored_target(
    kind: &str,
    json: &str,
) -> Result<dissect3d_api::PreparationTarget, CoreError> {
    use dissect3d_api::PreparationTarget;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AcceptedTarget {
        target: PreparationTarget,
        accepted_license: String,
    }
    let target = match read_json::<AcceptedTarget>(json) {
        Ok(record)
            if record.accepted_license.starts_with("Accept license: ")
                && matches!(
                    kind_from_text(kind),
                    Some(Kind::ModelsPrepare | Kind::RuntimesPrepare)
                ) =>
        {
            record.target
        }
        _ => read_json(json)?,
    };
    match (kind_from_text(kind), &target) {
        (
            Some(Kind::ModelsPrepare | Kind::ModelsVerify),
            PreparationTarget::Model { selector, .. },
        )
        | (
            Some(Kind::RuntimesPrepare | Kind::RuntimesVerify),
            PreparationTarget::Runtime { selector },
        ) if !selector.is_empty() => Ok(target),
        _ => Err(CoreError::InvalidStore),
    }
}

#[cfg(test)]
#[path = "preparation/license_store_compatibility_regressions.rs"]
mod license_store_compatibility_regressions;

fn snapshot(
    db: &Connection,
    operation: &OperationId,
    client: Option<&ClientId>,
) -> Result<PreparationOperationSnapshot, CoreError> {
    let record = sql(db.query_row(
        "SELECT c.kind,c.target_json,c.state,c.phase,c.created_at_ms,c.updated_at_ms,c.error_code,
            p.findings_json,p.active_realization_id,p.progress_json
         FROM core_operations c JOIN preparation_operations p USING(operation_id)
         WHERE c.operation_id=?1 AND (?2 IS NULL OR c.client_id=?2)",
        rusqlite::params![operation.as_str(), client.map(ClientId::as_str)],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get::<_, String>(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get::<_, String>(7)?,
            row.get(8)?, row.get::<_, Option<String>>(9)?)),
    ).optional())?.ok_or(CoreError::NotFound)?;
    let (kind, target, state, phase, created, updated, error, findings, active, progress) = record;
    Ok(PreparationOperationSnapshot {
        api_version: dissect3d_api::API_VERSION.into(),
        operation_id: operation.clone(),
        kind: kind_from_text(&kind).ok_or(CoreError::InvalidStore)?,
        target: stored_target(&kind, &target)?,
        state: operations::parse_state(&state)?,
        phase: parse_phase(&phase)?,
        created_at_ms: timestamp(created)?,
        updated_at_ms: timestamp(updated)?,
        error,
        findings: read_json(&findings)?,
        active_realization_id: active,
        progress: progress.as_deref().map(read_json).transpose()?,
    })
}

fn receipt(snapshot: PreparationOperationSnapshot, replayed: bool) -> PreparationOperationReceipt {
    PreparationOperationReceipt {
        api_version: snapshot.api_version,
        accepted: true,
        operation_id: snapshot.operation_id,
        target: snapshot.target,
        // Every preparation binding is committed as queued before execution.
        // Replay returns that acceptance receipt. GET reports current state.
        state: OperationState::Queued,
        replayed,
    }
}

fn replay(
    db: &Connection,
    context: &AuthContext,
    key: &IdempotencyKey,
    kind: Kind,
    target: &ResolvedPreparationTarget,
    consent: Option<bool>,
) -> Result<Option<PreparationOperationReceipt>, CoreError> {
    operations::authorize(db, context, kind.as_str())?;
    if !target.matches(kind) {
        return Err(CoreError::Conflict);
    }
    let fingerprint = target.fingerprint(kind, consent);
    let previous = sql(db.query_row(
        "SELECT operation_id,fingerprint FROM core_operations WHERE client_id=?1 AND kind=?2 AND idempotency_key=?3",
        rusqlite::params![context.client_id.as_str(), kind.as_str(), key.as_str()],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
    ).optional())?;
    if let Some((operation_id, stored)) = previous {
        if stored.as_slice() != fingerprint {
            return Err(CoreError::Conflict);
        }
        let id = OperationId::parse(operation_id).map_err(|_| CoreError::InvalidStore)?;
        return Ok(Some(receipt(
            snapshot(db, &id, Some(&context.client_id))?,
            true,
        )));
    }
    Ok(None)
}

fn accept(
    db: &mut Connection,
    request: PreparationAdmission,
    stopping: bool,
) -> Result<PreparationAcceptance, CoreError> {
    let PreparationAdmission {
        ref context,
        ref key,
        kind,
        ref target,
        consent,
        ref managed_guard,
        license,
    } = request;
    let tx = transaction(db)?;
    if let Some(replay) = replay(&tx, context, key, kind, target, consent)? {
        return Ok(PreparationAcceptance::Receipt(replay));
    }
    let target_record = encode(target, 4096)?;
    if matches!(kind, Kind::ModelsVerify | Kind::RuntimesVerify)
        && sql(tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM preparation_operations p
                JOIN core_operations c USING (operation_id)
                WHERE p.resolved_target_json=?1 AND c.kind=?2 AND c.state IN ('queued','running')
            )",
            rusqlite::params![target_record, kind.as_str()],
            |row| row.get::<_, bool>(0),
        ))?
    {
        return Err(CoreError::Busy);
    }
    if let Some(guard) = managed_guard
        && let Some(active) = read_active(&tx, target)?
    {
        let configuration =
            target.readiness_configuration(&active.realization_id, &guard.catalog_revision);
        let ready = latest_readiness(&tx, &configuration)?;
        let same_ready = guard
            .expected
            .as_ref()
            .is_some_and(|(digest, fingerprint)| {
                active.target == *target
                    && active.digest == *digest
                    && ready.is_some_and(|record| {
                        record.realization_id == active.realization_id
                            && record.fingerprint == *fingerprint
                            && record.ready_and_fresh()
                            && !(guard.requires_current_physical_scope
                                && record.requires_physical_reverification())
                    })
            });
        if !same_ready {
            return Ok(PreparationAcceptance::AlreadyPrepared);
        }
    }
    let fingerprint = target.fingerprint(kind, consent);
    if stopping {
        return Err(CoreError::Busy);
    }
    let count: i64 =
        sql(tx.query_row("SELECT count(*) FROM core_operations", [], |row| row.get(0)))?;
    if count >= MAX_CORE_OPERATION_ROWS {
        return Err(CoreError::LimitReached);
    }
    let id = OperationId::parse(random_id("op_")?).map_err(|_| CoreError::StoreUnavailable)?;
    let instance = read_identity(&tx)?.instance_id;
    // Keep the consent with the retained operation. Old targets and the
    // public receipt remain unchanged. Only explicit acceptance creates proof.
    let target_wire = match license {
        Some((notice, true)) => encode(
            &serde_json::json!({
                "target": target.wire(), "accepted_license": notice
            }),
            4096,
        )?,
        Some((notice, false)) => {
            if !sql(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM core_operations c JOIN preparation_operations p USING(operation_id)
                 WHERE c.client_id=?1 AND json_extract(c.target_json,'$.accepted_license')=?2)",
                rusqlite::params![context.client_id.as_str(), notice], |row| row.get::<_,bool>(0)
            ))? {return Ok(PreparationAcceptance::LicenseRequired);}
            encode(&target.wire(), 4096)?
        }
        None => encode(&target.wire(), 4096)?,
    };
    sql(tx.execute(
        "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,fingerprint,state,phase,
            created_at_ms,updated_at_ms,target_json)
         VALUES(?1,?2,?3,?4,?5,?6,'queued','accepted',?7,?7,?8)",
        rusqlite::params![id.as_str(),context.client_id.as_str(),key.as_str(),kind.as_str(),instance.as_str(),
            fingerprint.as_slice(),now_ms()?,target_wire],
    ))?;
    sql(tx.execute(
        "INSERT INTO preparation_operations(operation_id,resolved_target_json,evaluation_consent) VALUES(?1,?2,?3)",
        rusqlite::params![id.as_str(),target_record,consent],
    ))?;
    let result = receipt(snapshot(&tx, &id, Some(&context.client_id))?, false);
    sql(tx.commit())?;
    Ok(PreparationAcceptance::Receipt(result))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    instance_id: InstanceId,
    client_id: ClientId,
    kind: Option<String>,
    state: Option<OperationState>,
    limit: u16,
    high_water: i64,
    after: i64,
}

fn list(
    db: &Connection,
    context: &AuthContext,
    query: OperationListQuery,
) -> Result<OperationPage, ListError> {
    operations::authorize(db, context, "operation.show_own")?;
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) || query.kind.as_ref().is_some_and(|kind| kind.len() > 32) {
        return Err(ListError::InvalidQuery);
    }
    let instance = read_identity(db)?.instance_id;
    let mut cursor = if let Some(token) = query.cursor {
        if token.len() > 1024 {
            return Err(ListError::InvalidQuery);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| ListError::InvalidQuery)?;
        let cursor: Cursor = decode_json(&bytes).map_err(|_| ListError::InvalidQuery)?;
        if cursor.client_id != context.client_id
            || cursor.kind != query.kind
            || cursor.state != query.state
            || cursor.limit != limit
            || cursor.after < 0
            || cursor.after > cursor.high_water
        {
            return Err(ListError::InvalidQuery);
        }
        if cursor.instance_id != instance {
            return Err(ListError::CursorExpired);
        }
        cursor
    } else {
        Cursor {
            instance_id: instance,
            client_id: context.client_id.clone(),
            kind: query.kind,
            state: query.state,
            limit,
            high_water: sql(db.query_row(
                "SELECT coalesce(max(rowid),0) FROM core_operations WHERE client_id=?1",
                [context.client_id.as_str()],
                |row| row.get(0),
            ))?,
            after: 0,
        }
    };
    let mut statement = sql(db.prepare(
        "SELECT rowid,operation_id,kind FROM core_operations WHERE client_id=?1
         AND rowid>?2 AND rowid<=?3 AND (?4 IS NULL OR kind=?4) AND (?5 IS NULL OR state=?5)
         ORDER BY rowid LIMIT ?6",
    ))?;
    let rows = sql(statement.query_map(
        rusqlite::params![
            context.client_id.as_str(),
            cursor.after,
            cursor.high_water,
            cursor.kind,
            cursor.state.map(operations::state_text),
            limit + 1
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    ))?;
    let mut items = Vec::with_capacity(usize::from(limit));
    let mut more = false;
    for row in rows {
        let (sequence, id, kind) = sql(row)?;
        if items.len() == usize::from(limit) {
            more = true;
            break;
        }
        let id = OperationId::parse(id).map_err(|_| CoreError::InvalidStore)?;
        let item = if kind_from_text(&kind).is_some() {
            OperationListItem::Preparation(snapshot(db, &id, Some(&context.client_id))?)
        } else {
            match operations::show_maintenance(db, context.clone(), id)? {
                operations::StoredOperation::Shutdown(snapshot) => {
                    OperationListItem::Shutdown(snapshot)
                }
                operations::StoredOperation::Unload(snapshot) => {
                    OperationListItem::Unload(snapshot)
                }
                operations::StoredOperation::StorageDelete(snapshot) => {
                    OperationListItem::StorageDelete(snapshot)
                }
            }
        };
        items.push(item);
        cursor.after = sequence;
    }
    let next_cursor = if more {
        Some(URL_SAFE_NO_PAD.encode(encode(&cursor, 768)?))
    } else {
        None
    };
    Ok(OperationPage { items, next_cursor })
}

fn show(
    db: &Connection,
    context: &AuthContext,
    id: &OperationId,
) -> Result<PreparationOperationSnapshot, CoreError> {
    operations::authorize(db, context, "operation.show_own")?;
    snapshot(db, id, Some(&context.client_id))
}

fn prepare_kind(kind: Kind) -> bool {
    matches!(kind, Kind::ModelsPrepare | Kind::RuntimesPrepare)
}

fn next_phase(kind: Kind, current: Phase, next: Phase) -> bool {
    if matches!(
        current,
        Phase::Activated
            | Phase::AlreadyPrepared
            | Phase::Verified
            | Phase::Failed
            | Phase::Interrupted
    ) {
        return false;
    }
    if matches!(next, Phase::Failed | Phase::Interrupted) {
        return true;
    }
    if prepare_kind(kind) {
        matches!(
            (current, next),
            (Phase::Accepted, Phase::Resolving)
                | (Phase::Resolving, Phase::Staging)
                | (Phase::Staging, Phase::Verifying)
                | (Phase::Verifying, Phase::Activating)
        ) || (current == next
            && matches!(
                current,
                Phase::Resolving | Phase::Staging | Phase::Verifying | Phase::Activating
            ))
    } else {
        matches!(
            (current, next),
            (Phase::Accepted, Phase::Verifying) | (Phase::Verifying, Phase::Verifying)
        )
    }
}

fn phase_state(phase: Phase) -> OperationState {
    match phase {
        Phase::Accepted => OperationState::Queued,
        Phase::Activated | Phase::AlreadyPrepared | Phase::Verified => OperationState::Succeeded,
        Phase::Failed => OperationState::Failed,
        Phase::Interrupted => OperationState::Interrupted,
        _ => OperationState::Running,
    }
}

fn update_state(
    tx: &Transaction<'_>,
    id: &OperationId,
    phase: Phase,
    error: Option<&str>,
) -> Result<(), CoreError> {
    sql(tx.execute(
        "UPDATE core_operations SET state=?2,phase=?3,updated_at_ms=max(updated_at_ms,?4),error_code=?5
         WHERE operation_id=?1",
        rusqlite::params![id.as_str(),operations::state_text(phase_state(phase)),phase_text(phase),now_ms()?,error],
    ))?;
    Ok(())
}

fn error_text(code: ErrorCode) -> Result<String, CoreError> {
    let value = serde_json::to_value(code).map_err(|_| CoreError::InvalidStore)?;
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(CoreError::InvalidStore)
}

fn settle_evidence(
    tx: &Transaction<'_>,
    operation: &OperationId,
    readiness: &ReadinessRecord,
    phase: Phase,
    error: Option<ErrorCode>,
) -> Result<(), CoreError> {
    sql(tx.execute(
        "UPDATE preparation_operations SET active_realization_id=?2,findings_json=?3,progress_json=NULL
         WHERE operation_id=?1",
        rusqlite::params![operation.as_str(),readiness.realization_id,encode(&readiness.findings,16384)?],
    ))?;
    let error = error.map(error_text).transpose()?;
    update_state(tx, operation, phase, error.as_deref())
}

fn resolved_target(
    tx: &Connection,
    operation: &OperationId,
) -> Result<ResolvedPreparationTarget, CoreError> {
    let resolved: String = sql(tx
        .query_row(
            "SELECT resolved_target_json FROM preparation_operations WHERE operation_id=?1",
            [operation.as_str()],
            |row| row.get(0),
        )
        .optional())?
    .ok_or(CoreError::NotFound)?;
    read_json(&resolved)
}

fn encode_progress(value: &serde_json::Value) -> Result<String, CoreError> {
    let encoded = encode(value, 16384)?;
    // The shared decoder also sees the surrounding page, array and snapshot.
    // Validate with those containers so a stored update stays listable.
    let envelope = format!(r#"{{"items":[{{"progress":{encoded}}}]}}"#);
    decode_json::<serde::de::IgnoredAny>(envelope.as_bytes()).map_err(|_| CoreError::Conflict)?;
    Ok(encoded)
}

fn update_phase(
    db: &mut Connection,
    id: &OperationId,
    update: OperationUpdate,
) -> Result<(), CoreError> {
    let tx = transaction(db)?;
    let found = snapshot(&tx, id, None)?;
    if !next_phase(found.kind, found.phase, update.phase)
        || (update.phase == Phase::Failed) != update.error.is_some()
    {
        return Err(CoreError::Conflict);
    }
    let findings = encode(&update.findings, 16384)?;
    let progress = update.progress.as_ref().map(encode_progress).transpose()?;
    let error = update.error.map(error_text).transpose()?;
    sql(tx.execute(
        "UPDATE preparation_operations SET findings_json=?2,progress_json=?3 WHERE operation_id=?1",
        rusqlite::params![id.as_str(), findings, progress],
    ))?;
    update_state(&tx, id, update.phase, error.as_deref())?;
    sql(tx.commit())
}

pub(super) fn interrupt_unfinished(tx: &Transaction<'_>) -> Result<(), CoreError> {
    sql(tx.execute(
        "UPDATE core_operations SET state='interrupted',phase='interrupted',updated_at_ms=max(updated_at_ms,?1)
         WHERE state IN ('queued','running')
         AND operation_id IN (SELECT operation_id FROM preparation_operations)",
        [now_ms()?],
    ))?;
    Ok(())
}

fn has_nonterminal_job_ref(db: &Connection, realization_id: &str) -> Result<bool, CoreError> {
    // A missing execution row is a queued submission, hence still protected.
    sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM job_preparation_refs r LEFT JOIN job_execution e USING(job_id)
         WHERE r.realization_id=?1 AND (e.state IS NULL OR e.state IN ('queued','running','cancel_requested')))",
        [realization_id], |row| row.get(0),
    ))
}

pub(super) fn handle(
    root: &OwnedRoot,
    db: &mut Connection,
    command: PreparationCommand,
    live: &execution::LiveAttempts,
    stopping: bool,
    maintenance_only: bool,
) {
    use PreparationCommand::*;
    match command {
        RemoveInstallation(kind, id, apply, reply) => {
            let result = if maintenance_only {
                removal::remove(root, db, &kind, &id, apply)
            } else {
                Err(CoreError::Busy)
            };
            let _ = reply.send(result);
        }
        ReadInstallationKey(reply) => {
            let _ = reply.send(super::schema::read_installation_key(db));
        }
        AcceptOperation(request, reply) => {
            let _ = reply.send(accept(db, request, stopping));
        }
        ReplayOperation(ctx, key, kind, target, consent, reply) => {
            let _ = reply.send(replay(db, &ctx, &key, kind, &target, consent));
        }
        ListOperations(ctx, query, reply) => {
            let _ = reply.send(list(db, &ctx, query));
        }
        ShowOperation(ctx, id, reply) => {
            let _ = reply.send(show(db, &ctx, &id));
        }
        UpdatePhase(id, update, reply) => {
            let _ = reply.send(update_phase(db, &id, update));
        }
        RecordVerifiedBlob(record, reply) => {
            let _ = reply.send(record_blob(db, record));
        }
        ActivateFirstTime(
            id,
            record,
            readiness,
            catalog_revision,
            requires_current_physical_scope,
            reply,
        ) => {
            let _ = reply.send(if stopping {
                Err(CoreError::Busy)
            } else {
                activate(
                    db,
                    &id,
                    record,
                    readiness,
                    catalog_revision.as_deref(),
                    requires_current_physical_scope,
                )
            });
        }
        RecordReadiness(record, settlement, reply) => {
            let _ = reply.send(if stopping && settlement.is_some() {
                Err(CoreError::Busy)
            } else {
                record_readiness(db, record, settlement)
            });
        }
        InvalidateBoundInstallation(witness, reason, reply) => {
            let _ = reply.send(installations::invalidate_bound_installation(
                db, &witness, reason,
            ));
        }
        QueryActiveInstallation(target, reply) => {
            let _ = reply.send(read_active(db, &target));
        }
        QueryActiveModelTarget(model, reply) => {
            let _ = reply.send(installations::read_active_model_target(db, &model));
        }
        QueryActiveReadiness(target, revision, reply) => {
            let _ = reply.send(active_readiness(db, &target, &revision));
        }
        QueryDispatchVerification(target, revision, admitted, reply) => {
            let _ = reply.send(installations::read_dispatch_verification(
                db, &target, &revision, &admitted,
            ));
        }
        BindJobPreparationRefs(request, witness, reply) => {
            let _ = reply.send(if stopping {
                Err(CoreError::Busy)
            } else if live.readiness_witness(&request.attempt) != witness.as_deref() {
                Err(CoreError::Conflict)
            } else {
                installations::bind_job_preparation_refs(db, &request, witness.as_deref())
            });
        }
        QueryLatestReadiness(id, reply) => {
            let _ = reply.send(latest_readiness(db, &id));
        }
        InterruptUnfinishedOnStartup(reply) => {
            let _ = reply.send(transaction(db).and_then(|tx| {
                interrupt_unfinished(&tx)?;
                sql(tx.commit())
            }));
        }
        HasNonterminalJobRef(id, reply) => {
            let _ = reply.send(has_nonterminal_job_ref(db, &id));
        }
    }
}

impl Store {
    pub(crate) fn invalidate_bound_installation(
        &self,
        witness: DispatchReadinessWitness,
        reason: ReadinessInvalidationReason,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::InvalidateBoundInstallation(
                Box::new(witness),
                reason,
                reply,
            ))
        })
    }

    pub(crate) fn installation_hmac_key(
        &self,
    ) -> Result<crate::domain::preparation::InstallationHmacKey, CoreError> {
        self.request(|reply| Command::Preparation(PreparationCommand::ReadInstallationKey(reply)))
    }

    pub(crate) fn accept_preparation_operation(
        &self,
        ctx: AuthContext,
        key: IdempotencyKey,
        kind: Kind,
        target: ResolvedPreparationTarget,
        consent: Option<bool>,
    ) -> Result<PreparationOperationReceipt, CoreError> {
        let result = self.request(|reply| {
            Command::Preparation(PreparationCommand::AcceptOperation(
                PreparationAdmission {
                    context: ctx,
                    key,
                    kind,
                    target,
                    consent,
                    license: None,
                    managed_guard: None,
                },
                reply,
            ))
        })?;
        match result {
            PreparationAcceptance::Receipt(receipt) => Ok(receipt),
            PreparationAcceptance::LicenseRequired | PreparationAcceptance::AlreadyPrepared => {
                Err(CoreError::Conflict)
            }
        }
    }

    pub(crate) fn accept_catalog_operation(
        &self,
        admission: PreparationAdmission,
    ) -> Result<PreparationAcceptance, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::AcceptOperation(admission, reply))
        })
    }

    #[cfg(test)]
    pub(crate) fn accept_managed_preparation_operation(
        &self,
        ctx: AuthContext,
        key: IdempotencyKey,
        kind: Kind,
        target: ResolvedPreparationTarget,
        consent: Option<bool>,
        guard: ManagedPreparationGuard,
    ) -> Result<PreparationAcceptance, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::AcceptOperation(
                PreparationAdmission {
                    context: ctx,
                    key,
                    kind,
                    target,
                    consent,
                    license: None,
                    managed_guard: Some(guard),
                },
                reply,
            ))
        })
    }

    pub(crate) fn replay_preparation_operation(
        &self,
        ctx: AuthContext,
        key: IdempotencyKey,
        kind: Kind,
        target: ResolvedPreparationTarget,
        consent: Option<bool>,
    ) -> Result<Option<PreparationOperationReceipt>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::ReplayOperation(
                ctx, key, kind, target, consent, reply,
            ))
        })
    }

    pub(crate) fn list_preparation_operations(
        &self,
        ctx: AuthContext,
        query: OperationListQuery,
    ) -> Result<OperationPage, ListError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::ListOperations(ctx, query, reply))
        })
    }

    pub(crate) fn show_preparation_operation(
        &self,
        ctx: AuthContext,
        id: OperationId,
    ) -> Result<PreparationOperationSnapshot, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::ShowOperation(ctx, id, reply))
        })
    }

    pub(crate) fn update_preparation_phase(
        &self,
        id: OperationId,
        update: OperationUpdate,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::UpdatePhase(id, update, reply))
        })
    }

    pub(crate) fn record_verified_blob(&self, record: PreparedBlobRecord) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::RecordVerifiedBlob(record, reply))
        })
    }

    pub(crate) fn activate_preparation(
        &self,
        id: OperationId,
        record: PreparedRealizationRecord,
        readiness: ReadinessRecord,
    ) -> Result<ActivationOutcome, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::ActivateFirstTime(
                id, record, readiness, None, false, reply,
            ))
        })
    }

    pub(crate) fn activate_managed_preparation(
        &self,
        id: OperationId,
        record: PreparedRealizationRecord,
        readiness: ReadinessRecord,
        catalog_revision: String,
        requires_current_physical_scope: bool,
    ) -> Result<ActivationOutcome, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::ActivateFirstTime(
                id,
                record,
                readiness,
                Some(catalog_revision),
                requires_current_physical_scope,
                reply,
            ))
        })
    }

    pub(crate) fn record_preparation_readiness(
        &self,
        record: ReadinessRecord,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::RecordReadiness(record, None, reply))
        })
    }

    pub(crate) fn settle_preparation_verification(
        &self,
        record: ReadinessRecord,
        settlement: VerificationSettlement,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::RecordReadiness(
                record,
                Some(settlement),
                reply,
            ))
        })
    }

    pub(crate) fn query_active_installation(
        &self,
        target: ResolvedPreparationTarget,
    ) -> Result<Option<PreparedRealizationRecord>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::QueryActiveInstallation(target, reply))
        })
    }

    pub(crate) fn query_active_readiness(
        &self,
        target: ResolvedPreparationTarget,
        catalog_revision: String,
    ) -> Result<Option<ActiveReadiness>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::QueryActiveReadiness(
                target,
                catalog_revision,
                reply,
            ))
        })
    }

    pub(crate) fn query_active_model_target(
        &self,
        model_id: String,
    ) -> Result<Option<ResolvedPreparationTarget>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::QueryActiveModelTarget(model_id, reply))
        })
    }

    pub(crate) fn query_dispatch_verification(
        &self,
        target: ResolvedPreparationTarget,
        catalog_revision: String,
        admitted: dissect3d_api::PreparedReadiness,
    ) -> Result<Option<DispatchVerification>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::QueryDispatchVerification(
                target,
                catalog_revision,
                admitted,
                reply,
            ))
        })
    }

    pub(crate) fn bind_job_preparation_refs(
        &self,
        job: dissect3d_api::JobId,
        attempt: String,
        target: ResolvedPreparationTarget,
        catalog_revision: String,
        admitted: dissect3d_api::PreparedReadiness,
        physical_scope: Option<ReadinessScopeV2>,
    ) -> Result<(), CoreError> {
        self.bind_preparation(
            JobPreparationBind {
                job,
                attempt,
                target,
                revision: catalog_revision,
                admitted,
                physical_scope,
            },
            None,
        )
    }

    pub(crate) fn bind_dispatched_preparation_refs(
        &self,
        dispatch: &execution::DispatchRecord,
        target: ResolvedPreparationTarget,
        admitted: dissect3d_api::PreparedReadiness,
        physical_scope: Option<ReadinessScopeV2>,
    ) -> Result<(), CoreError> {
        let witness = dispatch
            .readiness_witness
            .clone()
            .ok_or(CoreError::Conflict)?;
        self.bind_preparation(
            JobPreparationBind {
                job: dispatch.job_id.clone(),
                attempt: dispatch.attempt_id.clone(),
                target,
                revision: witness.catalog_revision.clone(),
                admitted,
                physical_scope,
            },
            Some(witness),
        )
    }

    fn bind_preparation(
        &self,
        bind: JobPreparationBind,
        witness: Option<Arc<DispatchReadinessWitness>>,
    ) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::BindJobPreparationRefs(
                Box::new(bind),
                witness,
                reply,
            ))
        })
    }

    pub(crate) fn query_latest_readiness(
        &self,
        id: String,
    ) -> Result<Option<ReadinessRecord>, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::QueryLatestReadiness(id, reply))
        })
    }

    pub(crate) fn interrupt_unfinished_preparation(&self) -> Result<(), CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::InterruptUnfinishedOnStartup(reply))
        })
    }

    pub(crate) fn has_nonterminal_preparation_ref(&self, id: String) -> Result<bool, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::HasNonterminalJobRef(id, reply))
        })
    }
}
