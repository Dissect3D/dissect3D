//! Immutable installation and readiness transactions.

use super::*;
use crate::domain::preparation::{
    ReadinessFreshness, ReadinessInvalidationReason, ReadinessStatus,
};

pub(super) fn record_blob(
    db: &mut Connection,
    record: PreparedBlobRecord,
) -> Result<(), CoreError> {
    let tx = transaction(db)?;
    let length = i64::try_from(record.byte_length).map_err(|_| CoreError::LimitReached)?;
    let previous: Option<i64> = sql(tx
        .query_row(
            "SELECT byte_length FROM prepared_blobs WHERE sha256=?1",
            [record.digest.as_str()],
            |row| row.get(0),
        )
        .optional())?;
    if previous.is_some_and(|stored| stored != length) {
        return Err(CoreError::Conflict);
    }
    if previous.is_none() {
        sql(tx.execute(
            "INSERT INTO prepared_blobs(sha256,byte_length,verified_at_ms) VALUES(?1,?2,?3)",
            rusqlite::params![record.digest.as_str(), length, now_ms()?],
        ))?;
    }
    sql(tx.commit())
}

pub(super) fn read_active(
    db: &Connection,
    target: &ResolvedPreparationTarget,
) -> Result<Option<PreparedRealizationRecord>, CoreError> {
    let (kind, id) = target.key();
    let row = sql(db.query_row(
        "SELECT r.realization_id,r.target_json,r.sha256 FROM active_installations a
         JOIN prepared_realizations r USING(realization_id) WHERE a.target_kind=?1 AND a.target_id=?2",
        [kind,id], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?)),
    ).optional())?;
    let Some((realization_id, target_json, digest)) = row else {
        return Ok(None);
    };
    let mut statement = sql(
        db.prepare("SELECT sha256 FROM prepared_blob_refs WHERE realization_id=?1 ORDER BY sha256")
    )?;
    let refs = sql(statement.query_map([&realization_id], |row| row.get::<_, String>(0)))?;
    let blobs = refs
        .map(|row| ContentDigest::parse(sql(row)?).map_err(|_| CoreError::InvalidStore))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(PreparedRealizationRecord {
        realization_id,
        target: read_json(&target_json)?,
        digest: ContentDigest::parse(digest).map_err(|_| CoreError::InvalidStore)?,
        blobs,
    }))
}

pub(super) fn latest_readiness(
    db: &Connection,
    configuration: &str,
) -> Result<Option<ReadinessRecord>, CoreError> {
    let row: Option<String> = sql(db.query_row(
        "SELECT record_json FROM readiness_records WHERE configuration_id=?1 ORDER BY sequence DESC LIMIT 1",
        [configuration], |row| row.get(0),
    ).optional())?;
    row.as_deref().map(read_json).transpose()
}

/// Resolve the exact immutable installation and catalog-scoped check in one read.
pub(super) fn active_readiness(
    db: &mut Connection,
    target: &ResolvedPreparationTarget,
    catalog_revision: &str,
) -> Result<Option<ActiveReadiness>, CoreError> {
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Deferred))?;
    let selection = read_active_readiness(&tx, target, catalog_revision)?;
    sql(tx.commit())?;
    Ok(selection)
}

fn read_active_readiness(
    db: &Connection,
    target: &ResolvedPreparationTarget,
    catalog_revision: &str,
) -> Result<Option<ActiveReadiness>, CoreError> {
    let Some(installation) = read_active(db, target)?.filter(|record| record.target == *target)
    else {
        return Ok(None);
    };
    let configuration =
        target.readiness_configuration(&installation.realization_id, catalog_revision);
    let readiness = latest_readiness(db, &configuration)?;
    if readiness.as_ref().is_some_and(|record| {
        record.configuration_id != configuration
            || record.realization_id != installation.realization_id
    }) {
        return Err(CoreError::InvalidStore);
    }
    Ok(Some(ActiveReadiness {
        installation,
        readiness,
    }))
}

/// Used inside the final immediate admission and launch transactions. The
/// potentially long filesystem verification precedes these bounded SQL reads.
pub(in crate::store) fn matches_installed_job(
    db: &Connection,
    job: &dissect3d_api::ResolvedJob,
    revision: &str,
) -> Result<bool, CoreError> {
    let target = ResolvedPreparationTarget::Model {
        model_id: job.selection.support_id.clone(),
        runtime_id: job.selection.runtime_id.clone(),
        variant: Some(job.selection.variant.clone()),
    };
    let Some(active) = read_active_readiness(db, &target, revision)? else {
        return Ok(false);
    };
    let admitted = &job.readiness;
    Ok(
        active.installation.realization_id == admitted.runtime_realization
            && active.installation.digest == admitted.integrity_sha256
            && active.readiness.is_some_and(|record| {
                record.ready_and_fresh()
                    && record.check_id == admitted.check_id
                    && record.fingerprint == admitted.fingerprint
            }),
    )
}

/// Pin the immutable tree for the exact running attempt before allowing launch.
pub(super) fn bind_job_preparation_refs(
    db: &mut Connection,
    job: &dissect3d_api::JobId,
    attempt: &str,
    target: &ResolvedPreparationTarget,
    revision: &str,
    admitted: &dissect3d_api::PreparedReadiness,
    physical_scope: Option<&crate::domain::preparation::ReadinessScopeV2>,
) -> Result<(), CoreError> {
    let tx = transaction(db)?;
    let json: Option<String> = sql(tx
        .query_row(
            "SELECT j.resolved_json FROM jobs j JOIN job_execution e USING(job_id)
         JOIN job_attempts a USING(job_id) WHERE j.job_id=?1 AND a.attempt_id=?2
         AND e.state='running' AND a.cleanup_status='pending'",
            [job.as_str(), attempt],
            |row| row.get(0),
        )
        .optional())?;
    let job_resolution: dissect3d_api::ResolvedJob = read_json(&json.ok_or(CoreError::Conflict)?)?;
    let selection = &job_resolution.selection;
    if job_resolution.readiness != *admitted
        || !matches!(target, ResolvedPreparationTarget::Model {model_id, runtime_id, variant}
        if model_id == &selection.support_id && runtime_id == &selection.runtime_id && variant.as_ref() == Some(&selection.variant))
    {
        return Err(CoreError::Conflict);
    }
    if !matches_installed_job(&tx, &job_resolution, revision)? {
        return Err(CoreError::Conflict);
    }
    let current = read_active_readiness(&tx, target, revision)?
        .and_then(|active| active.readiness)
        .ok_or(CoreError::Conflict)?;
    use crate::domain::preparation::StoredReadinessScope;
    match (current.scope, physical_scope) {
        (Some(StoredReadinessScope::V2(expected)), Some(observed)) if &expected == observed => {
            validate_attempt_device(&tx, attempt, observed)?;
        }
        (Some(StoredReadinessScope::V2(_)), _) | (_, Some(_)) => return Err(CoreError::Conflict),
        (_, None) => {}
    }
    sql(tx.execute(
        "INSERT INTO job_preparation_refs(job_id,realization_id) VALUES(?1,?2)
         ON CONFLICT(job_id,realization_id) DO NOTHING",
        [job.as_str(), &admitted.runtime_realization],
    ))?;
    sql(tx.commit())
}

fn validate_attempt_device(
    db: &Connection,
    attempt: &str,
    scope: &crate::domain::preparation::ReadinessScopeV2,
) -> Result<(), CoreError> {
    use dissect3d_api::AcceleratorKind;
    let allocation: Option<(String, String, String)> = sql(db
        .query_row(
            "SELECT device_id,device_key,memory_model FROM accelerator_allocations
         WHERE attempt_id=?1 AND origin='job' AND state='held'",
            [attempt],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional())?;
    let (ordinal, key, memory) = allocation.ok_or(CoreError::Conflict)?;
    if ordinal != scope.selected_ordinal {
        return Err(CoreError::Conflict);
    }
    match scope.accelerator_kind {
        AcceleratorKind::Cuda if memory == "discrete_vram" => {
            let raw = key.strip_prefix("physical:").ok_or(CoreError::Conflict)?;
            let hmac = super::super::schema::read_installation_key(db)?
                .bind_device(AcceleratorKind::Cuda, raw)
                .map_err(|_| CoreError::InvalidStore)?;
            if hmac != scope.keyed_physical_device_hmac {
                return Err(CoreError::Conflict);
            }
        }
        AcceleratorKind::Mps if memory == "unified_memory" && key == ordinal => {}
        _ => return Err(CoreError::Conflict),
    }
    Ok(())
}

fn insert_readiness(
    tx: &Transaction<'_>,
    readiness: &ReadinessRecord,
    operation: Option<&OperationId>,
) -> Result<(), CoreError> {
    ContentDigest::parse(readiness.configuration_id.clone()).map_err(|_| CoreError::Conflict)?;
    if readiness.checked_at_ms < 0 || !super::super::execution::is_safe_code(&readiness.check_id) {
        return Err(CoreError::Conflict);
    }
    let json = encode(readiness, 16384)?;
    sql(tx.execute(
        "INSERT INTO readiness_records(check_id,operation_id,configuration_id,realization_id,checked_at_ms,record_json)
         VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![readiness.check_id,operation.map(OperationId::as_str),readiness.configuration_id,
            readiness.realization_id,readiness.checked_at_ms,json],
    ))?;
    Ok(())
}

/// Settle the admitted scope only. A newer catalog configuration or host
/// fingerprint may have been verified while this attempt was running.
pub(in crate::store) fn invalidate_job_readiness_in_tx(
    tx: &Transaction<'_>,
    job_id: &str,
    attempt_id: &str,
    reason: ReadinessInvalidationReason,
    now: i64,
) -> Result<(), CoreError> {
    let admitted = sql(tx
        .query_row(
            "SELECT admitted.configuration_id, admitted.realization_id,
                json_extract(j.resolved_json, '$.readiness.fingerprint')
         FROM job_preparation_refs refs
         JOIN jobs j ON j.job_id=refs.job_id
         JOIN active_installations active ON active.realization_id=refs.realization_id
         JOIN readiness_records admitted ON admitted.realization_id=refs.realization_id
           AND admitted.check_id=json_extract(j.resolved_json, '$.readiness.check_id')
           AND json_extract(admitted.record_json, '$.fingerprint')=
               json_extract(j.resolved_json, '$.readiness.fingerprint')
         WHERE refs.job_id=?1",
            [job_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional())?;
    let Some((configuration_id, realization_id, fingerprint)) = admitted else {
        return Ok(());
    };
    let mut record = latest_readiness(tx, &configuration_id)?.ok_or(CoreError::InvalidStore)?;
    if record.configuration_id != configuration_id || record.realization_id != realization_id {
        return Err(CoreError::InvalidStore);
    }
    if record.fingerprint.as_str() != fingerprint {
        return Ok(());
    }

    record.check_id = format!("offline_{attempt_id}");
    record.checked_at_ms = now.max(record.checked_at_ms);
    record.status = ReadinessStatus::Invalid;
    record.freshness = ReadinessFreshness::Invalidated;
    if !record.invalidation_reasons.contains(&reason) {
        record.invalidation_reasons.push(reason);
    }
    let finding = reason.finding();
    if !record
        .findings
        .iter()
        .any(|existing| existing.code == finding.code)
    {
        record.findings.push(finding);
    }
    insert_readiness(tx, &record, None)
}

pub(super) fn record_readiness(
    db: &mut Connection,
    readiness: ReadinessRecord,
    settlement: Option<VerificationSettlement>,
) -> Result<(), CoreError> {
    let tx = transaction(db)?;
    let active: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_installations WHERE realization_id=?1)",
        [&readiness.realization_id],
        |row| row.get(0),
    ))?;
    if !active {
        return Err(CoreError::NotFound);
    }
    if latest_readiness(&tx, &readiness.configuration_id)?.is_some_and(|stored| {
        stored.realization_id != readiness.realization_id
            || stored.checked_at_ms > readiness.checked_at_ms
    }) {
        return Err(CoreError::Conflict);
    }
    if let Some(settlement) = settlement {
        let id = &settlement.operation_id;
        let operation = snapshot(&tx, id, None)?;
        let target = resolved_target(&tx, id)?;
        let active = read_active(&tx, &target)?.ok_or(CoreError::NotFound)?;
        if prepare_kind(operation.kind)
            || operation.phase != Phase::Verifying
            || active.target != target
            || active.realization_id != readiness.realization_id
            || readiness.ready_and_fresh() == settlement.error.is_some()
        {
            return Err(CoreError::Conflict);
        }
        let phase = if settlement.error.is_some() {
            Phase::Failed
        } else {
            Phase::Verified
        };
        insert_readiness(&tx, &readiness, Some(id))?;
        settle_evidence(&tx, id, &readiness, phase, settlement.error)?;
    } else {
        insert_readiness(&tx, &readiness, None)?;
    }
    sql(tx.commit())
}

pub(super) fn activate(
    db: &mut Connection,
    operation: &OperationId,
    mut candidate: PreparedRealizationRecord,
    mut readiness: ReadinessRecord,
    catalog_revision: Option<&str>,
    requires_current_physical_scope: bool,
) -> Result<ActivationOutcome, CoreError> {
    let tx = transaction(db)?;
    let record = snapshot(&tx, operation, None)?;
    let resolved = resolved_target(&tx, operation)?;
    if !prepare_kind(record.kind)
        || record.phase != Phase::Activating
        || candidate.target != resolved
        || candidate.realization_id != readiness.realization_id
        || !readiness.ready_and_fresh()
    {
        return Err(CoreError::Conflict);
    }
    candidate.blobs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    candidate.blobs.dedup();
    let (phase, outcome) = if let Some(active) = read_active(&tx, &candidate.target)? {
        if let Some(revision) = catalog_revision {
            readiness.configuration_id =
                resolved.readiness_configuration(&active.realization_id, revision);
        }
        let ready = latest_readiness(&tx, &readiness.configuration_id)?;
        if active.target != candidate.target
            || active.digest != candidate.digest
            || active.blobs != candidate.blobs
            || !ready.is_some_and(|record| {
                record.realization_id == active.realization_id
                    && record.fingerprint == readiness.fingerprint
                    && record.ready_and_fresh()
                    && !(requires_current_physical_scope
                        && record.requires_physical_reverification())
            })
        {
            return Ok(ActivationOutcome::AlreadyPreparedConflict);
        }
        readiness.realization_id = active.realization_id;
        (
            Phase::AlreadyPrepared,
            ActivationOutcome::AlreadyPreparedActiveReady,
        )
    } else {
        let (kind, id) = candidate.target.key();
        sql(tx.execute(
            "INSERT INTO prepared_realizations(realization_id,target_kind,target_id,target_json,sha256)
             VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![candidate.realization_id,kind,id,encode(&resolved, 4096)?,candidate.digest.as_str()],
        ))?;
        for blob in &candidate.blobs {
            sql(tx.execute(
                "INSERT INTO prepared_blob_refs(realization_id,sha256) VALUES(?1,?2)",
                [candidate.realization_id.as_str(), blob.as_str()],
            ))?;
        }
        sql(tx.execute(
            "INSERT INTO active_installations(target_kind,target_id,realization_id,activated_at_ms) VALUES(?1,?2,?3,?4)",
            rusqlite::params![kind,id,candidate.realization_id,now_ms()?],
        ))?;
        insert_readiness(&tx, &readiness, Some(operation))?;
        (Phase::Activated, ActivationOutcome::Activated)
    };
    settle_evidence(&tx, operation, &readiness, phase, None)?;
    sql(tx.commit())?;
    Ok(outcome)
}
