//! Immutable installation and readiness transactions.

use super::*;
use crate::domain::preparation::{
    DispatchReadinessWitness, ReadinessFreshness, ReadinessInvalidationReason, ReadinessStatus,
    StoredReadinessScope,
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
    let persisted: ResolvedPreparationTarget = read_json(&target_json)?;
    if persisted.key() != (kind, id) {
        return Err(CoreError::InvalidStore);
    }
    Ok(Some(PreparedRealizationRecord {
        realization_id,
        target: persisted,
        digest: ContentDigest::parse(digest).map_err(|_| CoreError::InvalidStore)?,
        blobs,
    }))
}

/// Read the selection of the one active installation keyed by model ID.
pub(super) fn read_active_model_target(
    db: &Connection,
    model_id: &str,
) -> Result<Option<ResolvedPreparationTarget>, CoreError> {
    let json: Option<String> = sql(db
        .query_row(
            "SELECT r.target_json FROM active_installations a
             JOIN prepared_realizations r USING(realization_id)
             WHERE a.target_kind='model' AND a.target_id=?1",
            [model_id],
            |row| row.get(0),
        )
        .optional())?;
    let Some(json) = json else {
        return Ok(None);
    };
    let target: ResolvedPreparationTarget = read_json(&json)?;
    if target.key() != ("model", model_id) {
        return Err(CoreError::InvalidStore);
    }
    Ok(Some(target))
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

/// Read the original check and the latest committed check together. Choose the
/// latest row before checking operation provenance so an invalidation cannot
/// be hidden by an older successful verify.
pub(in crate::store) fn read_dispatch_verification(
    db: &Connection,
    target: &ResolvedPreparationTarget,
    revision: &str,
    admitted: &dissect3d_api::PreparedReadiness,
) -> Result<Option<DispatchVerification>, CoreError> {
    let (kind, id) = target.key();
    if kind != "model" {
        return Ok(None);
    }
    let configuration = target.readiness_configuration(&admitted.runtime_realization, revision);
    let row = sql(db
        .query_row(
            "SELECT installation.target_json, p.resolved_target_json,
                original.record_json, latest.record_json, latest.sequence, latest.check_id
         FROM active_installations active
         JOIN prepared_realizations installation USING(realization_id)
         JOIN readiness_records original ON original.check_id=?6
              AND original.configuration_id=?5 AND original.realization_id=active.realization_id
         JOIN readiness_records latest ON latest.sequence=(
              SELECT sequence FROM readiness_records
              WHERE configuration_id=?5 ORDER BY sequence DESC LIMIT 1)
         JOIN core_operations op ON op.operation_id=latest.operation_id
         JOIN preparation_operations p ON p.operation_id=op.operation_id
         WHERE active.target_kind=?1 AND active.target_id=?2
           AND active.realization_id=?3 AND installation.sha256=?4
           AND latest.realization_id=active.realization_id AND latest.sequence>original.sequence
           AND op.kind='models.verify' AND op.state='succeeded'
           AND op.phase='verified' AND op.error_code IS NULL
           AND p.active_realization_id=active.realization_id",
            rusqlite::params![
                kind,
                id,
                admitted.runtime_realization,
                admitted.integrity_sha256.as_str(),
                configuration,
                admitted.check_id,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional())?;
    let Some((installation_target, operation_target, original, selected, sequence, check_id)) = row
    else {
        return Ok(None);
    };
    if read_json::<ResolvedPreparationTarget>(&installation_target)? != *target
        || read_json::<ResolvedPreparationTarget>(&operation_target)? != *target
    {
        return Ok(None);
    }
    let original: ReadinessRecord = read_json(&original)?;
    let selected: ReadinessRecord = read_json(&selected)?;
    if original.configuration_id != configuration
        || selected.configuration_id != configuration
        || selected.check_id != check_id
    {
        return Ok(None);
    }
    Ok(Some(DispatchVerification {
        original,
        selected,
        sequence,
    }))
}

/// Used inside the final immediate admission and launch transactions. The
/// potentially long filesystem verification precedes these bounded SQL reads.
pub(in crate::store) fn matches_installed_job(
    db: &Connection,
    job: &dissect3d_api::ResolvedJob,
    revision: &str,
) -> Result<bool, CoreError> {
    let target = ResolvedPreparationTarget::for_job(job);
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

pub(in crate::store) fn matches_dispatch_witness(
    db: &Connection,
    job: &dissect3d_api::ResolvedJob,
    witness: &DispatchReadinessWitness,
) -> Result<bool, CoreError> {
    let admitted = &job.readiness;
    let target = ResolvedPreparationTarget::for_job(job);
    if target != witness.target
        || admitted.check_id != witness.original_check_id
        || admitted.runtime_realization != witness.realization_id
        || admitted.integrity_sha256 != witness.realization_digest
        || admitted.fingerprint != witness.scope_digest
        || target.readiness_configuration(&witness.realization_id, &witness.catalog_revision)
            != witness.configuration_id
    {
        return Ok(false);
    }
    if let Some(sequence) = witness.selected_sequence {
        let StoredReadinessScope::V2(scope) = &witness.scope else {
            return Ok(false);
        };
        let Some(checks) =
            read_dispatch_verification(db, &target, &witness.catalog_revision, admitted)?
        else {
            return Ok(false);
        };
        let key = super::super::schema::read_installation_key(db)?;
        return Ok(checks.sequence == sequence
            && checks.selected.check_id == witness.selected_check_id
            && scope
                .fingerprint(&witness.realization_digest, &key)
                .as_ref()
                == Ok(&witness.scope_digest)
            && checks
                .original
                .equivalent_dispatch_check(&checks.selected, admitted, scope));
    }
    let Some(active) = read_active_readiness(db, &target, &witness.catalog_revision)? else {
        return Ok(false);
    };
    Ok(witness.selected_check_id == witness.original_check_id
        && active.installation.realization_id == witness.realization_id
        && active.installation.digest == witness.realization_digest
        && active.readiness.is_some_and(|record| {
            record.ready_and_fresh()
                && record.check_id == witness.selected_check_id
                && record.fingerprint == witness.scope_digest
                && record
                    .scope
                    .as_ref()
                    .is_some_and(|scope| witness.scope.invalidations_from(scope).is_empty())
        }))
}

/// Pin the immutable tree for the exact running attempt before allowing launch.
pub(super) fn bind_job_preparation_refs(
    db: &mut Connection,
    request: &JobPreparationBind,
    witness: Option<&DispatchReadinessWitness>,
) -> Result<(), CoreError> {
    let JobPreparationBind {
        job,
        attempt,
        target,
        revision,
        admitted,
        physical_scope,
    } = request;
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
    if job_resolution.readiness != *admitted
        || *target != ResolvedPreparationTarget::for_job(&job_resolution)
    {
        return Err(CoreError::Conflict);
    }
    let scope = if let Some(witness) = witness {
        if witness.catalog_revision != *revision
            || !matches_dispatch_witness(&tx, &job_resolution, witness)?
        {
            return Err(CoreError::Conflict);
        }
        Some(witness.scope.clone())
    } else {
        if job_resolution.evidence_scope == "input-admission"
            || !matches_installed_job(&tx, &job_resolution, revision)?
        {
            return Err(CoreError::Conflict);
        }
        read_active_readiness(&tx, target, revision)?
            .and_then(|active| active.readiness)
            .ok_or(CoreError::Conflict)?
            .scope
    };
    match (scope, physical_scope.as_ref()) {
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

pub(in crate::store) fn validate_attempt_device(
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
    witness: Option<&DispatchReadinessWitness>,
) -> Result<(), CoreError> {
    let admitted = sql(tx
        .query_row(
            "SELECT selected.record_json
         FROM job_preparation_refs refs
         JOIN jobs j ON j.job_id=refs.job_id
         JOIN active_installations active ON active.realization_id=refs.realization_id
         JOIN readiness_records selected ON selected.realization_id=refs.realization_id
           AND selected.check_id=coalesce(?2,json_extract(j.resolved_json, '$.readiness.check_id'))
           AND json_extract(selected.record_json, '$.fingerprint')=
               json_extract(j.resolved_json, '$.readiness.fingerprint')
         WHERE refs.job_id=?1",
            rusqlite::params![
                job_id,
                witness.map(|proof| proof.selected_check_id.as_str())
            ],
            |row| row.get::<_, String>(0),
        )
        .optional())?;
    let Some(selected) = admitted
        .as_deref()
        .map(read_json::<ReadinessRecord>)
        .transpose()?
    else {
        return Ok(());
    };
    let mut record =
        latest_readiness(tx, &selected.configuration_id)?.ok_or(CoreError::InvalidStore)?;
    if record.configuration_id != selected.configuration_id
        || record.realization_id != selected.realization_id
    {
        return Err(CoreError::InvalidStore);
    }
    if record.fingerprint != selected.fingerprint
        || record.scope != selected.scope
        || witness.is_some_and(|proof| selected.scope.as_ref() != Some(&proof.scope))
    {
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

pub(super) fn invalidate_bound_installation(
    db: &mut Connection,
    witness: &DispatchReadinessWitness,
    reason: ReadinessInvalidationReason,
) -> Result<(), CoreError> {
    let tx = transaction(db)?;
    let Some(active) = read_active_readiness(&tx, &witness.target, &witness.catalog_revision)?
    else {
        return Ok(());
    };
    let Some(mut record) = active.readiness else {
        return Ok(());
    };
    if active.installation.realization_id != witness.realization_id
        || active.installation.digest != witness.realization_digest
        || record.configuration_id != witness.configuration_id
        || record.check_id != witness.selected_check_id
        || record.fingerprint != witness.scope_digest
        || record.scope.as_ref() != Some(&witness.scope)
    {
        return Ok(());
    }
    record.check_id = random_id("integrity_")?;
    record.checked_at_ms = now_ms()?.max(record.checked_at_ms);
    record.status = ReadinessStatus::Invalid;
    record.freshness = ReadinessFreshness::Invalidated;
    record.invalidation_reasons.push(reason);
    record.findings.push(reason.finding());
    insert_readiness(&tx, &record, None)?;
    sql(tx.commit())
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
