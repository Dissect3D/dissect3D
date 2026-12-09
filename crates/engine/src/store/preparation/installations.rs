//! Immutable installation and readiness transactions.

use super::*;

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
