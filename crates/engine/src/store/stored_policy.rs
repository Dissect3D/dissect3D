//! Validate persisted policy before recovery can create a session or act on a hold.

use super::*;
use crate::domain::publication_policy::{
    MANIFEST_BYTES_PER_ATTEMPT_MAX, PART_SET_ATTEMPT_BYTES_MAX, PART_SET_COMMIT_FILES_MAX,
    PART_SET_FILE_BYTES_MAX,
};

pub(super) fn input_length(length: i64) -> Option<u64> {
    u64::try_from(length)
        .ok()
        .filter(|n| (1..=MAX_INPUT_BYTES).contains(n))
}

pub(super) fn file_length(length: i64, manifest: bool) -> Result<u64, CoreError> {
    let max = if manifest {
        MANIFEST_BYTES_PER_ATTEMPT_MAX
    } else {
        PART_SET_FILE_BYTES_MAX
    };
    u64::try_from(length)
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or(CoreError::InvalidStore)
}

/// Check policy and ownership together before recovery can act on a partial ledger.
/// Each active job grant needs a matching reservation owned by that attempt.
pub(super) fn validate(db: &Connection) -> Result<(), CoreError> {
    let invalid: bool = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials
            WHERE client_kind<>'cli' OR grant_policy NOT IN ('core-v1','submission-v1'))
        OR EXISTS(SELECT 1 FROM client_authorizations
            WHERE grant_policy NOT IN (
                'execution-v1','resource-management-v1','preparation.v1',
                'evaluation.qualify','storage.delete.v1',?2)
                AND NOT (authorization_id GLOB 'jg_*' AND grant_policy GLOB 'job-access-v1:*'))
        OR EXISTS(SELECT 1 FROM storage_delete_claims WHERE target_kind NOT IN ('result','input'))
        OR EXISTS(SELECT 1 FROM prepared_realizations WHERE target_kind NOT IN ('model','runtime'))
        OR EXISTS(SELECT 1 FROM submission_bindings WHERE canonicalization_version NOT IN (1,2))
        OR EXISTS(SELECT 1 FROM captured_inputs
            WHERE typeof(byte_length)<>'integer' OR byte_length NOT BETWEEN 1 AND ?1)
        OR EXISTS(SELECT 1 FROM input_upload_reservations
            WHERE typeof(declared_length)<>'integer' OR declared_length NOT BETWEEN 1 AND ?1)

        OR EXISTS(SELECT 1 FROM accelerator_allocations WHERE state<>'released'
            GROUP BY device_key HAVING count(*)>1)
        OR EXISTS(SELECT 1 FROM accelerator_allocations WHERE origin='job'
            GROUP BY attempt_id HAVING count(*)>1)
        OR EXISTS(SELECT 1 FROM resource_reservations WHERE released=0
            GROUP BY resource_id HAVING count(*)>1)
        OR EXISTS(SELECT 1 FROM accelerator_allocations a
            JOIN resource_reservations r ON r.resource_id=a.device_key
            WHERE a.state<>'released' AND r.released=0 AND a.attempt_id IS NOT r.attempt_id)
        OR EXISTS(SELECT 1 FROM accelerator_allocations a WHERE a.origin='job' AND a.state<>'released'
            AND NOT EXISTS(SELECT 1 FROM resource_reservations r
                WHERE r.attempt_id=a.attempt_id AND r.resource_id=a.device_key AND r.released=0))
        OR (EXISTS(SELECT 1 FROM accelerator_allocations WHERE state<>'released'
                AND memory_model='discrete_vram')
            AND EXISTS(SELECT 1 FROM resource_reservations WHERE released=0 AND resource_id LIKE 'cuda:%'))",
        rusqlite::params![
            i64::try_from(MAX_INPUT_BYTES).map_err(|_| CoreError::InvalidStore)?,
            dissect3d_api::OWNER_READ_GRANT,
        ],
        |r| r.get(0),
    ))?;
    if invalid {
        return Err(CoreError::InvalidStore);
    }

    operations(db)?;
    publications(db)?;
    allocations::validate_ledger(db)
}

fn operations(db: &Connection) -> Result<(), CoreError> {
    let mut statement = sql(db.prepare("SELECT kind,target_json FROM core_operations"))?;
    let mut rows = sql(statement.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let kind: String = sql(row.get(0))?;
        let target: Option<String> = sql(row.get(1))?;
        match (kind.as_str(), target.as_deref()) {
            ("engine.shutdown", None) => (),
            ("models.unload", Some(json)) => {
                operations::parse_target(json)?;
            }
            ("results.delete" | "storage.inputs.delete", Some(json)) => {
                storage_delete::stored_target(&kind, json)?;
            }
            (_, Some(json)) => {
                preparation::stored_target(&kind, json)?;
            }
            _ => return Err(CoreError::InvalidStore),
        }
    }
    Ok(())
}

fn publications(db: &Connection) -> Result<(), CoreError> {
    // Reclaim can remove individual files before releasing the original charge.
    let invalid: bool = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM result_files
            WHERE typeof(byte_length)<>'integer'
            OR byte_length NOT BETWEEN 1 AND CASE role WHEN 'manifest' THEN ?1 ELSE ?2 END)
        OR EXISTS(SELECT 1 FROM publication_allocations
            WHERE typeof(reserved_bytes)<>'integer' OR reserved_bytes NOT BETWEEN 1 AND ?3)
        OR EXISTS(SELECT 1 FROM publication_allocations a LEFT JOIN result_files f USING(result_id)
            GROUP BY a.result_id
            HAVING count(f.object_name)>?4
            OR coalesce(sum(f.byte_length),0)>a.reserved_bytes
            OR (a.state NOT IN ('reclaiming','deleting','deleted')
                AND coalesce(sum(f.byte_length),0)<>a.reserved_bytes))",
        rusqlite::params![
            i64::try_from(MANIFEST_BYTES_PER_ATTEMPT_MAX).map_err(|_| CoreError::InvalidStore)?,
            i64::try_from(PART_SET_FILE_BYTES_MAX).map_err(|_| CoreError::InvalidStore)?,
            i64::try_from(PART_SET_ATTEMPT_BYTES_MAX).map_err(|_| CoreError::InvalidStore)?,
            i64::try_from(PART_SET_COMMIT_FILES_MAX).map_err(|_| CoreError::InvalidStore)?,
        ],
        |r| r.get(0),
    ))?;
    if invalid {
        Err(CoreError::InvalidStore)
    } else {
        Ok(())
    }
}
