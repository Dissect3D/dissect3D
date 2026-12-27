//! Reclaim Store-selected preparation files while the engine is offline.

use super::*;
use crate::preparation::{installation_path, legacy_installation_path};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

/// Preview or remove one installed model or runtime while the engine is stopped.
pub fn remove_installation(
    root: OwnedRoot,
    kind: &str,
    id: &str,
    apply: bool,
) -> Result<Value, CoreError> {
    let lease = AuthorityLease::acquire(&root).map_err(CoreError::Platform)?;
    let store = Store::start_with_mode(
        root,
        lease,
        &CorePolicy::default(),
        None,
        crate::store::migrations::Plan::default(),
        true,
    )?;
    store.remove_installation(kind, id, apply)
}

impl Store {
    /// The caller must hold the offline authority lease through this Store.
    pub(crate) fn remove_installation(
        &self,
        kind: &str,
        id: &str,
        apply: bool,
    ) -> Result<Value, CoreError> {
        self.request(|reply| {
            Command::Preparation(PreparationCommand::RemoveInstallation(
                kind.to_owned(),
                id.to_owned(),
                apply,
                reply,
            ))
        })
    }
}

pub(super) fn remove(
    root: &OwnedRoot,
    db: &mut Connection,
    kind: &str,
    id: &str,
    apply: bool,
) -> Result<Value, CoreError> {
    let prefix = match kind {
        "model" => "mdl_",
        "runtime" => "rtp_",
        _ => return Err(CoreError::NotFound),
    };
    if !valid_component(id, prefix) {
        return Err(CoreError::NotFound);
    }
    let active = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_installations WHERE target_kind=?1 AND target_id=?2)",
        [kind, id],
        |row| row.get::<_, bool>(0),
    ))?;
    let paths = paths(db, kind, id)?;
    let mut report = json!({
        "target_kind": kind, "target_id": id, "active": active,
        "blocked": false, "blockers": [], "reclaimable_bytes": 0, "reclaimed_bytes": 0,
        "reclaimed_items": 0, "failed_items": 0,
    });
    if paths.is_empty() {
        return Ok(report);
    }
    let blockers = blockers(db, kind, id)?;
    if !blockers.is_empty() {
        report["blocked"] = json!(true);
        report["blockers"] = json!(blockers);
        return Ok(report);
    }
    let blobs = unshared_blobs(db, kind, id)?;
    let reclaim = |apply| {
        paths
            .iter()
            .map(move |path| root.reclaim_installation(path, apply))
            .chain(blobs.iter().map(move |blob| root.reclaim_blob(blob, apply)))
    };
    let mut bytes = 0u64;
    for estimate in reclaim(false) {
        bytes = bytes
            .checked_add(estimate.map_err(CoreError::Platform)?)
            .ok_or(CoreError::LimitReached)?;
    }
    report["reclaimable_bytes"] = json!(bytes);
    if !apply {
        return Ok(report);
    }

    // Keep realization and readiness history for existing receipts and results.
    // Committing the inactive pointer first also makes a failed file sweep
    // retryable from the same historic realization rows without a new schema.
    let tx = transaction(db)?;
    sql(tx.execute(
        "DELETE FROM active_installations WHERE target_kind=?1 AND target_id=?2",
        [kind, id],
    ))?;
    sql(tx.commit())?;
    report["active"] = json!(false);
    let (mut reclaimed, mut completed, mut failed) = (0u64, 0usize, 0usize);
    for result in reclaim(true) {
        match result {
            Ok(bytes) => {
                reclaimed = reclaimed
                    .checked_add(bytes)
                    .ok_or(CoreError::LimitReached)?;
                completed += usize::from(bytes > 0);
            }
            Err(_) => failed += 1,
        }
    }
    report["reclaimed_bytes"] = json!(reclaimed);
    report["reclaimed_items"] = json!(completed);
    report["failed_items"] = json!(failed);
    if failed != 0 {
        report["blocked"] = json!(true);
        report["blockers"] = json!(["removal_incomplete"]);
    }
    Ok(report)
}

fn valid_component(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 96
            && suffix.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte)
            })
    })
}

fn paths(db: &Connection, kind: &str, id: &str) -> Result<Vec<RelativePath>, CoreError> {
    let mut stmt = sql(db.prepare(
        "SELECT target_id, target_json, realization_id FROM prepared_realizations
         WHERE target_kind=?1 AND (target_id=?2 OR ?1='runtime') ORDER BY realization_id",
    ))?;
    let rows = sql(stmt.query_map([kind, id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    }))?;
    let mut paths = Vec::new();
    let mut other_paths = BTreeSet::new();
    for row in rows {
        let (ids, target_json, realization) = sql(row)?;
        let target: ResolvedPreparationTarget = read_json(&target_json)?;
        if target.key() != (kind, &ids)
            || !valid_component(&ids, if kind == "model" { "mdl_" } else { "rtp_" })
            || !valid_component(&realization, "rel_")
        {
            return Err(CoreError::InvalidStore);
        }
        let current =
            installation_path(&target, &realization).map_err(|_| CoreError::InvalidStore)?;
        if ids != id {
            other_paths.insert(current.as_str().to_owned());
            continue;
        }
        paths.push(current);
        if kind == "runtime" {
            paths.push(
                legacy_installation_path(&target, &realization)
                    .map_err(|_| CoreError::InvalidStore)?,
            );
        }
    }
    if paths.iter().any(|path| other_paths.contains(path.as_str())) {
        return Err(CoreError::Conflict);
    }
    paths.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    paths.dedup_by(|left, right| left.as_str() == right.as_str());
    Ok(paths)
}

fn blockers(db: &Connection, kind: &str, id: &str) -> Result<Vec<&'static str>, CoreError> {
    let mut blockers = Vec::new();
    if sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM core_operations op JOIN preparation_operations p USING(operation_id)
                       WHERE op.state IN ('queued','running'))",
        [],
        |row| row.get::<_, bool>(0),
    ))? {
        blockers.push("preparation_in_progress");
    }
    if kind == "runtime" && sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM active_installations a JOIN prepared_realizations r USING(realization_id)
                       WHERE a.target_kind='model' AND json_extract(r.target_json,'$.runtime_id')=?1)",
        [id],
        |row| row.get::<_, bool>(0),
    ))? {
        blockers.push("active_model_dependency");
    }
    let (live, pending): (bool, bool) = sql(db.query_row(
        "WITH matching_jobs(job_id) AS (
             SELECT job_id FROM job_preparation_refs JOIN prepared_realizations USING(realization_id)
              WHERE target_kind=?1 AND target_id=?2
             UNION
             SELECT job_id FROM jobs WHERE json_extract(resolved_json, CASE ?1
                 WHEN 'model' THEN '$.selection.support_id' ELSE '$.selection.runtime_id' END)=?2
         )
         SELECT EXISTS(SELECT 1 FROM matching_jobs LEFT JOIN job_execution e USING(job_id)
                        WHERE e.state IS NULL OR e.state IN ('queued','running','cancel_requested')),
                EXISTS(SELECT 1 FROM matching_jobs LEFT JOIN job_execution e USING(job_id)
                            LEFT JOIN job_attempts a USING(job_id)
                        WHERE e.cleanup_status='fault' OR a.cleanup_status <> 'confirmed'
                           OR EXISTS(SELECT 1 FROM resource_reservations r
                                     WHERE r.attempt_id=a.attempt_id AND r.released=0)
                           OR EXISTS(SELECT 1 FROM accelerator_allocations d
                                     WHERE d.attempt_id=a.attempt_id AND d.state<>'released'))",
        [kind, id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    if live {
        blockers.push("active_jobs");
    }
    let standalone = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM accelerator_allocations a
                       WHERE a.origin='standalone' AND a.state<>'released' AND (
                          (?1='model' AND a.model_id=?2) OR (?1='runtime' AND EXISTS (
                            SELECT 1 FROM prepared_realizations r WHERE r.target_kind='model'
                             AND r.target_id=a.model_id AND json_extract(r.target_json,'$.runtime_id')=?2))))",
        [kind, id],
        |row| row.get::<_, bool>(0),
    ))?;
    if pending || standalone {
        blockers.push("cleanup_unconfirmed");
    }
    Ok(blockers)
}

fn unshared_blobs(db: &Connection, kind: &str, id: &str) -> Result<Vec<String>, CoreError> {
    let mut stmt = sql(db.prepare(
        "SELECT DISTINCT b.sha256 FROM prepared_blob_refs b JOIN prepared_realizations r USING(realization_id)
          WHERE r.target_kind=?1 AND r.target_id=?2 AND NOT EXISTS (
            SELECT 1 FROM prepared_blob_refs keep JOIN active_installations a USING(realization_id)
             WHERE keep.sha256=b.sha256 AND (a.target_kind<>?1 OR a.target_id<>?2)) ORDER BY b.sha256",
    ))?;
    let rows = sql(stmt.query_map([kind, id], |row| row.get::<_, String>(0)))?;
    rows.map(|digest| {
        let digest = sql(digest)?;
        ContentDigest::parse(digest.clone()).map_err(|_| CoreError::InvalidStore)?;
        Ok(digest)
    })
    .collect()
}
