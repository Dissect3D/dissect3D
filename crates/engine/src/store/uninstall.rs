//! Offline data phase. Native installers own the payload and never open SQLite.
use super::*;
use dissect3d_platform::{RemovalGuard, RootPurpose};
use std::process::ExitCode;

pub fn uninstall_data(full: bool) -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mode = if full { "full" } else { "default" };
    if let [flag, selected, path, yes] = args.as_slice()
        && flag == "--uninstall-data"
        && selected == mode
        && yes == "--yes"
    {
        return match execute(Path::new(path), full) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!(
                    "Offline removal refused: {error:?}. Stop all engines and finish pending work before retrying the same removal."
                );
                ExitCode::FAILURE
            }
        };
    }
    eprintln!("Use the verified uninstaller to select a data root and confirm removal.");
    ExitCode::from(2)
}

fn execute(path: &Path, full: bool) -> Result<(), CoreError> {
    let data = OwnedRoot::open(path, RootPurpose::EngineData).map_err(CoreError::Platform)?;
    let guard = RemovalGuard::acquire(&data, full).map_err(CoreError::Platform)?;
    crate::deployment::validate_install_receipt(guard.lock()).map_err(CoreError::Platform)?;
    // Never initialize a new root, even for an explicit purge.
    data.file_metadata(&RelativePath::parse("authority.lock").map_err(CoreError::Platform)?)
        .map_err(CoreError::Platform)?;
    let lease = AuthorityLease::acquire(&data).map_err(CoreError::Platform)?;
    let plan = migrations::Plan::default();
    if full
        && guard.resuming
        && matches!(
            preflight::inspect(&data, &plan)?,
            preflight::PreflightStatus::FreshMissing
        )
    {
        // After the final database unlink, only the persistent authority lock may remain.
        if dissect3d_platform::scan_managed_root(&data, &Default::default())
            .map_err(CoreError::Platform)?
            .iter()
            .any(|(entry, _)| entry.as_str() != "authority.lock")
        {
            return Err(CoreError::InvalidStore);
        }
        return guard.settle().map_err(CoreError::Platform);
    }
    let store = Store::start_with_mode(data, lease, &CorePolicy::default(), None, plan, true)?;
    let _authority = store._lease.clone();
    let root = store.preparation_root();
    store.request(|reply| Command::Uninstall(full, false, reply))?;
    guard.mark_pending().map_err(CoreError::Platform)?;
    store.request(|reply| Command::Uninstall(full, true, reply))?;
    drop(store);
    if full {
        for name in [
            "metadata.sqlite3-shm",
            "metadata.sqlite3-wal",
            "metadata.sqlite3-journal",
            DATABASE_NAME,
        ] {
            let file = RelativePath::parse(name).map_err(CoreError::Platform)?;
            match root.remove_durable(&file) {
                Ok(()) | Err(PlatformError::NotFound) => {}
                Err(e) => return Err(CoreError::Platform(e)),
            }
        }
    }
    guard.settle().map_err(CoreError::Platform)
}

pub(super) fn run(
    root: &OwnedRoot,
    db: &mut Connection,
    full: bool,
    apply: bool,
) -> Result<(), CoreError> {
    let blocked: bool = sql(db.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM jobs LEFT JOIN job_execution USING (job_id)
             WHERE state IS NULL
                OR state NOT IN ('succeeded', 'partial', 'failed', 'canceled', 'interrupted')
                OR cleanup_status <> 'confirmed'
         )
         OR EXISTS (SELECT 1 FROM job_attempts WHERE cleanup_status <> 'confirmed')
         OR EXISTS (SELECT 1 FROM resource_reservations WHERE released = 0)
         OR EXISTS (SELECT 1 FROM accelerator_allocations WHERE state <> 'released')
         OR EXISTS (SELECT 1 FROM core_operations WHERE state IN ('queued', 'running'))
         OR EXISTS (SELECT 1 FROM storage_delete_claims)
         OR EXISTS (
             SELECT 1 FROM captured_inputs
             WHERE cleanup_state = 'deleting' AND deleting_operation_id IS NOT NULL
         )
         OR EXISTS (
             SELECT 1 FROM publication_allocations
             WHERE state NOT IN ('published', 'deleted', 'failed')
         )",
        [],
        |row| row.get(0),
    ))?;
    if blocked {
        return Err(CoreError::Busy);
    }
    if full {
        return if apply {
            managed_inventory::remove(root, db)
        } else {
            managed_inventory::validate(root, db)
        };
    }
    if !apply {
        return managed_inventory::validate_installations(root, db);
    }

    // All targets are quiescent. Keep every anchored inventory available until
    // the last tree is gone, even when two inactive realizations share a blob.
    let inventory = managed_inventory::managed_inventory(db)?;
    sql(db.execute("DELETE FROM active_installations", []))?;
    inventory.remove_trees(root)?;
    // No active installations remain. Include verified cache entries left by failed preparation.
    {
        let mut stmt = sql(db.prepare("SELECT sha256 FROM prepared_blobs"))?;
        for row in sql(stmt.query_map([], |row| row.get::<_, String>(0)))? {
            let key = sql(row)?;
            ContentDigest::parse(key.clone()).map_err(|_| CoreError::InvalidStore)?;
            root.reclaim_blob(&key, true).map_err(CoreError::Platform)?;
        }
    }
    // Use the same crash-recoverable claim and confirmation path as ordinary expiry.
    let tx = sql(db.transaction())?;
    sql(tx.execute(
        "UPDATE credentials SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        [now_ms()?],
    ))?;
    sql(tx.execute(
        "UPDATE captured_inputs SET cleanup_state = 'deleting'
         WHERE cleanup_state = 'complete' AND deleting_operation_id IS NULL",
        [],
    ))?;
    sql(tx.commit())?;
    let mut cursor = inputs::CleanupCursor::default();
    loop {
        let claims = inputs::claim_input_cleanup(
            db,
            &mut inputs::ActiveUploads::new(),
            &mut inputs::InputPinCounts::new(),
            &mut cursor,
            None,
            InputRetention::Keep,
        )?;
        if claims.is_empty() {
            break;
        }
        for claim in claims {
            crate::inputs::recovery::remove_claimed_files(root, &claim)
                .map_err(CoreError::Platform)?;
            inputs::confirm_input_cleanup(db, claim)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "uninstall_regressions.rs"]
mod tests;
