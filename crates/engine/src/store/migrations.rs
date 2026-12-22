//! Ordered Store upgrades under the actor's exclusive lease.

use super::*;
use rusqlite::backup::{Backup, StepResult};
use std::fs::File;
use std::io::Read;

#[cfg(feature = "test-support")]
pub(super) mod probes;

struct Migration {
    version: i64,
    step_id: &'static str,
    apply: fn(&Transaction<'_>) -> Result<(), CoreError>,
    target: image::SchemaDescriptor,
}

/// An empty plan accepts only the baseline schema.
#[derive(Default)]
pub(super) struct Plan {
    steps: Vec<Migration>,
    #[cfg(feature = "test-support")]
    probe: Option<Arc<probes::Observation>>,
}

impl Plan {
    pub(super) fn target(&self) -> &image::SchemaDescriptor {
        self.steps.last().map_or(&image::BASELINE, |s| &s.target)
    }

    pub(super) fn descriptor(&self, version: i64) -> Result<&image::SchemaDescriptor, CoreError> {
        if version == SCHEMA_VERSION {
            return Ok(&image::BASELINE);
        }
        self.steps
            .iter()
            .find(|s| s.version == version)
            .map(|s| &s.target)
            .ok_or(CoreError::StoreIncompatible)
    }

    /// Each target must extend the previous history by exactly its own step.
    pub(super) fn validate(&self) -> Result<(), CoreError> {
        let mut previous = &image::BASELINE;
        for step in &self.steps {
            if previous.version.checked_add(1) != Some(step.version)
                || step.step_id.is_empty()
                || previous.history.iter().any(|(_, id)| *id == step.step_id)
                || step.target.version != step.version
                || step.target.history.split_last()
                    != Some((&(step.version, step.step_id), previous.history))
            {
                return Err(CoreError::StoreIncompatible);
            }
            previous = &step.target;
        }
        Ok(())
    }

    pub(super) fn migrate(
        &self,
        conn: &mut Connection,
        root: &OwnedRoot,
        from: i64,
    ) -> Result<(), CoreError> {
        let source = self.descriptor(from)?;
        validate_store(conn, source)?;
        self.backup(conn, root, source)?;

        // Recheck the source under the write lock and commit the entire chain together.
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        validate_store(&tx, source)?;
        for step in self.steps.iter().filter(|s| s.version > from) {
            #[cfg(feature = "test-support")]
            if let Some(probe) = &self.probe {
                probe.started();
            }
            (step.apply)(&tx)?;
            #[cfg(feature = "test-support")]
            if let Some(probe) = &self.probe {
                probe.after_write(step.version)?;
            }
            sql(tx.execute(
                "INSERT INTO schema_migrations(version,step_id) VALUES(?1,?2)",
                rusqlite::params![step.version, step.step_id],
            ))?;
            sql(tx.pragma_update(None, "user_version", step.version))?;
            validate_store(&tx, &step.target)?;
        }
        sql(tx.commit())?;
        #[cfg(feature = "test-support")]
        if let Some(probe) = &self.probe {
            probe.committed();
        }
        Ok(())
    }

    fn backup(
        &self,
        conn: &Connection,
        root: &OwnedRoot,
        source: &image::SchemaDescriptor,
    ) -> Result<(), CoreError> {
        let io = |_: std::io::Error| CoreError::StoreUnavailable;
        let scratch = tempfile::Builder::new()
            .prefix("dissect3d-backup-")
            .tempdir()
            .map_err(io)?;
        let private = OwnedRoot::create_private(
            &scratch.path().join("private"),
            dissect3d_platform::RootPurpose::EngineData,
        )
        .map_err(CoreError::Platform)?;
        let snapshot = verified_snapshot(conn, &private, source)?;
        let length = snapshot.metadata().map_err(io)?.len();
        let name = ids::random_id("recovery/store-")?;
        let staged = RelativePath::parse(format!("{name}.partial")).map_err(CoreError::Platform)?;
        let published =
            RelativePath::parse(format!("{name}.sqlite3")).map_err(CoreError::Platform)?;
        let mut writer = root
            .begin_recovery_snapshot(&staged, length)
            .map_err(CoreError::Platform)?;
        let expected = stream_snapshot(snapshot, length, |chunk| {
            writer.write_chunk(chunk).map_err(CoreError::Platform)
        })?;

        #[cfg(feature = "test-support")]
        if let Some(probe) = &self.probe {
            probe.before_sync()?;
        }
        writer.finish(&published).map_err(CoreError::Platform)?;

        // Verify the published bytes through a new handle before allowing any writes.
        let durable = root
            .open_read_only(&published)
            .map_err(CoreError::Platform)?;
        if stream_snapshot(durable, length, |_| Ok(()))? != expected {
            return Err(CoreError::StoreUnavailable);
        }
        #[cfg(feature = "test-support")]
        if let Some(probe) = &self.probe {
            probe.published(root.path_for_native_vfs(&published));
        }
        Ok(())
    }
}

fn verified_snapshot(
    conn: &Connection,
    private: &OwnedRoot,
    source: &image::SchemaDescriptor,
) -> Result<File, CoreError> {
    let io = |_: std::io::Error| CoreError::StoreUnavailable;
    let path = private.path().join(DATABASE_NAME);
    drop(File::create_new(&path).map_err(io)?);
    let mut destination = open_internal_database(&path)?;

    // Refuse startup on contention so a busy source cannot stall the actor.
    if !matches!(
        sql(sql(Backup::new(conn, &mut destination))?.step(-1))?,
        StepResult::Done
    ) {
        return Err(CoreError::StoreUnavailable);
    }
    destination
        .close()
        .map_err(|_| CoreError::StoreUnavailable)?;

    // Validate only the main file, independently of any scratch sidecars.
    let standalone = private.path().join("snapshot.sqlite3");
    std::fs::rename(&path, &standalone).map_err(io)?;
    let verified = open_internal_database(&standalone)?;
    sql(verified.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON"))?;
    validate_store(&verified, source)?;
    verified.close().map_err(|_| CoreError::StoreUnavailable)?;
    File::open(standalone).map_err(io)
}

fn stream_snapshot(
    mut file: File,
    length: u64,
    mut consume: impl FnMut(&[u8]) -> Result<(), CoreError>,
) -> Result<[u8; 32], CoreError> {
    let io = |_: std::io::Error| CoreError::StoreUnavailable;
    if file.metadata().map_err(io)?.len() != length {
        return Err(CoreError::StoreUnavailable);
    }

    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut remaining = length;
    while remaining > 0 {
        let size = remaining.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..size];
        file.read_exact(chunk).map_err(io)?;
        consume(chunk)?;
        digest.update(chunk);
        remaining -= size as u64;
    }
    Ok(digest.finalize().into())
}

fn validate_store(db: &Connection, expected: &image::SchemaDescriptor) -> Result<(), CoreError> {
    image::validate_image(db, expected)?;
    stored_policy::validate(db)?;
    read_installation_key(db)?;
    Ok(())
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;

    #[test]
    fn rejects_gaps_and_changed_identities() {
        let mut plan = Plan {
            steps: probes::steps(),
            ..Default::default()
        };
        assert!(plan.validate().is_ok());
        plan.steps[0].step_id = "other";
        assert!(plan.validate().is_err());
        plan.steps.remove(0);
        assert!(plan.validate().is_err());
    }
}
