//! Test the Store upgrade path with synthetic schemas and controlled interruptions.

use super::*;
use dissect3d_platform::RootPurpose;
use serde_json::json;
use std::path::PathBuf;
use std::sync::{OnceLock, atomic::AtomicUsize};

const CREATE_PROBE_TABLE: &str = "CREATE TABLE migration_probe(marker TEXT NOT NULL)";

// Both versions share the same schema. The second step adds only a marker row.
fn probe_layout(tx: &Transaction<'_>) -> Result<(), CoreError> {
    create_layout(tx)?;
    sql(tx.execute_batch(CREATE_PROBE_TABLE))
}

pub(super) fn steps() -> Vec<Migration> {
    vec![
        Migration {
            version: 6,
            step_id: "probe-v6",
            apply: |tx| {
                sql(tx.execute_batch(CREATE_PROBE_TABLE))?;
                sql(tx.execute_batch("INSERT INTO migration_probe(marker) VALUES('v5-to-v6')"))
            },
            target: image::SchemaDescriptor {
                version: 6,
                history: &[(5, BASELINE_STEP), (6, "probe-v6")],
                layout: probe_layout,
                ..image::BASELINE
            },
        },
        Migration {
            version: 7,
            step_id: "probe-v7",
            apply: |tx| {
                sql(tx.execute_batch("INSERT INTO migration_probe(marker) VALUES('v6-to-v7')"))
            },
            target: image::SchemaDescriptor {
                version: 7,
                history: &[(5, BASELINE_STEP), (6, "probe-v6"), (7, "probe-v7")],
                layout: probe_layout,
                ..image::BASELINE
            },
        },
    ]
}

#[derive(Default)]
pub(super) struct Observation {
    backup: OnceLock<PathBuf>,
    steps_started: AtomicUsize,
    fault: Option<String>,
    pause: Option<PathBuf>,
}

impl Observation {
    pub(super) fn started(&self) {
        self.steps_started.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn before_sync(&self) -> Result<(), CoreError> {
        if self.fault.as_deref() == Some("backup-sync") {
            return Err(CoreError::StoreUnavailable);
        }
        Ok(())
    }

    pub(super) fn published(&self, path: PathBuf) {
        let _ = self.backup.set(path);
    }

    pub(super) fn after_write(&self, version: i64) -> Result<(), CoreError> {
        if version == 7 && self.fault.as_deref() == Some("after-v7-write") {
            return Err(CoreError::StoreUnavailable);
        }
        if let Some(path) = &self.pause {
            let io = |_| CoreError::StoreUnavailable;
            let mut witness =
                tempfile::NamedTempFile::new_in(path.parent().ok_or(CoreError::InvalidStore)?)
                    .map_err(io)?;
            serde_json::to_writer(&mut witness, &json!({ "backup": self.backup.get() }))
                .map_err(|_| CoreError::StoreUnavailable)?;
            witness.as_file().sync_all().map_err(io)?;
            witness
                .persist_noclobber(path)
                .map_err(|_| CoreError::StoreUnavailable)?;
            // The parent kills this process while the transaction is still open.
            loop {
                thread::park();
            }
        }
        Ok(())
    }

    pub(super) fn committed(&self) {
        if self.fault.as_deref() == Some("exit-after-commit") {
            // Exit before the actor acknowledges the committed upgrade.
            std::process::exit(86);
        }
    }
}

/// Run the real Store actor against a root created by the disposable v5 fixture.
pub fn observe_migration(
    path: &Path,
    target: &str,
    fault: Option<String>,
    pause: Option<PathBuf>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if !path.is_absolute()
        || !matches!(target, "6" | "7")
        || !matches!(
            fault.as_deref(),
            None | Some("backup-sync" | "after-v7-write" | "exit-after-commit")
        )
    {
        return Err("invalid migration request".into());
    }
    let root = OwnedRoot::open(path, RootPurpose::EngineData).map_err(|_| "fixture root")?;
    if std::fs::read(path.join("seed.fixture"))? != b"disposable-v5" {
        return Err("fixture required".into());
    }
    let lease = AuthorityLease::acquire(&root).map_err(|_| "authority unavailable")?;
    let report = Arc::new(Observation {
        fault,
        pause,
        ..Default::default()
    });
    let mut steps = steps();
    if target == "6" {
        steps.pop();
    }
    let plan = Plan {
        steps,
        probe: Some(report.clone()),
    };
    let opened = Store::start(root, lease, &CorePolicy::default(), None, plan);
    let outcome = if opened.is_ok() { "ready" } else { "refused" };
    Ok(json!({
        "outcome": outcome,
        "backup": report.backup.get(),
        "steps_started": report.steps_started.load(Ordering::Relaxed),
    }))
}
