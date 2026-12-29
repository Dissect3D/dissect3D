//! Store-derived names for offline maintenance. This is an inventory, not
//! deletion authority for unrecorded entries or the contents of a tree.
use super::{CoreError, sql};
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::preparation::{installation_path, legacy_installation_path};
use dissect3d_api::ContentDigest;
use dissect3d_platform::RelativePath;
use dissect3d_platform::{OwnedRoot, PlatformError};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub(crate) struct ManagedInventory {
    pub(crate) files: Vec<RelativePath>,
    pub(crate) attempt_directories: Vec<RelativePath>,
    installation_directories: BTreeMap<String, (String, ResolvedPreparationTarget)>,
}

fn component(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 96
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    })
}

fn path(value: String) -> Result<RelativePath, CoreError> {
    RelativePath::parse(value).map_err(|_| CoreError::InvalidStore)
}

/// Call only with the exclusive authority lease and a quiescent, validated
/// Store. Files absent after an interrupted maintenance pass remain listed.
/// Staging, orphaned names and nested tree entries need separate proof.
pub(crate) fn managed_inventory(db: &Connection) -> Result<ManagedInventory, CoreError> {
    let mut files = Vec::new();
    for (query, prefix, directory, extension) in [
        (
            "SELECT input_id FROM captured_inputs
             UNION SELECT input_id FROM input_upload_reservations",
            "inp_",
            "inputs/data",
            ".bin",
        ),
        (
            "SELECT object_name FROM result_files",
            "",
            "results/objects",
            "",
        ),
    ] {
        let mut statement = sql(db.prepare(query))?;
        let rows = sql(statement.query_map([], |row| row.get::<_, String>(0)))?;
        for row in rows {
            let name = sql(row)?;
            let valid = if prefix.is_empty() {
                component(&name, "art_") || component(&name, "pub_")
            } else {
                component(&name, prefix)
            };
            if !valid {
                return Err(CoreError::InvalidStore);
            }
            files.push(path(format!("{directory}/{name}{extension}"))?);
        }
    }
    let mut statement = sql(db.prepare("SELECT sha256 FROM prepared_blobs"))?;
    let rows = sql(statement.query_map([], |row| row.get::<_, String>(0)))?;
    for row in rows {
        let digest = sql(row)?;
        ContentDigest::parse(digest.clone()).map_err(|_| CoreError::InvalidStore)?;
        files.push(path(format!("blobs/sha256/{digest}"))?);
    }
    let mut attempts = Vec::new();
    let mut statement = sql(db.prepare("SELECT attempt_id FROM job_attempts"))?;
    let rows = sql(statement.query_map([], |row| row.get::<_, String>(0)))?;
    for row in rows {
        let name = sql(row)?;
        if !component(&name, "att_") {
            return Err(CoreError::InvalidStore);
        }
        attempts.push(path(format!("execution/attempts/{name}"))?);
    }
    let mut installations = BTreeMap::new();
    let mut statement = sql(db.prepare(
        "SELECT target_kind, target_id, target_json, realization_id FROM prepared_realizations",
    ))?;
    let rows = sql(statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    }))?;
    for row in rows {
        let (kind, id, encoded, realization) = sql(row)?;
        let target: ResolvedPreparationTarget =
            dissect3d_api::decode_json(encoded.as_bytes()).map_err(|_| CoreError::InvalidStore)?;
        if !matches!(kind.as_str(), "model" | "runtime")
            || target.key() != (kind.as_str(), id.as_str())
            || !component(&id, if kind == "model" { "mdl_" } else { "rtp_" })
            || !component(&realization, "rel_")
        {
            return Err(CoreError::InvalidStore);
        }
        let mut record = |path: RelativePath| {
            if installations
                .insert(
                    path.as_str().to_owned(),
                    (realization.clone(), target.clone()),
                )
                .is_some()
            {
                return Err(CoreError::InvalidStore);
            }
            Ok(())
        };
        record(installation_path(&target, &realization).map_err(|_| CoreError::InvalidStore)?)?;
        if kind == "runtime" {
            record(
                legacy_installation_path(&target, &realization)
                    .map_err(|_| CoreError::InvalidStore)?,
            )?;
        }
    }
    Ok(ManagedInventory {
        files,
        attempt_directories: attempts,
        installation_directories: installations,
    })
}

fn mapped(error: PlatformError) -> CoreError {
    match error {
        PlatformError::NotFound => CoreError::NotFound,
        _ => CoreError::InvalidStore,
    }
}

type Planned = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeMap<String, (u64, Vec<u8>)>,
);

fn planned(db: &Connection, inventory: &ManagedInventory) -> Result<Planned, CoreError> {
    let mut files: BTreeSet<String> = inventory
        .files
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    for fixed in [
        "input-retention.json",
        "run/requests.json",
        "run/requests.1.json",
        "run/requests.2.json",
        "run/input-recovery.json",
        "run/storage-recovery.json",
        "run/job-recovery.json",
        "run/publication-reclaim.json",
        "run/update-check-cache.json",
        "run/diagnostics.json",
        "run/endpoint.json",
        "tls/installation-ca-key.der",
        "tls/installation-ca.der",
    ] {
        files.insert(fixed.to_owned());
    }
    #[cfg(unix)]
    files.insert(dissect3d_platform::BOOTSTRAP_SOCKET_PATH.to_owned());
    let mut dirs: BTreeSet<String> = [
        "blobs",
        "blobs/sha256",
        "execution",
        "execution/attempts",
        "inputs",
        "inputs/data",
        "inputs/staging",
        "installations",
        "installations/models",
        "installations/runtimes",
        "installations/r",
        "results",
        "results/objects",
        "results/staging",
        "run",
        "staging",
        "staging/prep",
        "tls",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for attempt in &inventory.attempt_directories {
        #[cfg(target_os = "macos")]
        files.insert(format!(
            "{}/{}",
            attempt.as_str(),
            dissect3d_platform::GUARDIAN_VERDICT_FILE
        ));
        for name in [
            "parameters.json",
            "resolution.json",
            "staging/description.json",
        ] {
            files.insert(format!("{}/{name}", attempt.as_str()));
        }
        dirs.insert(format!("{}/staging", attempt.as_str()));
        dirs.insert(format!("{}/scratch", attempt.as_str()));
    }
    // Published artifact records identify the staging files and their expected bytes.
    let mut hashes = BTreeMap::new();
    let mut statement = sql(db.prepare(
        "SELECT p.attempt_id, f.filename, f.byte_length, f.sha256
         FROM publication_allocations p
         JOIN result_files f USING (result_id)
         WHERE f.role = 'artifact'",
    ))?;
    let rows = sql(statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    }))?;
    for row in rows {
        let (attempt, filename, length, hash) = sql(row)?;
        if !component(&attempt, "att_")
            || filename.contains(['/', '\\'])
            || hash.len() != 32
            || length < 0
        {
            return Err(CoreError::InvalidStore);
        }
        let name = format!("execution/attempts/{attempt}/staging/{filename}");
        path(name.clone())?;
        files.insert(name.clone());
        if hashes.insert(name, (length as u64, hash)).is_some() {
            return Err(CoreError::InvalidStore);
        }
    }
    dirs.extend(
        inventory
            .attempt_directories
            .iter()
            .map(|p| p.as_str().to_owned()),
    );
    dirs.extend(inventory.installation_directories.keys().cloned());
    for item in files
        .iter()
        .chain(inventory.installation_directories.keys())
    {
        let mut parts = item.split('/').collect::<Vec<_>>();
        while parts.len() > 1 {
            parts.pop();
            dirs.insert(parts.join("/"));
        }
    }
    Ok((files, dirs, hashes))
}

/// Validate before the first deletion. Keep the cache until every installation is gone.
pub(super) fn validate(root: &OwnedRoot, db: &Connection) -> Result<(), CoreError> {
    checked_plan(root, db).map(|_| ())
}

fn checked_plan(
    root: &OwnedRoot,
    db: &Connection,
) -> Result<(ManagedInventory, Planned), CoreError> {
    let inventory = managed_inventory(db)?;
    check_trees(root, db, &inventory)?;
    let plan = planned(db, &inventory)?;
    let (files, dirs, hashes) = &plan;
    let protected = [
        "authority.lock",
        "metadata.sqlite3",
        "metadata.sqlite3-wal",
        "metadata.sqlite3-shm",
        "metadata.sqlite3-journal",
    ];
    let trees = inventory.installation_directories.keys().cloned().collect();
    for (entry, directory) in dissect3d_platform::scan_managed_root(root, &trees).map_err(mapped)? {
        let relative = entry.as_str();
        if (directory && !dirs.contains(relative))
            || (!directory && !files.contains(relative) && !protected.contains(&relative))
        {
            return Err(CoreError::InvalidStore);
        }
        #[cfg(target_os = "macos")]
        if let Some((attempt_path, dissect3d_platform::GUARDIAN_VERDICT_FILE)) =
            relative.rsplit_once('/')
            && let Some(attempt) = attempt_path.strip_prefix("execution/attempts/")
            && component(attempt, "att_")
        {
            validate_guardian_record(root, db, &entry, attempt)?;
        }
        if let Some((length, expected)) = hashes.get(relative) {
            let mut file = root.open_read_only(&entry).map_err(mapped)?;
            let mut hash = Sha256::new();
            let mut buffer = [0u8; 65536];
            let mut total = 0u64;
            loop {
                let count = file
                    .read(&mut buffer)
                    .map_err(|_| CoreError::InvalidStore)?;
                if count == 0 {
                    break;
                }
                total = total
                    .checked_add(count as u64)
                    .ok_or(CoreError::InvalidStore)?;
                if total > *length {
                    return Err(CoreError::InvalidStore);
                }
                hash.update(&buffer[..count]);
            }
            if total != *length || hash.finalize().as_slice() != expected {
                return Err(CoreError::InvalidStore);
            }
        }
    }
    Ok((inventory, plan))
}

#[cfg(target_os = "macos")]
fn validate_guardian_record(
    root: &OwnedRoot,
    db: &Connection,
    entry: &RelativePath,
    attempt: &str,
) -> Result<(), CoreError> {
    use dissect3d_platform::{GUARDIAN_VERDICT_BYTES_MAX, GuardianVerdictRecord};

    let launch: Option<String> = sql(db.query_row(
        "SELECT native_identity_json FROM job_attempts WHERE attempt_id = ?1",
        [attempt],
        |row| row.get(0),
    ))?;
    let identity = launch
        .as_deref()
        .and_then(super::launch_identity::decode)
        .ok_or(CoreError::InvalidStore)?;
    let bytes = root
        .read_file(entry, GUARDIAN_VERDICT_BYTES_MAX)
        .map_err(mapped)?;
    let record = GuardianVerdictRecord::decode(&bytes).ok_or(CoreError::InvalidStore)?;
    if record.session_nonce != identity.session_nonce || record.worker != identity.process {
        return Err(CoreError::InvalidStore);
    }
    Ok(())
}

impl ManagedInventory {
    pub(super) fn remove_trees(self, root: &OwnedRoot) -> Result<(), CoreError> {
        for name in self.installation_directories.into_keys() {
            root.reclaim_installation(&path(name)?, true)
                .map_err(mapped)?;
        }
        Ok(())
    }
}

/// Remove only inventoried files after a complete validation pass.
pub(super) fn remove(root: &OwnedRoot, db: &Connection) -> Result<(), CoreError> {
    let (inventory, (files, dirs, _)) = checked_plan(root, db)?;
    inventory.remove_trees(root)?;
    for name in files {
        #[cfg(unix)]
        if name == dissect3d_platform::BOOTSTRAP_SOCKET_PATH {
            dissect3d_platform::remove_stale_bootstrap_socket(root).map_err(mapped)?;
            continue;
        }
        match root.remove_durable(&path(name)?) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(mapped(error)),
        }
    }
    let mut dirs: Vec<_> = dirs.into_iter().collect();
    dirs.sort_by_key(|name| std::cmp::Reverse(name.matches('/').count()));
    for name in dirs {
        match dissect3d_platform::remove_empty_managed_directory(root, &path(name)?) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(mapped(error)),
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "managed_inventory/unix_purge_regressions.rs"]
mod unix_purge_regressions;

mod trees;
use trees::check_trees;

pub(super) fn validate_installations(root: &OwnedRoot, db: &Connection) -> Result<(), CoreError> {
    check_trees(root, db, &managed_inventory(db)?)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "isolated inventory fixtures exercise corrupt and incomplete Store rows"
)]
mod tests {
    use super::*;

    pub(super) fn empty_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE captured_inputs(input_id TEXT); CREATE TABLE input_upload_reservations(input_id TEXT); CREATE TABLE result_files(object_name TEXT,result_id TEXT,filename TEXT,byte_length INTEGER,sha256 BLOB,role TEXT); CREATE TABLE publication_allocations(result_id TEXT,attempt_id TEXT); CREATE TABLE prepared_blobs(sha256 TEXT); CREATE TABLE job_attempts(attempt_id TEXT); CREATE TABLE prepared_realizations(target_kind TEXT,target_id TEXT,target_json TEXT,realization_id TEXT);").unwrap();
        db
    }

    #[test]
    fn refusal_precedes_removal_and_retry_preserves_authority() {
        let parent = tempfile::tempdir().unwrap();
        let root = OwnedRoot::create_private(
            &parent.path().join("data"),
            dissect3d_platform::RootPurpose::EngineData,
        )
        .unwrap();
        let _lease = dissect3d_platform::AuthorityLease::acquire(&root).unwrap();
        let policy = RelativePath::parse("input-retention.json").unwrap();
        let unknown = RelativePath::parse("unknown").unwrap();
        root.write_atomic(&policy, b"policy").unwrap();
        root.write_atomic(&unknown, b"user").unwrap();
        let db = empty_db();
        assert!(remove(&root, &db).is_err());
        assert!(root.path().join("input-retention.json").exists());
        root.remove_file(&unknown).unwrap();
        remove(&root, &db).unwrap();
        remove(&root, &db).unwrap();
        assert!(!root.path().join("input-retention.json").exists());
        assert!(root.path().join("authority.lock").exists());
    }

    #[test]
    fn unknown_scratch_and_changed_staged_artifact_refuse_without_deletion() {
        let parent = tempfile::tempdir().unwrap();
        let root = OwnedRoot::create_private(
            &parent.path().join("data"),
            dissect3d_platform::RootPurpose::EngineData,
        )
        .unwrap();
        let _lease = dissect3d_platform::AuthorityLease::acquire(&root).unwrap();
        let base = root.path().join("execution/attempts/att_abcd");
        root.ensure_private_directory(
            &RelativePath::parse("execution/attempts/att_abcd/staging").unwrap(),
        )
        .unwrap();
        root.ensure_private_directory(
            &RelativePath::parse("execution/attempts/att_abcd/scratch").unwrap(),
        )
        .unwrap();
        let staged = RelativePath::parse("execution/attempts/att_abcd/staging/part.obj").unwrap();
        root.write_atomic(&staged, b"changed").unwrap();
        let db = empty_db();
        db.execute("INSERT INTO job_attempts VALUES('att_abcd')", [])
            .unwrap();
        db.execute(
            "INSERT INTO publication_allocations VALUES('res_a','att_abcd')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO result_files VALUES('art_a','res_a','part.obj',?1,?2,'artifact')",
            rusqlite::params![4i64, Sha256::digest(b"good").as_slice()],
        )
        .unwrap();
        assert!(validate(&root, &db).is_err());
        root.write_atomic(&staged, b"good").unwrap();
        let unknown = RelativePath::parse("execution/attempts/att_abcd/scratch/unknown").unwrap();
        root.write_atomic(&unknown, b"user").unwrap();
        assert!(remove(&root, &db).is_err());
        assert!(base.join("staging/part.obj").exists());
        root.remove_file(&unknown).unwrap();
        remove(&root, &db).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn inventory_uses_recorded_names_and_refuses_invalid_ids() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE captured_inputs(input_id TEXT); CREATE TABLE input_upload_reservations(input_id TEXT); CREATE TABLE result_files(object_name TEXT); CREATE TABLE prepared_blobs(sha256 TEXT); CREATE TABLE job_attempts(attempt_id TEXT); CREATE TABLE prepared_realizations(target_kind TEXT,target_id TEXT,target_json TEXT,realization_id TEXT); INSERT INTO captured_inputs VALUES('inp_abcd'); INSERT INTO result_files VALUES('art_abcd'); INSERT INTO job_attempts VALUES('att_abcd');").unwrap();
        let inventory = managed_inventory(&db).unwrap();
        let names: Vec<_> = inventory.files.iter().map(RelativePath::as_str).collect();
        assert!(names.contains(&"inputs/data/inp_abcd.bin"));
        assert!(names.contains(&"results/objects/art_abcd"));
        assert_eq!(
            inventory.attempt_directories[0].as_str(),
            "execution/attempts/att_abcd"
        );
        assert!(inventory.installation_directories.is_empty());
        db.execute("INSERT INTO result_files VALUES('../outside')", [])
            .unwrap();
        assert!(managed_inventory(&db).is_err());
    }
}
