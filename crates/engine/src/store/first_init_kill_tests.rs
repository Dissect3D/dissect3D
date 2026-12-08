//! Process-kill witness for an interrupted first-time initialization.
//!
//! A child copy of this test binary runs the real fresh-init path and parks
//! inside it after `PRAGMA journal_mode=WAL` and before the consolidated-v1
//! schema and markers commit, with the staged connection still open. At the
//! second kill point a further connection also holds an open write
//! transaction whose uncommitted frames have spilled into the staged WAL,
//! standing in for an interruption inside the schema transaction. The
//! parent kills the child abruptly (`SIGKILL` on Unix, `TerminateProcess` on
//! Windows), then restarts on the same disposable root. This is process
//! interruption only: the operating system keeps every completed write, so it
//! says nothing about physical power loss.

use super::*;
use dissect3d_platform::{AuthorityLease, RootPurpose};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const ROOT_ENV: &str = "DISSECT3D_FIRST_INIT_KILL_ROOT";
const MARKER_ENV: &str = "DISSECT3D_FIRST_INIT_KILL_MARKER";
const POINT_ENV: &str = "DISSECT3D_FIRST_INIT_KILL_POINT";
const CHILD_ENTRY: &str = "first_init_kill_child_entry";
const STAGED: &str = "metadata.sqlite3.init";
const STAGING_FILES: [&str; 4] = [
    STAGED,
    "metadata.sqlite3.init-wal",
    "metadata.sqlite3.init-shm",
    "metadata.sqlite3.init-journal",
];
const PARK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
enum KillPoint {
    /// Page 1 carries WAL bytes and 0/0 markers; no transaction is open.
    AfterWal,
    /// As above, plus uncommitted frames on disk in the staged WAL.
    OpenWrite,
}

impl KillPoint {
    const ALL: [Self; 2] = [Self::AfterWal, Self::OpenWrite];

    fn as_env(self) -> &'static str {
        match self {
            Self::AfterWal => "after-wal",
            Self::OpenWrite => "open-write",
        }
    }
}

/// Child side. Inert unless the parent supplies the root and marker paths.
#[test]
fn first_init_kill_child_entry() {
    let (Some(root_path), Some(marker)) =
        (std::env::var_os(ROOT_ENV), std::env::var_os(MARKER_ENV))
    else {
        return;
    };
    let open_write = std::env::var(POINT_ENV).unwrap() == KillPoint::OpenWrite.as_env();
    let root = OwnedRoot::open(Path::new(&root_path), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let staged_path = root.path_for_native_vfs(&RelativePath::parse(STAGED).unwrap());
    let _ = open_database_with_init_hook(&root, &CorePolicy::default(), move || {
        let _writer = open_write.then(|| {
            let writer = open_internal_database(&staged_path).unwrap();
            // A two-page cache forces uncommitted pages out to the WAL.
            writer
                .execute_batch(
                    "PRAGMA cache_size=2; BEGIN IMMEDIATE; \
                     CREATE TABLE interrupted(payload BLOB);",
                )
                .unwrap();
            for _ in 0..64 {
                writer
                    .execute("INSERT INTO interrupted VALUES(zeroblob(4096))", [])
                    .unwrap();
            }
            writer
        });
        std::fs::write(&marker, b"parked").unwrap();
        // The parent kills this process well within its own deadline; the
        // bound only stops an orphan from outliving a killed parent.
        let end = Instant::now() + 2 * PARK_TIMEOUT;
        while Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::process::abort();
    });
    panic!("the init hook must never return");
}

/// Kills the child on every exit path, including a failed assertion.
struct Parked(Child);

impl Drop for Parked {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn kill_while_parked(root_path: &Path, marker: &Path, point: KillPoint) {
    let entry = format!(
        "{}::{CHILD_ENTRY}",
        module_path!().split_once("::").unwrap().1
    );
    let mut parked = Parked(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &entry, "--nocapture", "--test-threads=1"])
            .env(ROOT_ENV, root_path)
            .env(MARKER_ENV, marker)
            .env(POINT_ENV, point.as_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + PARK_TIMEOUT;
    while !marker.exists() {
        if let Some(status) = parked.0.try_wait().unwrap() {
            panic!("child exited before parking in first init: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "child did not park in first init"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    parked.0.kill().unwrap();
    let status = parked.0.wait().unwrap();
    assert!(!status.success(), "killed child reported success: {status}");
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "child was not ended by SIGKILL");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Directory,
    File(SystemTime, u64, [u8; 32]),
}

/// Recursive listing with length, mtime and SHA-256, excluding the OS lease file.
fn snapshot(root_path: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let native = root_path.join(&relative);
        let meta = std::fs::symlink_metadata(&native).unwrap();
        if meta.is_dir() {
            for child in std::fs::read_dir(&native).unwrap() {
                let child = relative.join(child.unwrap().file_name());
                if child != Path::new("authority.lock") {
                    pending.push(child);
                }
            }
            entries.insert(relative, Entry::Directory);
        } else {
            let digest: [u8; 32] = Sha256::digest(std::fs::read(&native).unwrap()).into();
            entries.insert(
                relative,
                Entry::File(meta.modified().unwrap(), meta.len(), digest),
            );
        }
    }
    entries
}

fn len_of(root_path: &Path, name: &str) -> Option<u64> {
    std::fs::metadata(root_path.join(name))
        .ok()
        .map(|meta| meta.len())
}

fn header_markers(bytes: &[u8]) -> (bool, [u8; 2], i32, i32) {
    (
        bytes.len() >= 100 && &bytes[..16] == b"SQLite format 3\0",
        [bytes[18], bytes[19]],
        i32::from_be_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]),
        i32::from_be_bytes([bytes[68], bytes[69], bytes[70], bytes[71]]),
    )
}

fn open_store(root_path: &Path) -> Result<Store, CoreError> {
    let root = OwnedRoot::open(root_path, RootPurpose::EngineData).unwrap();
    // Acquiring the lease also shows the killed child no longer holds it.
    let lease = AuthorityLease::acquire(&root).unwrap();
    Store::open(root, lease, &CorePolicy::default())
}

struct Killed {
    _temp: tempfile::TempDir,
    root_path: PathBuf,
}

/// Fresh disposable root with an optional zero-byte canonical database,
/// interrupted by a process kill in the first-init WAL window.
fn killed_first_init(precreate_empty: bool, point: KillPoint) -> Killed {
    let temp = tempfile::tempdir().unwrap();
    let root_path = temp.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    if precreate_empty {
        root.write_atomic(&RelativePath::parse(DATABASE_NAME).unwrap(), &[])
            .unwrap();
    }
    drop(root);
    kill_while_parked(&root_path, &temp.path().join("parked"), point);

    // The canonical store is exactly as it was before init: absent or empty,
    // with no sidecars. Only staging carries the interrupted image.
    let expected = precreate_empty.then_some(0);
    assert_eq!(len_of(&root_path, DATABASE_NAME), expected, "canonical db");
    for sidecar in ["-wal", "-shm", "-journal"] {
        assert_eq!(
            len_of(&root_path, &format!("{DATABASE_NAME}{sidecar}")),
            None
        );
    }
    // The staged image is the shape that stranded a root before the fix:
    // WAL header bytes with application_id = 0 and user_version = 0.
    let staged = std::fs::read(root_path.join(STAGED)).unwrap();
    assert_eq!(
        header_markers(&staged),
        (true, [2, 2], 0, 0),
        "staged page 1 at {point:?}"
    );
    if let KillPoint::OpenWrite = point {
        let wal = len_of(&root_path, "metadata.sqlite3.init-wal").unwrap_or(0);
        assert!(
            wal > 32,
            "uncommitted frames reached the staged WAL ({wal} B)"
        );
        assert!(root_path.join("metadata.sqlite3.init-shm").exists());
    }
    assert!(
        std::fs::read_dir(&root_path).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".d3d-tmp-")),
        "no atomic-write temporary was left"
    );
    Killed {
        _temp: temp,
        root_path,
    }
}

#[test]
fn process_kill_in_first_init_wal_window_leaves_canonical_store_untouched_and_restart_recovers() {
    for (precreate_empty, point) in [false, true]
        .into_iter()
        .flat_map(|empty| KillPoint::ALL.map(|point| (empty, point)))
    {
        let killed = killed_first_init(precreate_empty, point);
        let root_path = &killed.root_path;

        let store = open_store(root_path).expect("restart after kill initializes v1");
        let identity = store.identity().unwrap();
        drop(store);
        // Staging is gone after the restart that publishes, not only after a
        // later compatible reopen.
        for name in STAGING_FILES {
            assert!(!root_path.join(name).exists(), "{name} removed by restart");
        }
        let reopened = open_store(root_path).expect("second restart reopens v1");
        assert_eq!(
            reopened.identity().unwrap().installation_id,
            identity.installation_id
        );
        drop(reopened);

        let db = open_internal_database(&root_path.join(DATABASE_NAME)).unwrap();
        let app_id: i64 = db
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let mode: String = db
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            (app_id, version, mode.as_str()),
            (APPLICATION_ID, SCHEMA_VERSION, "wal")
        );
        drop(db);
        for name in STAGING_FILES {
            assert!(
                !root_path.join(name).exists(),
                "{name} removed after restart"
            );
        }
        assert!(!root_path.join("recovery").exists());
    }
}

#[test]
fn incompatible_nonempty_store_beside_killed_init_staging_is_refused_without_writes() {
    // The exact pre-fix stranded image, then an earlier development store.
    for (label, point) in ["unidentified zero markers", "development 0x44334431 v11"]
        .into_iter()
        .flat_map(|label| KillPoint::ALL.map(|point| (label, point)))
    {
        let killed = killed_first_init(false, point);
        let root_path = &killed.root_path;
        let bytes = if label.starts_with("unidentified") {
            std::fs::read(root_path.join(STAGED)).unwrap()
        } else {
            let scratch = tempfile::tempdir().unwrap();
            let path = scratch.path().join("dev.sqlite3");
            std::fs::write(&path, []).unwrap();
            let db = open_internal_database(&path).unwrap();
            db.execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE fixture(value TEXT); \
                 INSERT INTO fixture VALUES('retained');",
            )
            .unwrap();
            db.pragma_update(None, "application_id", 0x4433_4431_i64)
                .unwrap();
            db.pragma_update(None, "user_version", 11_i64).unwrap();
            drop(db);
            std::fs::read(path).unwrap()
        };
        assert!(!bytes.is_empty(), "{label}: non-empty fixture");
        OwnedRoot::open(root_path, RootPurpose::EngineData)
            .unwrap()
            .write_atomic(&RelativePath::parse(DATABASE_NAME).unwrap(), &bytes)
            .unwrap();
        // Staging files stay beside the refused store; refusal must not touch them.
        assert!(root_path.join(STAGED).exists());

        let before = snapshot(root_path);
        assert!(
            matches!(open_store(root_path), Err(CoreError::StoreIncompatible)),
            "{label} at {point:?}: refused"
        );
        assert_eq!(
            snapshot(root_path),
            before,
            "{label} at {point:?}: zero writes"
        );
    }
}
