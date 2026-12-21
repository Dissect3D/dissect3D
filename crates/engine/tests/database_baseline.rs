//! Store format and refusal tests through the Store actor and normal engine startup.
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    reason = "Disposable fixture setup creates and inspects real SQLite images independently of the Store"
)]

use dissect3d_engine::{CoreError, CorePolicy, StartupError, Store, run_engine};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RelativePath, RootPurpose};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

const DB: &str = "metadata.sqlite3";
const WAL: &str = "metadata.sqlite3-wal";
const SHM: &str = "metadata.sqlite3-shm";
const JOURNAL: &str = "metadata.sqlite3-journal";
const APPLICATION_ID: i64 = 0x4433_4442;
const CURRENT_VERSION: i64 = 5;
const DEV_ID: i64 = 0x4433_4431;

struct Fixture {
    _temp: TempDir,
    path: PathBuf,
    root: OwnedRoot,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temporary parent");
        let path = temp.path().join("engine");
        let root =
            OwnedRoot::create_private(&path, RootPurpose::EngineData).expect("private store");
        Self {
            _temp: temp,
            path,
            root,
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        self.root
            .write_atomic(
                &RelativePath::parse(name).expect("relative fixture name"),
                bytes,
            )
            .expect("private file write");
    }

    fn open_actor(&self) -> Result<Store, CoreError> {
        let root = OwnedRoot::open(&self.path, RootPurpose::EngineData).expect("reopen root");
        let lease = AuthorityLease::acquire(&root).expect("authority lease");
        Store::open(root, lease, &CorePolicy::default())
    }

    fn sqlite(&self, journal: &str, app: i64, version: i64) -> Connection {
        self.write(DB, &[]);
        let db = Connection::open(self.path.join(DB)).expect("fixture SQLite connection");
        let mode: String = db
            .query_row(&format!("PRAGMA journal_mode={journal}"), [], |row| {
                row.get(0)
            })
            .expect("set fixture journal mode");
        assert_eq!(mode, journal);
        db.execute_batch(
            "CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES('retained');",
        )
        .expect("fixture metadata");
        db.pragma_update(None, "application_id", app)
            .expect("fixture app ID");
        db.pragma_update(None, "user_version", version)
            .expect("fixture version");
        db
    }

    // Copy after a real transaction commits and before its connection can
    // checkpoint or close. The destination never has a live SQLite connection.
    fn crash_image(&self, main_version: i64, app: i64, version: i64, with_shm: bool) {
        let source = Self::new();
        let mut db = source.sqlite("wal", APPLICATION_ID, main_version);
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;")
            .expect("leave the matching baseline checkpointed");
        let tx = db
            .transaction()
            .expect("change metadata identity in WAL only");
        tx.pragma_update(None, "application_id", app)
            .expect("commit app ID");
        tx.pragma_update(None, "user_version", version)
            .expect("commit version");
        tx.execute(
            "INSERT INTO fixture VALUES('committed only in the WAL')",
            [],
        )
        .expect("write data in the same transaction");
        tx.commit().expect("commit without checkpoint");

        let main = fs::read(source.path.join(DB)).expect("checkpointed database");
        assert_eq!(&main[60..64], &(main_version as u32).to_be_bytes());
        assert_eq!(&main[68..72], &(APPLICATION_ID as u32).to_be_bytes());
        self.write(DB, &main);
        let wal = fs::read(source.path.join(WAL)).expect("committed WAL");
        assert!(wal.len() > 32);
        self.write(WAL, &wal);
        if with_shm {
            self.write(SHM, &fs::read(source.path.join(SHM)).expect("WAL index"));
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Directory(SystemTime),
    File(SystemTime, u64, [u8; 32]),
}

fn snapshot(path: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let native = path.join(&relative);
        let meta = fs::symlink_metadata(&native).expect("fixture entry metadata");
        let modified = meta.modified().expect("fixture modification time");
        let entry = if meta.is_dir() {
            for child in fs::read_dir(&native).expect("fixture directory listing") {
                let child = relative.join(child.expect("fixture entry").file_name());
                if child != Path::new("authority.lock")
                    && child != Path::new("run/diagnostics.json")
                {
                    pending.push(child);
                }
            }
            // Diagnostics may change the directory's timestamp, but its other
            // entries (including any readiness files) are compared normally.
            Entry::Directory(if relative == Path::new("run") {
                SystemTime::UNIX_EPOCH
            } else {
                modified
            })
        } else {
            assert!(meta.is_file(), "unexpected path kind: {relative:?}");
            Entry::File(
                modified,
                meta.len(),
                Sha256::digest(fs::read(native).expect("snapshot file")).into(),
            )
        };
        entries.insert(relative, entry);
    }
    entries
}

async fn assert_refusal(label: &str, fixture: &Fixture) {
    for name in [
        "inputs/captured",
        "results/published",
        "recovery/existing",
        "blobs/sha256/retained",
        "installations/runtimes/retained",
        "staging/prep/retained",
    ] {
        fixture.write(name, name.as_bytes());
    }
    // Precreate the operational entries so even the store root's modification
    // time can witness a transient creation or deletion of a SQLite sidecar.
    fixture.write("run/diagnostics.json", b"[]");
    drop(AuthorityLease::acquire(&fixture.root).expect("initialize authority lock"));
    let before = snapshot(&fixture.path);
    assert!(
        matches!(fixture.open_actor(), Err(CoreError::StoreIncompatible)),
        "Store open: {label}"
    );
    assert_eq!(
        snapshot(&fixture.path),
        before,
        "Store changed protected storage: {label}"
    );

    let startup = tokio::time::timeout(Duration::from_secs(5), run_engine(&fixture.path)).await;
    assert!(
        matches!(startup, Ok(Err(StartupError::Store))),
        "engine startup: {label}: {startup:?}"
    );
    assert!(
        !fixture.path.join("run/endpoint.json").exists(),
        "readiness published: {label}"
    );
    assert_eq!(
        snapshot(&fixture.path),
        before,
        "startup changed protected storage: {label}"
    );
    assert!(fixture.path.join("authority.lock").is_file());
    let diagnostics =
        fs::read(fixture.path.join("run/diagnostics.json")).expect("startup diagnostics");
    let records: Vec<serde_json::Value> =
        serde_json::from_slice(&diagnostics).expect("diagnostic records");
    assert_eq!(records.len(), 1, "one Store startup failure: {label}");
    assert_eq!(records[0]["phase"], "store");
    assert_eq!(records[0]["code"], "persistence_unavailable");
}

const INCOMPATIBLE_MARKERS: [(&str, i64, i64); 11] = [
    ("development v10", DEV_ID, 10),
    ("development v11", DEV_ID, 11),
    ("consolidated v1", APPLICATION_ID, 1),
    ("preparation v2", APPLICATION_ID, 2),
    ("preparation v3", APPLICATION_ID, 3),
    ("development v4", APPLICATION_ID, 4),
    ("future v6", APPLICATION_ID, 6),
    ("future v99", APPLICATION_ID, 99),
    ("version zero", APPLICATION_ID, 0),
    ("unidentified zero markers", 0, 0),
    ("foreign SQLite", 0x1234_5678, 1),
];

#[tokio::test]
async fn incompatible_clean_databases_are_refused_before_readiness_or_storage_writes() {
    for (label, app, version) in INCOMPATIBLE_MARKERS {
        let fixture = Fixture::new();
        drop(fixture.sqlite("wal", app, version));
        assert!(!fixture.path.join(WAL).exists());
        assert_refusal(label, &fixture).await;
    }
    let fixture = Fixture::new();
    drop(fixture.sqlite("delete", APPLICATION_ID, CURRENT_VERSION));
    assert_refusal("DELETE mode", &fixture).await;
}

#[tokio::test]
async fn committed_crash_left_wal_can_make_a_compatible_main_incompatible_without_writes() {
    for (label, app, version) in INCOMPATIBLE_MARKERS {
        for with_shm in [false, true] {
            let fixture = Fixture::new();
            fixture.crash_image(CURRENT_VERSION, app, version, with_shm);
            assert_refusal(&format!("{label}, SHM present={with_shm}"), &fixture).await;
        }
    }
}

#[tokio::test]
async fn malformed_main_or_wal_and_orphan_sidecars_are_refused_in_place() {
    let fixture = Fixture::new();
    fixture.write(DB, b"non-SQLite bytes");
    assert_refusal("non-SQLite", &fixture).await;

    for with_wal in [false, true] {
        let fixture = Fixture::new();
        if with_wal {
            fixture.crash_image(CURRENT_VERSION, APPLICATION_ID, CURRENT_VERSION, false);
        } else {
            drop(fixture.sqlite("wal", APPLICATION_ID, CURRENT_VERSION));
        }
        let bytes = fs::read(fixture.path.join(DB)).expect("read matching database");
        assert_eq!(&bytes[60..64], &(CURRENT_VERSION as u32).to_be_bytes());
        assert_eq!(&bytes[68..72], &(APPLICATION_ID as u32).to_be_bytes());
        fixture.write(DB, &bytes[..100]);
        assert_refusal(
            &format!("truncated first page, WAL present={with_wal}"),
            &fixture,
        )
        .await;
    }

    let fixture = Fixture::new();
    fixture.crash_image(CURRENT_VERSION, APPLICATION_ID, CURRENT_VERSION, false);
    let mut bytes = fs::read(fixture.path.join(WAL)).expect("read WAL header");
    bytes[0] ^= 1;
    fixture.write(WAL, &bytes);
    assert_refusal("malformed WAL header", &fixture).await;

    for sidecar in [WAL, SHM, JOURNAL] {
        for empty_main in [false, true] {
            let fixture = Fixture::new();
            fixture.write(sidecar, b"orphaned sidecar bytes");
            if empty_main {
                fixture.write(DB, &[]);
            }
            assert_refusal(
                &format!("orphan {sidecar}, empty main={empty_main}"),
                &fixture,
            )
            .await;
        }
    }
}

#[test]
fn both_builds_initialize_and_reopen_the_current_v5_schema() {
    let fixture = Fixture::new();
    let first = fixture.open_actor().expect("initialize v5");
    let first_id = first.identity().expect("initial identity");
    drop(first);
    let next = fixture.open_actor().expect("reopen v5");
    let next_id = next.identity().expect("next identity");
    assert_eq!(first_id.installation_id, next_id.installation_id);
    assert_ne!(first_id.instance_id, next_id.instance_id);
    drop(next);

    let db = Connection::open(fixture.path.join(DB)).expect("inspect store v5");
    assert_eq!(
        db.query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        APPLICATION_ID
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        CURRENT_VERSION
    );
    assert_eq!(
        db.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    for table in [
        "submission_bindings",
        "job_attempts",
        "results",
        "core_operations",
        "client_authorizations",
        "accelerator_allocations",
        "unload_operation_allocations",
        "storage_delete_claims",
        "prepared_blobs",
        "prepared_realizations",
        "prepared_blob_refs",
        "active_installations",
        "readiness_records",
        "preparation_operations",
        "job_preparation_refs",
    ] {
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "v5 table {table}");
    }
    for index in [
        "captured_inputs_pending_delete",
        "publication_allocations_by_state",
        "results_pending_delete",
    ] {
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='index' AND name=?1",
                [index],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "v5 index {index}");
    }
    assert!(!fixture.path.join("recovery").exists());
}

#[test]
fn leftover_init_staging_files_do_not_strand_fresh_store_open() {
    for empty_main in [false, true] {
        let fixture = Fixture::new();
        if empty_main {
            fixture.write(DB, &[]);
        }
        fixture.write("metadata.sqlite3.init", b"interrupted init page");
        fixture.write("metadata.sqlite3.init-wal", b"interrupted wal");
        fixture.write("metadata.sqlite3.init-shm", b"interrupted shm");

        let store = fixture
            .open_actor()
            .expect("fresh open recovers from interrupted staging");
        let _identity = store.identity().expect("valid store identity");
        drop(store);

        assert!(fixture.path.join(DB).is_file());
        assert!(!fixture.path.join("metadata.sqlite3.init").exists());
        assert!(!fixture.path.join("metadata.sqlite3.init-wal").exists());
        assert!(!fixture.path.join("metadata.sqlite3.init-shm").exists());
        assert!(!fixture.path.join("recovery").exists());
    }
}

#[tokio::test]
async fn v3_refuses_crash_left_v1_wal_zero_writes() {
    for with_shm in [false, true] {
        let fixture = Fixture::new();
        fixture.crash_image(1, APPLICATION_ID, 1, with_shm);
        assert_refusal("consolidated v1 with committed WAL", &fixture).await;
    }
}
