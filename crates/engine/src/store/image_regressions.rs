//! Real-file descriptor and compatibility checks on isolated Stores.

use super::*;
use dissect3d_platform::RootPurpose;

#[test]
fn fresh_baseline_and_reopen_have_one_immutable_identity() {
    let parent = tempfile::tempdir().expect("parent");
    let root = OwnedRoot::create_private(&parent.path().join("store"), RootPurpose::EngineData)
        .expect("root");
    for _ in 0..2 {
        let db = open_database(&root, &CorePolicy::default()).expect("open");
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("version");
        assert_eq!(version, 5);
        let history: String = db
            .query_row(
                "SELECT group_concat(version||'/'||step_id) FROM schema_migrations",
                [],
                |r| r.get(0),
            )
            .expect("history");
        assert_eq!(history, "5/baseline-v5");
    }
}

#[test]
fn schema_drift_is_refused_before_staging_or_original_writes() {
    for change in [
        "CREATE TABLE extra(x)",
        "DELETE FROM engine_identity",
        "UPDATE engine_identity SET installation_id='invalid'",
        "ALTER TABLE credentials ADD COLUMN future INTEGER",
        "CREATE TRIGGER extra AFTER INSERT ON engine_clock BEGIN SELECT 1; END",
        "DROP INDEX accelerator_allocations_job; CREATE INDEX accelerator_allocations_job
             ON accelerator_allocations(attempt_id)
         WHERE origin='standalone'",
        "PRAGMA user_version=4",
        "UPDATE schema_migrations SET step_id='wrong'",
        "PRAGMA foreign_keys=OFF; INSERT INTO resource_reservations VALUES('missing','slot',0)",
    ] {
        let parent = tempfile::tempdir().expect("parent");
        let root = OwnedRoot::create_private(&parent.path().join("store"), RootPurpose::EngineData)
            .expect("root");
        let db = open_database(&root, &CorePolicy::default()).expect("open");
        db.execute_batch(change).expect("seed drift");
        drop(db);
        let marker = RelativePath::parse("metadata.sqlite3.init").expect("marker");
        root.write_atomic(&marker, b"preserve").expect("write");
        let snapshot = || {
            let mut files = std::collections::BTreeMap::new();
            for entry in std::fs::read_dir(root.path()).expect("inventory") {
                let entry = entry.expect("entry");
                files.insert(
                    entry.file_name(),
                    (
                        entry
                            .metadata()
                            .expect("metadata")
                            .modified()
                            .expect("mtime"),
                        std::fs::read(entry.path()).expect("bytes"),
                    ),
                );
            }
            files
        };
        let before = snapshot();
        assert!(
            matches!(
                open_database(&root, &CorePolicy::default()),
                Err(CoreError::StoreIncompatible)
            ),
            "{change}"
        );
        assert_eq!(snapshot(), before);
    }
}

#[test]
fn committed_history_in_wal_overrides_main_without_touching_sidecars() {
    let parent = tempfile::tempdir().expect("parent");
    let root = OwnedRoot::create_private(&parent.path().join("store"), RootPurpose::EngineData)
        .expect("root");
    let db = open_database(&root, &CorePolicy::default()).expect("fresh");
    db.execute_batch("PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint");
    let read = |name: &str| std::fs::read(root.path().join(name)).expect("file");
    let main = read(DATABASE_NAME);
    db.execute_batch("UPDATE schema_migrations SET step_id='other'")
        .expect("change in WAL");
    let wal = read("metadata.sqlite3-wal");
    assert!(wal.len() > 32);
    drop(db);
    for (name, bytes) in [(DATABASE_NAME, &main), ("metadata.sqlite3-wal", &wal)] {
        root.write_atomic(&RelativePath::parse(name).expect("name"), bytes)
            .expect("restore crash image");
    }
    let shm = root.path().join("metadata.sqlite3-shm");
    assert!(!shm.exists());
    assert!(matches!(
        open_database(&root, &CorePolicy::default()),
        Err(CoreError::StoreIncompatible)
    ));
    assert_eq!(read(DATABASE_NAME), main);
    assert_eq!(read("metadata.sqlite3-wal"), wal);
    assert!(!shm.exists());
}

#[test]
fn byte_lengths_require_positive_integers_without_freezing_policy_caps() {
    let parent = tempfile::tempdir().expect("parent");
    let root = OwnedRoot::create_private(&parent.path().join("store"), RootPurpose::EngineData)
        .expect("root");
    let db = open_database(&root, &CorePolicy::default()).expect("fresh");

    // Isolate column checks from unrelated parent rows. The positive control
    // must succeed on the very same insertion and schema.
    db.execute_batch("PRAGMA foreign_keys=OFF")
        .expect("isolate constraints");

    for statement in [
        "INSERT INTO input_upload_reservations VALUES('r','i','c',?1,'mesh',1)",
        "INSERT INTO captured_inputs(input_id, client_id, media_type, byte_length, sha256,
             completed_at_ms, expires_at_ms)
         VALUES('i', 'c', 'mesh', ?1, zeroblob(32), 1, 2)",
        "INSERT INTO publication_allocations
         VALUES('res_11111111111111111111111111111111',
             'pub_11111111111111111111111111111111', 'j', 'a', 's', 'preparing', ?1, 1, 1)",
        "INSERT INTO result_files
         VALUES('art_11111111111111111111111111111111', 'r', 'artifact', 'a', 'mesh', ?1,
             zeroblob(32))",
    ] {
        use rusqlite::types::Value;
        for bad in [
            Value::Integer(-1),
            Value::Integer(0),
            Value::Real(1.5),
            Value::Text("invalid".into()),
            Value::Blob(vec![1]),
        ] {
            let error = db.execute(statement, [bad]).expect_err(statement);
            assert_eq!(
                error.sqlite_error().map(|e| e.extended_code),
                Some(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK)
            );
        }
        assert_eq!(
            db.execute(statement, [17_180_131_329_i64])
                .expect(statement),
            1
        );
    }
}
