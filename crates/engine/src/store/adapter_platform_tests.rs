//! FEAT-15 `T-02`: the SQLite `v9 -> v10` upgrade (`CR-SM-02`) and the
//! limit-mode-aware publication caps on real SQLite (every OS).
#![expect(
    clippy::disallowed_methods,
    reason = "Migration tests open the SQLite file directly to plant v9 rows and inspect the \
              upgraded image; production opens only via store/schema.rs"
)]
use super::super::results::{FileRole, PublicationReservation, ReservedFile, reserve};
use super::super::results_schema::add_result_tables;
use super::*;
use crate::domain::publication_policy::{
    PART_SET_ATTEMPT_BYTES_MAX, PART_SET_FILE_BYTES_MAX, PART_SET_FILES_PER_ATTEMPT_MAX,
    PART_SET_PUBLISHED_BYTES_MAX, PublicationLimitsMode,
};
use dissect3d_platform::RootPurpose;

const PLENTY: u64 = u64::MAX / 4;
const CLIENT: &str = "cli_11111111111111111111111111111111";
const REBUILT: [&str; 3] = ["publication_allocations", "result_files", "results"];

fn hex(n: u32) -> String {
    format!("{n:032x}")
}

fn version(db: &Connection) -> i64 {
    db.query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// Return a fresh store to the exact v9 shape: v8 result DDL (unchanged by
/// v9) and no `validation_findings_json` columns.
fn downgrade_to_v9(db: &mut Connection) {
    let tx = db.transaction().unwrap();
    tx.execute_batch(
        "DROP TABLE IF EXISTS unload_operation_allocations; DROP TABLE IF EXISTS accelerator_allocations; DROP TABLE results; DROP TABLE result_files; DROP TABLE publication_allocations;
         DROP TABLE publication_sequence;",
    )
    .unwrap();
    tx.execute_batch(DROP_V10_COLUMNS).unwrap();
    add_result_tables(&tx).unwrap();
    tx.pragma_update(None, "user_version", 9).unwrap();
    tx.commit().unwrap();
}

/// A credential, a published result (allocation, manifest + artifact rows,
/// `results`), a second private allocation, and a core operation.
fn seed_v9(db: &Connection) {
    db.execute_batch(&format!(
        "INSERT INTO credentials(client_id,enrollment_id,secret_digest,client_kind,created_at_ms)
            VALUES('{CLIENT}','enr_11111111111111111111111111111111',zeroblob(32),'cli',1);
         INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
            fingerprint,state,phase,created_at_ms,updated_at_ms,error_code,target_json)
            VALUES('opr_{h1}','{CLIENT}','key-1','engine.shutdown',
            (SELECT instance_id FROM service_sessions WHERE termination='active'),
            zeroblob(32),'succeeded','succeeded',1,2,NULL,NULL);
         UPDATE job_sequence SET value=2;
         UPDATE publication_sequence SET value=1;",
        h1 = hex(1)
    ))
    .unwrap();
    // Terminal jobs only: session start would otherwise interrupt running work.
    for (n, state) in [(1_u32, "succeeded"), (2, "failed")] {
        let (job, attempt) = (format!("job_{}", hex(n)), format!("att_{}", hex(n)));
        db.execute_batch(&format!(
            "INSERT INTO jobs VALUES('{job}','{CLIENT}',{n},1,'{{}}','verified');
             INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,
                updated_at_ms) VALUES('{job}',2,'{state}','{state}','confirmed',1);
             INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,
                dispatched_at_ms,native_identity_json,cleanup_status)
                VALUES('{attempt}','{job}',
                (SELECT instance_id FROM service_sessions WHERE termination='active'),
                'ses_{h}','grt_{h}',1,NULL,'confirmed');
             INSERT INTO publication_allocations(result_id,publication_id,job_id,attempt_id,
                instance_id,state,reserved_bytes,created_at_ms,updated_at_ms)
                VALUES('res_{h}','pub_{h}','{job}','{attempt}',
                (SELECT instance_id FROM service_sessions WHERE termination='active'),
                '{alloc}',72,1,2);
             INSERT INTO result_files VALUES('art_{h}','res_{h}','artifact','mesh.obj',
                'application/octet-stream',64,zeroblob(32));
             INSERT INTO result_files VALUES('pub_{h}','res_{h}','manifest','manifest.json',
                'application/json',8,zeroblob(32));",
            h = hex(n),
            alloc = if n == 1 { "published" } else { "prepared" },
        ))
        .unwrap();
    }
    db.execute(
        &format!(
            "INSERT INTO results VALUES('res_{h}','job_{h}','att_{h}',1,'1.0',3)",
            h = hex(1)
        ),
        [],
    )
    .unwrap();
}

/// Every row of the rebuilt tables and their neighbours, columns named
/// explicitly so the two new nullable columns stay out of the comparison.
fn dump(db: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for (table, columns) in [
        (
            "publication_allocations",
            "result_id,publication_id,job_id,attempt_id,instance_id,state,reserved_bytes,\
             created_at_ms,updated_at_ms",
        ),
        (
            "result_files",
            "object_name,result_id,role,filename,media_type,byte_length,hex(sha256)",
        ),
        (
            "results",
            "result_id,job_id,attempt_id,publication_sequence,manifest_version,published_at_ms",
        ),
        ("publication_sequence", "singleton,value"),
        (
            "job_execution",
            "job_id,snapshot_revision,state,phase,cleanup_status,outcome_code",
        ),
        (
            "job_attempts",
            "attempt_id,job_id,session_id,grant_id,cleanup_status",
        ),
        (
            "core_operations",
            "operation_id,client_id,kind,state,target_json",
        ),
    ] {
        let mut statement = db
            .prepare(&format!("SELECT {columns} FROM {table} ORDER BY 1"))
            .unwrap();
        let count = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                (0..count)
                    .map(|i| {
                        row.get::<_, rusqlite::types::Value>(i)
                            .map(|v| format!("{v:?}"))
                    })
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map(|values| values.join("|"))
            })
            .unwrap();
        out.extend(rows.map(|row| format!("{table}:{}", row.unwrap())));
    }
    out
}

fn schema_of(db: &Connection) -> Vec<(String, String)> {
    let mut statement = db
        .prepare(
            "SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL AND tbl_name IN
             ('publication_allocations','result_files','results','publication_sequence',
              'job_execution','job_attempts') ORDER BY name",
        )
        .unwrap();
    statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn fresh(path: &Path) -> Connection {
    let mut db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    initialize_schema(&mut db).unwrap();
    db
}

#[test]
fn a_populated_v9_store_upgrades_to_v10_under_foreign_keys_and_keeps_every_row() {
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let mut db = open_database(&root, &CorePolicy::default()).unwrap();
    downgrade_to_v9(&mut db);
    seed_v9(&db);
    let before = dump(&db);
    assert_eq!(version(&db), 9);
    drop(db);

    let db = open_database(&root, &CorePolicy::default()).unwrap();
    assert_eq!(version(&db), SCHEMA_VERSION);
    assert_eq!(
        db.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(dump(&db), before, "every row survives the rebuild");
    let violations: i64 = db
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0);
    // No leftover rebuild tables, and the upgraded DDL equals a fresh store's.
    let leftovers: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE '%\\_v9' ESCAPE '\\'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leftovers, 0);
    let other = fresh(&parent.path().join("fresh.sqlite3"));
    assert_eq!(version(&other), SCHEMA_VERSION);
    assert_eq!(schema_of(&db), schema_of(&other));
    for table in REBUILT {
        assert!(
            schema_of(&db).iter().any(|(name, _)| name == table),
            "{table}"
        );
    }

    assert_eq!(
        recovery_backup_for_version(10).unwrap().as_str(),
        "recovery/metadata-v10-upgrade.sqlite3"
    );
    let backup = Connection::open_with_flags(
        path.join("recovery/metadata-v11-upgrade.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(version(&backup), 9);
    assert_eq!(
        backup
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    assert_eq!(dump(&backup), before);
}

#[test]
fn v10_checks_widen_only_to_the_part_set_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let db = fresh(&dir.path().join("s.sqlite3"));
    seed_v9(&db);
    let h = hex(3);
    let insert_allocation = |bytes: i64| {
        db.execute(
            &format!(
                "INSERT INTO publication_allocations VALUES('res_{h}','pub_{h}','job_{h2}',
                 'att_{h2}',(SELECT instance_id FROM service_sessions WHERE termination='active'),
                 'preparing',?1,1,1)",
                h2 = hex(2)
            ),
            [bytes],
        )
    };
    // The running job's attempt already holds an allocation; reuse its identity
    // only for CHECK probing after removing that allocation's rows.
    db.execute_batch(&format!(
        "DELETE FROM result_files WHERE result_id='res_{h2}';
         DELETE FROM publication_allocations WHERE result_id='res_{h2}';",
        h2 = hex(2)
    ))
    .unwrap();
    assert!(insert_allocation(17_180_131_329).is_err());
    insert_allocation(17_180_131_328).unwrap();
    let insert_file = |name: &str, bytes: i64| {
        db.execute(
            &format!(
                "INSERT INTO result_files VALUES(?1,'res_{h}','artifact',?1,'model/obj',?2,
                 zeroblob(32))"
            ),
            rusqlite::params![name, bytes],
        )
    };
    assert!(insert_file(&format!("art_{}", hex(4)), 268_435_457).is_err());
    insert_file(&format!("art_{}", hex(5)), 268_435_456).unwrap();
    let mut statement = db
        .prepare("UPDATE job_attempts SET validation_findings_json=?1 WHERE attempt_id=?2")
        .unwrap();
    let attempt = format!("att_{}", hex(2));
    assert!(
        statement
            .execute(rusqlite::params!["x".repeat(32_769), attempt])
            .is_err()
    );
    statement
        .execute(rusqlite::params!["x".repeat(32_768), attempt])
        .unwrap();
}

fn reserved(name: String, role: FileRole, filename: String, length: u64) -> ReservedFile {
    ReservedFile {
        object_name: name,
        role,
        filename,
        media_type: "model/obj".to_owned(),
        byte_length: length,
        sha256: [7; 32],
    }
}

/// `artifacts` part files of `length` bytes plus one manifest of `manifest`.
fn part_set_request(
    n: u32,
    mode: PublicationLimitsMode,
    artifacts: u32,
    length: u64,
    manifest: u64,
) -> PublicationReservation {
    let mut files: Vec<ReservedFile> = (0..artifacts)
        .map(|i| {
            reserved(
                format!("art_{:08x}{:024x}", n, i),
                FileRole::Artifact,
                format!("part_{i}.obj"),
                length,
            )
        })
        .collect();
    files.push(reserved(
        format!("pub_{}", hex(n)),
        FileRole::Manifest,
        "manifest.json".to_owned(),
        manifest,
    ));
    PublicationReservation {
        result_id: format!("res_{}", hex(n)),
        publication_id: format!("pub_{}", hex(n)),
        job_id: format!("job_{}", hex(n)),
        attempt_id: format!("att_{}", hex(n)),
        limits_mode: mode,
        files,
        available_space_bytes: PLENTY,
    }
}

fn seed_running(db: &Connection, n: u32) {
    let h = hex(n);
    db.execute_batch(&format!(
        "INSERT OR IGNORE INTO credentials(client_id,enrollment_id,secret_digest,client_kind,
            created_at_ms) VALUES('{CLIENT}','enr_11111111111111111111111111111111',
            zeroblob(32),'cli',1);
         INSERT INTO jobs VALUES('job_{h}','{CLIENT}',{n},1,'{{}}','verified');
         INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,
            updated_at_ms) VALUES('job_{h}',2,'running','running','pending',1);
         INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,
            dispatched_at_ms,native_identity_json,cleanup_status) VALUES('att_{h}','job_{h}',
            (SELECT instance_id FROM service_sessions WHERE termination='active'),
            'ses_{h}','grt_{h}',1,NULL,'pending');"
    ))
    .unwrap();
}

fn charged(db: &Connection, n: u32) -> Option<i64> {
    db.query_row(
        "SELECT reserved_bytes FROM publication_allocations WHERE result_id=?1",
        [format!("res_{}", hex(n))],
        |r| r.get(0),
    )
    .ok()
}

#[test]
fn part_set_and_rp01_reservations_enforce_their_own_caps() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = fresh(&dir.path().join("s.sqlite3"));
    for n in 1..=8 {
        seed_running(&db, n);
    }
    let manifest = 262_144;
    assert_eq!(
        u64::from(PART_SET_FILES_PER_ATTEMPT_MAX as u32) * PART_SET_FILE_BYTES_MAX + manifest,
        PART_SET_ATTEMPT_BYTES_MAX
    );
    assert_eq!(PART_SET_ATTEMPT_BYTES_MAX, PART_SET_PUBLISHED_BYTES_MAX);

    // Over-bound requests record nothing.
    for (n, mode, artifacts, length) in [
        (
            1,
            PublicationLimitsMode::PartSet10,
            1,
            PART_SET_FILE_BYTES_MAX + 1,
        ),
        (1, PublicationLimitsMode::PartSet10, 65, 64),
        (1, PublicationLimitsMode::Rp01, 1, 1_048_577),
        (1, PublicationLimitsMode::Rp01, 17, 64),
        // `rp-0.1` never gains the part-set per-file ceiling.
        (1, PublicationLimitsMode::Rp01, 1, PART_SET_FILE_BYTES_MAX),
    ] {
        assert_eq!(
            reserve(
                &mut db,
                &part_set_request(n, mode, artifacts, length, manifest)
            ),
            Err(CoreError::Conflict),
            "{mode:?} {artifacts} x {length}"
        );
        assert_eq!(charged(&db, n), None);
    }

    // The largest part-set allocation: 64 files of 256 MiB plus its manifest.
    reserve(
        &mut db,
        &part_set_request(
            1,
            PublicationLimitsMode::PartSet10,
            64,
            PART_SET_FILE_BYTES_MAX,
            manifest,
        ),
    )
    .unwrap();
    assert_eq!(
        charged(&db, 1),
        Some(i64::try_from(PART_SET_ATTEMPT_BYTES_MAX).unwrap())
    );
    let files: i64 = db
        .query_row("SELECT count(*) FROM result_files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(files, 65);

    // Further charges exceed each mode's own private-byte cap.
    assert_eq!(
        reserve(
            &mut db,
            &part_set_request(2, PublicationLimitsMode::PartSet10, 1, 64, 8)
        ),
        Err(CoreError::CapacityExceeded("result_private_bytes_max"))
    );
    assert_eq!(
        reserve(
            &mut db,
            &part_set_request(3, PublicationLimitsMode::Rp01, 1, 64, 8)
        ),
        Err(CoreError::CapacityExceeded("result_private_bytes_max"))
    );
    assert_eq!(charged(&db, 2), None);
    assert_eq!(charged(&db, 3), None);
}

#[test]
fn rp01_keeps_its_exact_limits_beside_a_small_part_set_charge() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = fresh(&dir.path().join("s.sqlite3"));
    for n in 1..=3 {
        seed_running(&db, n);
    }
    reserve(
        &mut db,
        &part_set_request(1, PublicationLimitsMode::PartSet10, 2, 2_000_000, 1_000),
    )
    .unwrap();
    reserve(
        &mut db,
        &part_set_request(2, PublicationLimitsMode::Rp01, 16, 65_536, 1_000),
    )
    .unwrap();
    assert_eq!(charged(&db, 1), Some(4_001_000));
    assert_eq!(charged(&db, 2), Some(1_049_576));
}
