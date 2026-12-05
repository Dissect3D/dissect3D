//! FEAT-07b T-03 durable allocation records and the backup-first v10 to v11
//! upgrade (CR-SM-03), on disposable stores only (2026-12-05). Samples and
//! native evidence come from test constructors.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::allocations::{
    AllocationId, DispatchEvidence, IdleRelease, NewIdleAllocation, V11_BACKUP,
    bind_unload_members, logical_digest, retain_v11_backup,
};
use super::cleanup::{AttemptRef, CleanupEvidence, CleanupOutcome, CleanupReport, test_identity};
use super::execution_page_tests::reopen;
use super::launch_identity_tests::{evidence, record_launch};
use super::retry_tests::{accept, db};
use super::*;
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, SampledMemory};
use dissect3d_api::MemoryModel;

const GIB: u64 = 1 << 30;
const GPU_A: &str = "GPU-0123abcd-0000-4000-8000-00000000000a";
const GPU_B: &str = "GPU-0123abcd-0000-4000-8000-00000000000b";

fn discrete(device: &str, gpu: &str, total: u64, free: u64) -> DeviceSample {
    let now = Instant::now();
    DeviceSample {
        device_id: device.into(),
        memory: SampledMemory::Discrete {
            physical_id: PhysicalDeviceId::parse(gpu).unwrap(),
            total_bytes: total,
            free_bytes: free,
        },
        started: now,
        observed: now,
    }
}
fn unified(device: &str) -> DeviceSample {
    let now = Instant::now();
    DeviceSample {
        device_id: device.into(),
        memory: SampledMemory::Unified,
        started: now,
        observed: now,
    }
}
fn request(f: &Fixture, key: &str, resources: &[&str]) -> execution::DispatchRequest {
    let job = accept(f, key).job_id;
    let resolved: String = db(f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    execution::DispatchRequest {
        job_id: job,
        expected_revision: 1,
        resolved_json: resolved,
        resources: resources.iter().map(|r| (*r).to_owned()).collect(),
    }
}
fn with_evidence(
    f: &Fixture,
    key: &str,
    resources: &[&str],
    sample: DeviceSample,
) -> Result<execution::DispatchRecord, CoreError> {
    f.store.dispatch_attempt_with_evidence(
        request(f, key, resources),
        DispatchEvidence {
            model_id: "partcrafter-object".into(),
            sample,
            deadline: Instant::now() + Duration::from_secs(5),
            required_bytes: None,
            tracked_on_device: 0,
        },
    )
}
fn confirmed(attempt: &AttemptRef) -> CleanupReport {
    CleanupReport {
        attempt: attempt.clone(),
        outcome: CleanupOutcome::Confirmed(evidence(attempt)),
    }
}
/// (state, disposition) of one allocation, or `None` once deleted.
fn allocation(f: &Fixture, id: &AllocationId) -> Option<(String, Option<String>)> {
    db(f)
        .query_row(
            "SELECT state,disposition FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap()
}
/// Unreleased reservation keys, sorted.
fn held_keys(f: &Fixture) -> Vec<String> {
    let db = db(f);
    let mut statement = db
        .prepare("SELECT resource_id FROM resource_reservations WHERE released=0 ORDER BY 1")
        .unwrap();
    statement
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
fn idle(f: &Fixture, sample: DeviceSample) -> Result<super::allocations::IdleGrant, CoreError> {
    f.store.prepare_idle_allocation(NewIdleAllocation {
        model_id: "partcrafter-object".into(),
        profile_ref: "fixture.idle/profile@1".into(),
        tracked_bytes: None,
        sample,
    })
}
fn idle_identity(nonce: [u8; 16], marker: &str) -> dissect3d_platform::WorkerIdentity {
    let mut identity = test_identity("ses_00000000000000000000000000000000", marker);
    identity.session_nonce = nonce;
    identity
}

#[test]
fn standalone_cleanup_accepts_only_same_device_gain_from_a_sealed_anchor() {
    let f = Fixture::new();
    let grant = f
        .store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: "partcrafter-object".into(),
            profile_ref: "fixture.idle/profile@1".into(),
            sample: discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
            tracked_bytes: Some(4 * GIB),
        })
        .unwrap();
    let id = grant.grant.allocation_id;
    let identity = idle_identity(grant.launch_nonce, "idle");
    f.store
        .record_idle_launch(id.clone(), identity.clone())
        .unwrap();
    f.store
        .record_occupied_anchor(id.clone(), discrete("cuda:0", GPU_A, 20 * GIB, 5 * GIB))
        .unwrap();
    let cleanup = CleanupEvidence::for_test(identity);
    let release = |gpu, free| {
        f.store.release_idle_allocation(
            id.clone(),
            IdleRelease::Confirmed(cleanup.clone().with_reclamation(discrete(
                "cuda:1",
                gpu,
                20 * GIB,
                free,
            ))),
        )
    };
    assert_eq!(release(GPU_A, 8 * GIB), Err(CoreError::Conflict));
    assert_eq!(release(GPU_B, 9 * GIB), Err(CoreError::Conflict));
    assert_eq!(release(GPU_A, 9 * GIB), Ok(()));
    assert!(allocation(&f, &id).is_none());
}

/// Return the fixture's store to the exact v10 format: v11 only added these
/// two tables, so dropping them and the marker reproduces v10.
fn downgrade_to_v10(f: Fixture) -> (Fixture, [u8; 32]) {
    let Fixture {
        _parent,
        root,
        store,
        auth,
        prepared,
    } = f;
    drop(store);
    let path = root.path().to_path_buf();
    let db = Connection::open(path.join(DATABASE_NAME)).unwrap();
    db.execute_batch(
        "DROP TABLE unload_operation_allocations; DROP TABLE accelerator_allocations;
         PRAGMA user_version=10;",
    )
    .unwrap();
    let digest = logical_digest(&db).unwrap();
    drop(db);
    // Production startup performs the upgrade.
    let reopened = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&reopened).unwrap();
    let store = Store::open(reopened, lease, &CorePolicy::default()).unwrap();
    let fixture = Fixture {
        _parent,
        root,
        store,
        auth,
        prepared,
    };
    (fixture, digest)
}
fn schema(db: &Connection) -> Vec<(String, String)> {
    let mut statement = db
        .prepare(
            "SELECT name,coalesce(sql,'') FROM sqlite_schema
             WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn upgraded_store_matches_fresh_v11_keeps_rows_and_retains_an_equal_backup() {
    let fresh = Fixture::new();
    let fresh_schema = schema(&db(&fresh));
    let f = Fixture::new();
    // A v10 store with one held CUDA ordinal and one held CPU slot.
    let gpu = f
        .store
        .dispatch_attempt(request(&f, "gpu", &["cuda:0"]))
        .unwrap();
    let cpu = f
        .store
        .dispatch_attempt(request(&f, "cpu", &["cpu:fixture"]))
        .unwrap();
    let jobs_before: Vec<String> = {
        let db = db(&f);
        let mut s = db
            .prepare("SELECT job_id FROM jobs ORDER BY acceptance_sequence")
            .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let (f, source) = downgrade_to_v10(f);
    let conn = db(&f);
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 11);
    assert_eq!(
        schema(&conn),
        fresh_schema,
        "fresh and upgraded v11 share DDL"
    );
    // The retained backup is the exact v10 source, self-contained.
    let backup = f.root.path().join(V11_BACKUP);
    let copy = Connection::open(&backup).unwrap();
    assert_eq!(logical_digest(&copy).unwrap(), source);
    let mode: String = copy
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    drop(copy);
    for leftover in ["-wal", "-journal"] {
        assert!(
            !f.root
                .path()
                .join(format!("{V11_BACKUP}{leftover}"))
                .exists()
        );
    }
    for staged in [
        "recovery/metadata-v11-upgrade.staged.sqlite3",
        "recovery/metadata-v11-upgrade.publishing",
    ] {
        assert!(!f.root.path().join(staged).exists(), "{staged}");
    }
    let jobs_after: Vec<String> = {
        let mut s = conn
            .prepare("SELECT job_id FROM jobs ORDER BY acceptance_sequence")
            .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(jobs_after, jobs_before);
    // Both v10 holds survive; only the CUDA ordinal became a legacy row.
    assert_eq!(held_keys(&f), ["cpu:fixture", "cuda:0"]);
    let legacy: Vec<(String, String, String)> = {
        let mut s = conn
            .prepare("SELECT origin,attempt_id,device_key FROM accelerator_allocations")
            .unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(
        legacy,
        [(
            "legacy".into(),
            gpu.attempt_id.clone(),
            "legacy:cuda:0".into()
        )]
    );
    let _ = cpu;
    // Restart opens v11 without rerunning the migration or touching the backup.
    let before = std::fs::read(&backup).unwrap();
    drop(conn);
    let f = reopen(f);
    assert_eq!(std::fs::read(&backup).unwrap(), before);
    let count: i64 = db(&f)
        .query_row("SELECT count(*) FROM accelerator_allocations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
}

/// A raw v10 copy of a fresh store, for upgrade-transaction tests.
fn v10_database(f: &Fixture) -> Connection {
    let db = db(f);
    db.execute_batch(
        "DROP TABLE unload_operation_allocations; DROP TABLE accelerator_allocations;
         PRAGMA user_version=10;",
    )
    .unwrap();
    db
}
fn fail(_: &Transaction<'_>) -> Result<(), CoreError> {
    Err(CoreError::StoreUnavailable)
}
fn upgrade(
    db: &mut Connection,
    root: &OwnedRoot,
    apply: fn(&Transaction<'_>) -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    let steps = [MigrationStep {
        from: 10,
        to: 11,
        apply,
    }];
    run_migrations_with_backup_at(db, root, &steps, |c, r, _| retain_v11_backup(c, r))
}
fn version(db: &Connection) -> i64 {
    db.query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn failed_upgrade_keeps_v10_and_retry_reuses_only_an_equivalent_backup() {
    let f = Fixture::new();
    let mut db = v10_database(&f);
    let source = logical_digest(&db).unwrap();
    assert_eq!(
        upgrade(&mut db, &f.root, fail),
        Err(CoreError::StoreUnavailable)
    );
    // Rolled back: v10 marker, no v11 table, data unchanged; backup retained.
    assert_eq!(version(&db), 10);
    assert_eq!(logical_digest(&db).unwrap(), source);
    let backup = f.root.path().join(V11_BACKUP);
    let retained = std::fs::read(&backup).unwrap();
    // Retry against the same source reuses the verified backup unchanged.
    upgrade(&mut db, &f.root, super::allocations::migrate_v10_to_v11).unwrap();
    assert_eq!(version(&db), 11);
    assert_eq!(std::fs::read(&backup).unwrap(), retained);
}

#[test]
fn divergent_or_unrelated_backups_are_preserved_and_refuse_the_upgrade() {
    let f = Fixture::new();
    let mut db = v10_database(&f);
    assert_eq!(
        upgrade(&mut db, &f.root, fail),
        Err(CoreError::StoreUnavailable)
    );
    let backup = f.root.path().join(V11_BACKUP);
    let retained = std::fs::read(&backup).unwrap();
    // The source changed after the backup: refuse, preserve both.
    db.execute(
        "UPDATE engine_clock SET last_observed_ms=last_observed_ms+1",
        [],
    )
    .unwrap();
    let source = logical_digest(&db).unwrap();
    assert_eq!(
        upgrade(&mut db, &f.root, super::allocations::migrate_v10_to_v11),
        Err(CoreError::StoreIncompatible)
    );
    assert_eq!((version(&db), logical_digest(&db).unwrap()), (10, source));
    assert_eq!(std::fs::read(&backup).unwrap(), retained);
    // Unrelated bytes at the backup name: refuse, never overwrite.
    std::fs::write(&backup, b"not a database").unwrap();
    assert_eq!(
        upgrade(&mut db, &f.root, super::allocations::migrate_v10_to_v11),
        Err(CoreError::StoreIncompatible)
    );
    assert_eq!(std::fs::read(&backup).unwrap(), b"not a database");
    assert_eq!(version(&db), 10);
}

#[test]
fn intermediates_left_by_an_interrupted_backup_are_replaced_not_retained() {
    let f = Fixture::new();
    let mut db = v10_database(&f);
    let recovery = f.root.path().join("recovery");
    f.root
        .ensure_private_directory(&dissect3d_platform::RelativePath::parse("recovery").unwrap())
        .unwrap();
    for name in [
        "metadata-v11-upgrade.staged.sqlite3",
        "metadata-v11-upgrade.publishing",
    ] {
        f.root
            .write_atomic(
                &dissect3d_platform::RelativePath::parse(format!("recovery/{name}")).unwrap(),
                b"partial",
            )
            .unwrap();
    }
    let source = logical_digest(&db).unwrap();
    upgrade(&mut db, &f.root, super::allocations::migrate_v10_to_v11).unwrap();
    let copy = Connection::open(f.root.path().join(V11_BACKUP)).unwrap();
    assert_eq!(logical_digest(&copy).unwrap(), source);
    assert!(
        !recovery
            .join("metadata-v11-upgrade.staged.sqlite3")
            .exists()
    );
    assert!(!recovery.join("metadata-v11-upgrade.publishing").exists());
}

#[test]
fn a_discrete_dispatch_holds_the_physical_key_across_ordinals_and_blocks_ordinal_holds() {
    let f = Fixture::new();
    let record = with_evidence(
        &f,
        "a",
        &["cuda:0", "cpu:fixture"],
        discrete("cuda:0", GPU_A, 24 * GIB, 20 * GIB),
    )
    .unwrap();
    // Public IDs stay on the record; the Store holds the physical key.
    assert_eq!(record.resources, ["cpu:fixture", "cuda:0"]);
    let grant = record.allocation.clone().unwrap();
    assert_eq!(grant.device_id, "cuda:0");
    assert_eq!(grant.memory_model, MemoryModel::DiscreteVram);
    assert_eq!(grant.baseline, Some((24 * GIB, 20 * GIB)));
    assert_eq!(
        held_keys(&f),
        ["cpu:fixture".to_owned(), format!("physical:{GPU_A}")]
    );
    // The same GPU under a new ordinal is still held.
    assert_eq!(
        with_evidence(
            &f,
            "b",
            &["cuda:1"],
            discrete("cuda:1", GPU_A, 24 * GIB, 20 * GIB)
        )
        .err(),
        Some(CoreError::Busy)
    );
    // An ordinal-only hold cannot sit beside a physical one.
    assert_eq!(
        f.store
            .dispatch_attempt(request(&f, "c", &["cuda:1"]))
            .err(),
        Some(CoreError::Busy)
    );
    // Another GPU is free, and replay returns the original grant.
    let other = with_evidence(
        &f,
        "d",
        &["cuda:1"],
        discrete("cuda:1", GPU_B, 24 * GIB, 23 * GIB),
    )
    .unwrap();
    assert_ne!(other.allocation.unwrap().allocation_id, grant.allocation_id);
    let replay = f
        .store
        .dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                expected_revision: 1,
                ..request_for(&f, &record)
            },
            DispatchEvidence {
                model_id: "partcrafter-object".into(),
                sample: discrete("cuda:0", GPU_A, 24 * GIB, 1),
                deadline: Instant::now(),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
        .unwrap();
    assert_eq!(replay.allocation, record.allocation);
}

#[test]
fn expired_dispatch_evidence_creates_no_attempt_or_hold() {
    let f = Fixture::new();
    let request = request(&f, "dispatch-expired", &["cuda:0"]);
    let result = f.store.dispatch_attempt_with_evidence(
        request,
        DispatchEvidence {
            model_id: "partcrafter-object".into(),
            sample: discrete("cuda:0", GPU_A, 2 * GIB, GIB),
            deadline: Instant::now(),
            required_bytes: Some(GIB),
            tracked_on_device: 0,
        },
    );
    assert!(matches!(result, Err(CoreError::Conflict)));
    let count: i64 = db(&f)
        .query_row("SELECT count(*) FROM job_attempts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert!(held_keys(&f).is_empty());
}

#[test]
fn publication_requires_fresh_evidence_of_the_granted_physical_gpu() {
    use super::results_commit::CommitOutcome;
    use super::results_commit_tests::{facts, prepared};

    let f = Fixture::new();
    let record = with_evidence(
        &f,
        "gpu-publish",
        &["cuda:0"],
        discrete("cuda:0", GPU_A, 16 * GIB, 14 * GIB),
    )
    .unwrap();
    let attempt = AttemptRef::from(&record);
    record_launch(&f, &record);
    let stale = discrete("cuda:0", GPU_A, 16 * GIB, 14 * GIB);
    let mut commit = prepared(&f, &attempt, 'a');
    let before = facts(&f, &attempt);
    for reading in [
        None,
        Some(stale),
        Some(discrete("cuda:0", GPU_B, 16 * GIB, 14 * GIB)),
    ] {
        let mut rejected = commit.clone();
        if let Some(reading) = reading {
            rejected.cleanup = rejected.cleanup.with_reclamation(reading);
        }
        assert!(matches!(
            f.store.commit_publication(rejected),
            Err(CoreError::Conflict)
        ));
        assert_eq!(facts(&f, &attempt), before);
    }
    commit.cleanup = commit
        .cleanup
        .with_reclamation(discrete("cuda:1", GPU_A, 16 * GIB, 14 * GIB));
    assert!(matches!(
        f.store.commit_publication(commit),
        Ok(CommitOutcome::Committed(_))
    ));
    assert_eq!(facts(&f, &attempt).0, "succeeded");
    assert!(held_keys(&f).is_empty());
}
fn request_for(f: &Fixture, record: &execution::DispatchRecord) -> execution::DispatchRequest {
    let _ = f;
    execution::DispatchRequest {
        job_id: record.job_id.clone(),
        expected_revision: 1,
        resolved_json: record.resolved_json.clone(),
        resources: record.resources.clone(),
    }
}

#[test]
fn malformed_or_mismatched_evidence_rejects_before_any_write() {
    let f = Fixture::new();
    let cases = [
        (vec!["cuda:0"], discrete("cuda:1", GPU_A, GIB, GIB)),
        (
            vec!["cuda:0", "cuda:1"],
            discrete("cuda:0", GPU_A, GIB, GIB),
        ),
        (vec!["mps:0"], discrete("mps:0", GPU_A, GIB, GIB)),
        (vec!["cuda:0"], unified("cuda:0")),
        (vec!["cuda:0"], discrete("cuda:0", GPU_A, GIB, GIB + 1)),
    ];
    for (index, (resources, sample)) in cases.into_iter().enumerate() {
        assert_eq!(
            with_evidence(&f, &format!("m{index}"), &resources, sample).err(),
            Some(CoreError::Conflict),
            "case {index}"
        );
    }
    let rows: i64 = db(&f)
        .query_row(
            "SELECT (SELECT count(*) FROM accelerator_allocations)
                  + (SELECT count(*) FROM job_attempts)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn discrete_release_needs_a_same_allocation_reclamation_verdict() {
    let f = Fixture::new();
    let record = with_evidence(
        &f,
        "a",
        &["cuda:0"],
        discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
    )
    .unwrap();
    record_launch(&f, &record);
    let attempt = AttemptRef::from(&record);
    let id = record.allocation.clone().unwrap().allocation_id;
    f.store
        .cancel_execution_job(super::retry_tests::authorize(&f), record.job_id.clone())
        .unwrap();
    // Native confirmation alone rejects and changes nothing.
    assert_eq!(
        f.store.record_attempt_cleanup(confirmed(&attempt)).err(),
        Some(CoreError::Conflict)
    );
    assert_eq!(allocation(&f, &id), Some(("held".into(), None)));
    // A reading taken before termination was established never qualifies,
    // even if it shows the baseline (QA T-03 finding 1).
    let early = discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB);
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        f.store
            .record_attempt_cleanup(with_sample(&attempt, early))
            .err(),
        Some(CoreError::Conflict)
    );
    // Not this GPU, not its total, or not back within tolerance: rejected
    // before any write. Tolerance is min(64 MiB, total / 20) = 64 MiB here.
    let low = 16 * GIB - 64 * 1024 * 1024 - 1;
    for sample in [
        discrete("cuda:0", GPU_B, 20 * GIB, 16 * GIB),
        discrete("cuda:0", GPU_A, 21 * GIB, 16 * GIB),
        discrete("cuda:0", GPU_A, 20 * GIB, low),
        unified("mps:0"),
    ] {
        assert_eq!(
            f.store
                .record_attempt_cleanup(with_sample_after(&attempt, sample))
                .err(),
            Some(CoreError::Conflict)
        );
        assert_eq!(allocation(&f, &id), Some(("held".into(), None)));
    }
    // A qualifying post-termination sample, even under a new ordinal.
    f.store
        .record_attempt_cleanup(with_sample_after(
            &attempt,
            discrete("cuda:3", GPU_A, 20 * GIB, low + 1),
        ))
        .unwrap();
    assert_eq!(
        allocation(&f, &id),
        Some(("released".into(), Some("reclaimed".into())))
    );
    let reclaimed: i64 = db(&f)
        .query_row(
            "SELECT reclaimed_free_bytes FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reclaimed as u64, low + 1);
    assert!(held_keys(&f).is_empty());
}
/// Confirmed evidence carrying `sample` as given (its probe start decides).
fn with_sample(attempt: &AttemptRef, sample: DeviceSample) -> CleanupReport {
    CleanupReport {
        attempt: attempt.clone(),
        outcome: CleanupOutcome::Confirmed(evidence(attempt).with_reclamation(sample)),
    }
}
/// Confirmed evidence, then `sample` re-timed as a probe started afterwards.
fn with_sample_after(attempt: &AttemptRef, mut sample: DeviceSample) -> CleanupReport {
    let established = evidence(attempt);
    sample.started = Instant::now();
    sample.observed = sample.started;
    CleanupReport {
        attempt: attempt.clone(),
        outcome: CleanupOutcome::Confirmed(established.with_reclamation(sample)),
    }
}

#[test]
fn a_cleanup_fault_keeps_the_grant_held_with_its_reason_across_restart() {
    let f = Fixture::new();
    let record = with_evidence(&f, "a", &["cuda:0"], discrete("cuda:0", GPU_A, GIB, GIB)).unwrap();
    record_launch(&f, &record);
    let attempt = AttemptRef::from(&record);
    f.store
        .cancel_execution_job(super::retry_tests::authorize(&f), record.job_id.clone())
        .unwrap();
    f.store
        .record_attempt_cleanup(CleanupReport {
            attempt: attempt.clone(),
            outcome: CleanupOutcome::Fault {
                reason: "cleanup_deadline".into(),
            },
        })
        .unwrap();
    let id = record.allocation.unwrap().allocation_id;
    let f = reopen(f);
    assert_eq!(allocation(&f, &id), Some(("fault".into(), None)));
    assert_eq!(held_keys(&f).len(), 1);
    assert_eq!(
        with_evidence(&f, "b", &["cuda:0"], discrete("cuda:0", GPU_A, GIB, GIB)).err(),
        Some(CoreError::Busy)
    );
}

#[test]
fn unified_grants_release_only_with_native_confirmation_and_a_fresh_slot_observation() {
    let f = Fixture::new();
    let record = with_evidence(&f, "a", &["mps:0"], unified("mps:0")).unwrap();
    assert_eq!(held_keys(&f), ["mps:0"]);
    assert_eq!(record.allocation.as_ref().unwrap().baseline, None);
    assert_eq!(
        f.store.dispatch_attempt(request(&f, "b", &["mps:0"])).err(),
        Some(CoreError::Busy)
    );
    record_launch(&f, &record);
    f.store
        .cancel_execution_job(super::retry_tests::authorize(&f), record.job_id.clone())
        .unwrap();
    let attempt = AttemptRef::from(&record);
    assert_eq!(
        f.store.record_attempt_cleanup(confirmed(&attempt)).err(),
        Some(CoreError::Conflict)
    );
    let evidence = evidence(&attempt);
    assert_eq!(
        f.store
            .record_attempt_cleanup(CleanupReport {
                attempt: attempt.clone(),
                outcome: CleanupOutcome::Confirmed(
                    evidence.clone().with_reclamation(unified("mps:1"))
                ),
            })
            .err(),
        Some(CoreError::Conflict)
    );
    f.store
        .record_attempt_cleanup(CleanupReport {
            attempt,
            outcome: CleanupOutcome::Confirmed(evidence.with_reclamation(unified("mps:0"))),
        })
        .unwrap();
    let id = record.allocation.unwrap().allocation_id;
    assert_eq!(
        allocation(&f, &id),
        Some(("released".into(), Some("native_confirmed".into())))
    );
    assert!(held_keys(&f).is_empty());
}

#[test]
fn legacy_ordinal_holds_fail_closed_for_every_cuda_device_across_restart() {
    let f = Fixture::new();
    let gpu = f
        .store
        .dispatch_attempt(request(&f, "gpu", &["cuda:0", "cpu:fixture"]))
        .unwrap();
    let (f, _) = downgrade_to_v10(f);
    // The upgraded hold blocks a new CUDA grant on any ordinal or GPU.
    for (key, device, gpu_id) in [("x", "cuda:0", GPU_A), ("y", "cuda:1", GPU_B)] {
        assert_eq!(
            with_evidence(&f, key, &[device], discrete(device, gpu_id, GIB, GIB)).err(),
            Some(CoreError::Busy)
        );
        assert_eq!(
            idle(&f, discrete(device, gpu_id, GIB, GIB)).err(),
            Some(CoreError::Busy)
        );
    }
    // Nor may an ordinal-only dispatch take another ordinal (QA T-03 finding 2).
    assert_eq!(
        f.store
            .dispatch_attempt(request(&f, "w", &["cuda:1"]))
            .err(),
        Some(CoreError::Busy)
    );
    // Native confirmation releases the CPU slot but not the unproved ordinal.
    let attempt = AttemptRef::from(&gpu);
    db(&f)
        .execute(
            "UPDATE job_attempts SET native_identity_json=NULL WHERE attempt_id=?1",
            [attempt.attempt_id.as_str()],
        )
        .unwrap();
    record_launch_raw(&f, &attempt);
    f.store.record_attempt_cleanup(confirmed(&attempt)).unwrap();
    assert_eq!(held_keys(&f), ["cuda:0"]);
    let f = reopen(f);
    assert_eq!(held_keys(&f), ["cuda:0"]);
    let state: String = db(&f)
        .query_row(
            "SELECT state FROM accelerator_allocations WHERE origin='legacy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "held");
    assert_eq!(
        with_evidence(&f, "z", &["cuda:2"], discrete("cuda:2", GPU_B, GIB, GIB)).err(),
        Some(CoreError::Busy)
    );
}
/// Record the launch identity an interrupted attempt's worker reported, as
/// restart reconciliation reads it.
fn record_launch_raw(f: &Fixture, attempt: &AttemptRef) {
    let identity = super::launch_identity_tests::launch_identity(attempt);
    db(f)
        .execute(
            "UPDATE job_attempts SET native_identity_json=?2 WHERE attempt_id=?1",
            rusqlite::params![
                attempt.attempt_id,
                super::launch_identity::encode(&identity).unwrap()
            ],
        )
        .unwrap();
}

#[test]
fn standalone_grants_are_capped_bound_to_their_launch_and_anchored_once() {
    let f = Fixture::new();
    let first = idle(&f, discrete("cuda:0", GPU_A, 20 * GIB, 18 * GIB)).unwrap();
    assert_eq!(
        idle(&f, discrete("cuda:1", GPU_A, 20 * GIB, 18 * GIB)).err(),
        Some(CoreError::Busy)
    );
    let second = idle(&f, discrete("cuda:1", GPU_B, 20 * GIB, 18 * GIB)).unwrap();
    assert_eq!(
        idle(&f, unified("mps:0")).err(),
        Some(CoreError::LimitReached)
    );
    // A job cannot take a GPU a standalone grant holds.
    assert_eq!(
        with_evidence(&f, "j", &["cuda:4"], discrete("cuda:4", GPU_B, GIB, GIB)).err(),
        Some(CoreError::Busy)
    );
    let id = first.grant.allocation_id.clone();
    // The launch must carry the grant's nonce; the binding is write-once.
    let wrong = idle_identity(second.launch_nonce, "a");
    assert_eq!(
        f.store.record_idle_launch(id.clone(), wrong).err(),
        Some(CoreError::Conflict)
    );
    let launch = idle_identity(first.launch_nonce, "a");
    f.store
        .record_idle_launch(id.clone(), launch.clone())
        .unwrap();
    f.store
        .record_idle_launch(id.clone(), launch.clone())
        .unwrap();
    assert_eq!(
        f.store
            .record_idle_launch(id.clone(), idle_identity(first.launch_nonce, "b"))
            .err(),
        Some(CoreError::Conflict)
    );
    // The occupied anchor is sealed once, on the same GPU only.
    let occupied = discrete("cuda:0", GPU_A, 20 * GIB, 6 * GIB);
    assert_eq!(
        f.store
            .record_occupied_anchor(id.clone(), discrete("cuda:0", GPU_B, 20 * GIB, 6 * GIB))
            .err(),
        Some(CoreError::Conflict)
    );
    f.store
        .record_occupied_anchor(id.clone(), occupied.clone())
        .unwrap();
    f.store
        .record_occupied_anchor(id.clone(), occupied)
        .unwrap();
    assert_eq!(
        f.store
            .record_occupied_anchor(id.clone(), discrete("cuda:0", GPU_A, 20 * GIB, 7 * GIB))
            .err(),
        Some(CoreError::Conflict)
    );
    // Restart keeps the binding, the anchor and both holds.
    let f = reopen(f);
    assert_eq!(
        idle(&f, unified("mps:0")).err(),
        Some(CoreError::LimitReached)
    );
    f.store.record_idle_launch(id, launch).unwrap();
}

#[test]
fn standalone_release_requires_its_launch_evidence_and_verdict_and_keeps_receipt_members() {
    let f = Fixture::new();
    let kept = idle(&f, discrete("cuda:0", GPU_A, 20 * GIB, 18 * GIB)).unwrap();
    let dropped = idle(&f, unified("mps:0")).unwrap();
    let (kept_id, dropped_id) = (
        kept.grant.allocation_id.clone(),
        dropped.grant.allocation_id.clone(),
    );
    let launch = idle_identity(kept.launch_nonce, "k");
    f.store
        .record_idle_launch(kept_id.clone(), launch.clone())
        .unwrap();
    // A receipt binds the discrete grant in its own transaction.
    bind_member(&f, std::slice::from_ref(&kept_id)).unwrap();
    // Never-launched is false once a launch is bound; foreign evidence fails;
    // a discrete grant also needs its verdict.
    for release in [
        IdleRelease::NeverLaunched,
        IdleRelease::Confirmed(CleanupEvidence::for_test(idle_identity(
            kept.launch_nonce,
            "x",
        ))),
        IdleRelease::Confirmed(CleanupEvidence::for_test(launch.clone())),
        IdleRelease::Fault("Not Safe".into()),
    ] {
        assert_eq!(
            f.store
                .release_idle_allocation(kept_id.clone(), release)
                .err(),
            Some(CoreError::Conflict)
        );
    }
    f.store
        .release_idle_allocation(
            kept_id.clone(),
            IdleRelease::Fault("reclamation_timeout".into()),
        )
        .unwrap();
    assert_eq!(allocation(&f, &kept_id), Some(("fault".into(), None)));
    // Evidence established, then a qualifying reading under a new ordinal.
    let established = CleanupEvidence::for_test(launch);
    let sample = discrete("cuda:2", GPU_A, 20 * GIB, 18 * GIB);
    f.store
        .release_idle_allocation(
            kept_id.clone(),
            IdleRelease::Confirmed(established.with_reclamation(sample)),
        )
        .unwrap();
    // Members are retained with their disposition; no second settlement.
    assert_eq!(
        allocation(&f, &kept_id),
        Some(("released".into(), Some("reclaimed".into())))
    );
    assert_eq!(
        f.store
            .release_idle_allocation(kept_id.clone(), IdleRelease::NeverLaunched)
            .err(),
        Some(CoreError::Conflict)
    );
    // An unbound, never-launched unified grant is deleted on release.
    f.store
        .release_idle_allocation(dropped_id.clone(), IdleRelease::NeverLaunched)
        .unwrap();
    assert_eq!(allocation(&f, &dropped_id), None);
    // A released grant cannot join a receipt; the slot is free again.
    assert_eq!(bind_member(&f, &[kept_id]).err(), Some(CoreError::Conflict));
    idle(&f, discrete("cuda:0", GPU_A, 20 * GIB, 18 * GIB)).unwrap();
}
fn bind_member(f: &Fixture, members: &[AllocationId]) -> Result<(), CoreError> {
    let mut db = db(f);
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    let instance = read_identity(&db).unwrap().instance_id;
    let tx = db.transaction().unwrap();
    let operation = format!("op_{}", &random_id("x").unwrap()[1..]);
    tx.execute(
        "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
         fingerprint,state,phase,created_at_ms,updated_at_ms,target_json)
         VALUES(?1,?2,?1,'models.unload',?3,zeroblob(32),'queued','accepted',5,6,'{}')",
        rusqlite::params![operation, f.auth.client_id.as_str(), instance.as_str()],
    )
    .unwrap();
    bind_unload_members(&tx, &operation, members)?;
    tx.commit().unwrap();
    Ok(())
}

#[test]
fn unload_membership_is_bounded_to_held_standalone_grants_of_an_unload_receipt() {
    let f = Fixture::new();
    let a = idle(&f, discrete("cuda:0", GPU_A, GIB, GIB))
        .unwrap()
        .grant
        .allocation_id;
    let b = idle(&f, discrete("cuda:1", GPU_B, GIB, GIB))
        .unwrap()
        .grant
        .allocation_id;
    let job = with_evidence(&f, "j", &["mps:0"], unified("mps:0")).unwrap();
    let job_id = job.allocation.unwrap().allocation_id;
    assert_eq!(
        bind_member(&f, &[a.clone(), b.clone(), a.clone()]).err(),
        Some(CoreError::Conflict)
    );
    assert_eq!(bind_member(&f, &[job_id]).err(), Some(CoreError::Conflict));
    bind_member(&f, &[a.clone(), b.clone()]).unwrap();
    // Overlapping receipts share the same allocation identity.
    bind_member(&f, std::slice::from_ref(&a)).unwrap();
    let members: i64 = db(&f)
        .query_row(
            "SELECT count(*) FROM unload_operation_allocations WHERE allocation_id=?1",
            [a.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(members, 2);
}

#[test]
fn recovery_pages_unresolved_grants_by_allocation_id_with_nonce_and_locator() {
    let f = Fixture::new();
    let a = idle(&f, discrete("cuda:0", GPU_A, GIB, GIB)).unwrap();
    let b = idle(&f, unified("mps:0")).unwrap();
    let job = with_evidence(&f, "j", &["cuda:1"], discrete("cuda:1", GPU_B, GIB, GIB)).unwrap();
    let launch = idle_identity(a.launch_nonce, "r");
    f.store
        .record_idle_launch(a.grant.allocation_id.clone(), launch.clone())
        .unwrap();
    let f = reopen(f);
    let mut ids = vec![
        a.grant.allocation_id.clone(),
        b.grant.allocation_id.clone(),
        job.allocation.clone().unwrap().allocation_id,
    ];
    ids.sort();
    let first = f.store.allocation_recovery_page(None, 2).unwrap();
    let rest = f
        .store
        .allocation_recovery_page(Some(first[1].allocation_id.clone()), 2)
        .unwrap();
    let seen: Vec<_> = first
        .iter()
        .chain(&rest)
        .map(|r| r.allocation_id.clone())
        .collect();
    assert_eq!(seen, ids);
    for row in first.iter().chain(&rest) {
        assert_eq!(
            row.locator.as_str(),
            format!("allocations/{}", row.allocation_id.as_str())
        );
        if row.allocation_id == a.grant.allocation_id {
            assert_eq!(row.origin, "standalone");
            assert_eq!(row.launch_nonce, Some(a.launch_nonce));
            assert_eq!(row.launch_identity, Some(launch.clone()));
        } else if row.origin == "job" {
            assert_eq!(row.attempt_id.as_deref(), Some(job.attempt_id.as_str()));
            assert_eq!(
                (row.launch_nonce, row.launch_identity.is_none()),
                (None, true)
            );
        } else {
            assert_eq!(row.memory_model, MemoryModel::UnifiedMemory);
        }
    }
    for limit in [0, super::allocations::RECOVERY_PAGE + 1] {
        assert_eq!(
            f.store.allocation_recovery_page(None, limit).err(),
            Some(CoreError::Conflict)
        );
    }
}
