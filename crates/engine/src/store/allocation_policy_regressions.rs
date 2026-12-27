//! Store invariants on disposable databases, including malformed historical rows.
use super::allocations::{DispatchEvidence, NewIdleAllocation};
use super::retry_tests::db;

use super::*;
use crate::domain::resources::{DeviceSample, SampledMemory};

fn sample(slot: usize) -> DeviceSample {
    let now = Instant::now();
    DeviceSample {
        device_id: format!("mps:{slot}"),
        memory: SampledMemory::Unified,
        started: now,
        observed: now,
    }
}

fn idle(slot: usize) -> NewIdleAllocation {
    NewIdleAllocation {
        model_id: "model".into(),
        profile_ref: "profile".into(),
        tracked_bytes: None,
        sample: sample(slot),
    }
}

#[test]
fn unsupported_client_cannot_authenticate() {
    let f = Fixture::new();
    db(&f)
        .execute_batch(
            "PRAGMA ignore_check_constraints=ON; UPDATE credentials SET client_kind='future'",
        )
        .expect("seed");
    let (client, digest) = fixture_credentials();
    assert!(f.store.authenticate(client, digest).is_err());
}

#[test]
fn invalid_memory_evidence_is_not_a_recovery_anchor() {
    for assignment in [
        "device_key='other'",
        "baseline_total_bytes=1",
        "occupied_free_bytes=0",
        "device_id='future',device_key='future'",
    ] {
        let f = Fixture::new();
        f.store.prepare_idle_allocation(idle(0)).expect("grant");
        db(&f)
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints=ON;
                 UPDATE accelerator_allocations SET {assignment}"
            ))
            .expect("seed");
        assert!(
            matches!(
                f.store.allocation_recovery_page(None, 2),
                Err(CoreError::InvalidStore)
            ),
            "{assignment}"
        );
    }
}

#[test]
fn retained_attempt_blocks_a_second_grant_even_after_release() {
    let f = Fixture::new();
    let job = retry_tests::accept(&f, "job").job_id;
    let mut conn = db(&f);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .expect("transaction");
    tx.execute(
        "INSERT INTO job_attempts(attempt_id, job_id, instance_id, session_id, grant_id,
             dispatched_at_ms, cleanup_status)
         SELECT 'attempt', ?1, instance_id, 'session', 'grant', 1, 'pending'
         FROM service_sessions
         WHERE termination='active'",
        [job.as_str()],
    )
    .expect("attempt");
    let grant = |slot| {
        allocations::grant_job(
            &tx,
            "attempt",
            &[format!("mps:{slot}")],
            Some(&DispatchEvidence {
                model_id: "model".into(),
                sample: sample(slot),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: None,
                tracked_on_device: 0,
            }),
            0,
        )
    };
    grant(0).expect("first");
    tx.execute_batch(
        "UPDATE accelerator_allocations SET state='released', disposition='never_launched'",
    )
    .expect("release");
    assert!(matches!(grant(1), Err(CoreError::Busy)));
}

#[test]
fn unsupported_policy_refuses_recovery_before_session_mutation() {
    for statement in [
        "INSERT INTO storage_delete_claims VALUES('future','id','claim',0)",
        "UPDATE credentials SET grant_policy='execution-v1'",
        "INSERT INTO client_authorizations
         SELECT 'auth', client_id, 'future', 0
         FROM credentials",
        "INSERT INTO captured_inputs(input_id, client_id, media_type, byte_length, sha256,
             completed_at_ms, expires_at_ms)
         SELECT 'i', client_id, 'mesh', 268435457, zeroblob(32), 1, 2
         FROM credentials",
        "INSERT INTO input_upload_reservations
         SELECT 'r', 'i', client_id, 268435457, 'mesh', 1
         FROM credentials",
        "INSERT INTO core_operations(operation_id, client_id, idempotency_key, kind,
             instance_id, fingerprint, state, phase, created_at_ms, updated_at_ms,
             target_json)
         SELECT 'op', client_id, 'key', 'engine.shutdown', instance_id, zeroblob(32),
             'queued', 'queued', 1, 1, '{}'
         FROM credentials, service_sessions",
        "INSERT INTO core_operations(operation_id, client_id, idempotency_key, kind,
             instance_id, fingerprint, state, phase, created_at_ms, updated_at_ms)
         SELECT 'op', client_id, 'key', 'future', instance_id, zeroblob(32), 'queued',
             'queued', 1, 1
         FROM credentials, service_sessions",
    ] {
        let f = Fixture::new();
        let mut conn = db(&f);
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .expect("fixture");
        conn.execute(statement, []).expect("unsupported row");
        assert_eq!(
            initialize_schema_with_hook(&mut conn, || Ok(())),
            Err(CoreError::InvalidStore),
            "{statement}"
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM service_sessions", [], |r| r
                .get::<_, i64>(0))
                .expect("sessions"),
            1
        );
    }
}

#[test]
fn finite_capacity_preserves_all_members_through_interruption() {
    use super::unload_release::{UnloadAcceptance, UnloadMatch};
    use crate::domain::operations::UnloadTargetRecord;
    let mut f = Fixture::new();
    drop(f.store);
    let root = OwnedRoot::open(f.root.path(), RootPurpose::EngineData).expect("root");
    let lease = AuthorityLease::acquire(&root).expect("lease");
    let policy = CorePolicy {
        allocations: crate::policy::AllocationPolicy::from_capacity(
            std::num::NonZeroUsize::new(3).expect("capacity"),
        ),
        ..Default::default()
    };
    f.store = Store::open(root, lease, &policy).expect("open");
    let (client, digest) = fixture_credentials();
    let id = f.store.identity().expect("id");
    f.store
        .authorize_resource_management(reauthorization::VerifiedAuthorization {
            owner: current_owner_identity().expect("owner"),
            installation_id: id.installation_id,
            instance_id: id.instance_id,
            client_id: client.clone(),
            token_digest: digest.clone(),
            authorization_id: "aut_77777777777777777777777777777777".into(),
        })
        .expect("authorize");
    let auth = f.store.authenticate(client, digest).expect("authenticate");
    for slot in 0..3 {
        f.store
            .prepare_idle_allocation(idle(slot))
            .expect("admitted");
    }
    assert!(matches!(
        f.store.prepare_idle_allocation(idle(3)),
        Err(CoreError::LimitReached)
    ));
    // A smaller policy cannot bind a clipped group or create a receipt.
    let mut connection = db(&f);
    let overflow = unload_release::accept(
        &mut connection,
        &auth,
        &IdempotencyKey::parse("too-many").expect("key"),
        &UnloadTargetRecord::AllLoaded,
        &UnloadMatch::default(),
        (false, None),
        CorePolicy::default().allocations,
    );
    assert!(matches!(overflow, Err(CoreError::LimitReached)));
    let counts: (i64, i64) = connection
        .query_row(
            "SELECT (SELECT count(*) FROM core_operations),
                    (SELECT count(*) FROM unload_operation_allocations)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("rollback");
    assert_eq!(counts, (0, 0));
    drop(connection);
    let receipt = f
        .store
        .accept_unload_operation(
            &auth,
            IdempotencyKey::parse("all").expect("key"),
            UnloadTargetRecord::AllLoaded,
            UnloadMatch::default(),
        )
        .expect("unload");
    assert!(matches!(receipt,UnloadAcceptance::Created{started,..} if started.len()==3));
    let f = execution_page_tests::reopen(f);
    let count: i64 = db(&f)
        .query_row(
            "SELECT count(*)
             FROM unload_operation_allocations
             JOIN core_operations USING(operation_id)
             WHERE state='interrupted'",
            [],
            |r| r.get(0),
        )
        .expect("members");
    assert_eq!(count, 3);
    let page = f.store.allocation_recovery_page(None, 2).expect("first");
    assert_eq!(page.len(), 2);
    assert_eq!(
        f.store
            .allocation_recovery_page(Some(page[1].allocation_id.clone()), 2)
            .expect("rest")
            .len(),
        1
    );
}

#[test]
fn recovery_refuses_future_replay_and_publication_bounds() {
    for statement in [
        "UPDATE submission_bindings SET canonicalization_version=3",
        "UPDATE publication_allocations SET reserved_bytes=17180131329",
        "UPDATE result_files SET byte_length=268435457 WHERE role='artifact'",
        "UPDATE publication_allocations SET reserved_bytes=1",
    ] {
        let f = Fixture::new();
        let attempt = results_commit_tests::running(&f, "job");
        let _commit = results_commit_tests::prepared(&f, &attempt, 'a');
        let mut conn = db(&f);
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .expect("fixture");
        assert_eq!(conn.execute(statement, []).expect("seed"), 1);
        assert_eq!(
            initialize_schema_with_hook(&mut conn, || Ok(())),
            Err(CoreError::InvalidStore),
            "{statement}"
        );
    }
}

#[test]
fn accounting_conversion_cannot_take_a_reassigned_slot() {
    use super::cleanup::{AttemptRef, CleanupOutcome, CleanupReport};
    let f = Fixture::new();
    let job = retry_tests::accept(&f, "job").job_id;
    let resolved_json = db(&f)
        .query_row("SELECT resolved_json FROM jobs", [], |r| r.get(0))
        .expect("job");
    let record = f
        .store
        .dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                job_id: job.clone(),
                expected_revision: 1,
                resolved_json,
                resources: vec!["mps:0".into()],
            },
            DispatchEvidence {
                model_id: "model".into(),
                sample: sample(0),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
        .expect("dispatch");
    launch_identity_tests::record_launch(&f, &record);
    f.store
        .cancel_execution_job(retry_tests::authorize(&f), job)
        .expect("cancel");
    let attempt = AttemptRef::from(&record);
    let evidence = launch_identity_tests::evidence(&attempt).with_reclamation(sample(0));
    f.store
        .record_attempt_cleanup(CleanupReport {
            attempt: attempt.clone(),
            outcome: CleanupOutcome::Confirmed(evidence),
        })
        .expect("release");
    let winner = f.store.prepare_idle_allocation(idle(0)).expect("new owner");
    let mut conn = db(&f);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .expect("transaction");
    assert_eq!(
        allocations::seed_accounting(&tx, &attempt.attempt_id, CorePolicy::default().allocations),
        Err(CoreError::Busy)
    );
    tx.rollback().expect("rollback");
    let f = execution_page_tests::reopen(f);
    let held = f.store.allocation_recovery_page(None, 2).expect("restart");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].allocation_id, winner.grant.allocation_id);
}

#[test]
fn a_late_resource_collision_rolls_back_the_attempt_grant_and_earlier_keys() {
    let f = Fixture::new();
    let request = |key, resources| {
        let job_id = retry_tests::accept(&f, key).job_id;
        let resolved_json = db(&f)
            .query_row(
                "SELECT resolved_json FROM jobs WHERE job_id=?1",
                [job_id.as_str()],
                |r| r.get(0),
            )
            .expect("job");
        execution::DispatchRequest {
            job_id,
            expected_revision: 1,
            resolved_json,
            resources,
        }
    };
    f.store
        .dispatch_attempt(request("winner", vec!["z:held".into()]))
        .expect("first");
    let loser = request(
        "loser",
        vec!["a:free".into(), "mps:0".into(), "z:held".into()],
    );
    let job = loser.job_id.clone();
    let result = f.store.dispatch_attempt_with_evidence(
        loser,
        DispatchEvidence {
            model_id: "model".into(),
            sample: sample(0),
            deadline: Instant::now() + Duration::from_secs(5),
            required_bytes: None,
            tracked_on_device: 0,
        },
    );
    assert!(matches!(result, Err(CoreError::Busy)));
    let f = execution_page_tests::reopen(f);
    let state: (i64, i64, i64, String) = db(&f)
        .query_row(
            "SELECT (SELECT count(*) FROM accelerator_allocations),
                    (SELECT count(*) FROM job_attempts),
                    (SELECT count(*) FROM resource_reservations), state
             FROM job_execution
             WHERE job_id=?1",
            [job.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("state");
    assert_eq!(state, (0, 1, 1, "queued".into()));
}

#[test]
fn a_reservation_and_an_unrelated_standalone_hold_cannot_own_the_same_key_on_restart() {
    let f = Fixture::new();
    let job = retry_tests::accept(&f, "job").job_id;
    retry_tests::dispatch(&f, &job);
    f.store.prepare_idle_allocation(idle(1)).expect("idle");
    let mut conn = db(&f);
    conn.execute(
        "INSERT INTO resource_reservations(attempt_id, resource_id)
         SELECT attempt_id, 'mps:1'
         FROM job_attempts",
        [],
    )
    .expect("conflicting durable owner");
    assert_eq!(
        initialize_schema_with_hook(&mut conn, || Ok(())),
        Err(CoreError::InvalidStore)
    );
}

#[test]
fn an_extra_physical_key_cannot_take_an_existing_standalone_grant() {
    use crate::domain::resources::PhysicalDeviceId;
    let f = Fixture::new();
    let gpu = "GPU-0123abcd-0000-4000-8000-00000000000a";
    let mut owner = idle(0);
    owner.sample.device_id = "cuda:0".into();
    owner.sample.memory = SampledMemory::Discrete {
        physical_id: PhysicalDeviceId::parse(gpu).expect("GPU"),
        total_bytes: 4096,
        free_bytes: 2048,
    };
    let winner = f
        .store
        .prepare_idle_allocation(owner)
        .expect("standalone grant");
    let job_id = retry_tests::accept(&f, "loser").job_id;
    let resolved_json = db(&f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job_id.as_str()],
            |r| r.get(0),
        )
        .expect("job");
    let result = f.store.dispatch_attempt_with_evidence(
        execution::DispatchRequest {
            job_id,
            expected_revision: 1,
            resolved_json,
            resources: vec!["mps:0".into(), format!("physical:{gpu}")],
        },
        DispatchEvidence {
            model_id: "model".into(),
            sample: sample(0),
            deadline: Instant::now() + Duration::from_secs(5),
            required_bytes: None,
            tracked_on_device: 0,
        },
    );
    assert!(matches!(result, Err(CoreError::Busy)));
    let f = execution_page_tests::reopen(f);
    let counts: (i64, i64) = db(&f)
        .query_row(
            "SELECT (SELECT count(*) FROM job_attempts),
                    (SELECT count(*) FROM resource_reservations)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("no partial writes");
    assert_eq!(counts, (0, 0));
    let held = f.store.allocation_recovery_page(None, 2).expect("holds");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].allocation_id, winner.grant.allocation_id);
}
