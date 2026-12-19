use super::*;
use crate::CorePolicy;
use crate::credentials::{GrantPolicy, ScopeBundle, VerifiedEnrollment};
use crate::store::reauthorization::VerifiedAuthorization;
use dissect3d_api::{ClientId, EnrollmentId, IdempotencyKey, InputId, OperationState, TokenDigest};
use dissect3d_platform::{
    AuthorityLease, OwnedRoot, OwnerIdentity, RootPurpose, current_owner_identity,
};

fn open_test_store() -> (tempfile::TempDir, std::path::PathBuf, OwnerIdentity, Store) {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    let owner = current_owner_identity().unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    (dir, root_path, owner, store)
}

fn enroll_with_storage_delete(store: &Store, owner: &OwnerIdentity, byte: u8) -> AuthContext {
    let id = store.identity().unwrap();
    let hex = format!("{byte:02x}").repeat(16);
    let client_id = ClientId::parse(format!("cli_{hex}")).unwrap();
    let enrollment_id = EnrollmentId::parse(format!("enr_{hex}")).unwrap();
    let digest = TokenDigest::new([byte; 32]);
    store
        .enroll(VerifiedEnrollment {
            owner: owner.clone(),
            installation_id: id.installation_id.clone(),
            instance_id: id.instance_id.clone(),
            client_id: client_id.clone(),
            enrollment_id,
            token_digest: digest.clone(),
            grant_policy: GrantPolicy::ExecutionV1,
        })
        .unwrap();
    store
        .authorize_scopes(
            VerifiedAuthorization {
                owner: owner.clone(),
                installation_id: id.installation_id,
                instance_id: id.instance_id,
                client_id: client_id.clone(),
                token_digest: digest.clone(),
                authorization_id: format!("aut_{hex}"),
            },
            &[ScopeBundle::StorageDelete],
        )
        .unwrap();
    store.authenticate(client_id, digest).unwrap()
}

#[test]
fn storage_delete_scope_grants_results_and_inputs_delete_only_when_authorized() {
    let (_dir, _root, owner, store) = open_test_store();
    let id = store.identity().unwrap();
    let client_id = ClientId::parse("cli_11111111111111111111111111111111").unwrap();
    let enrollment_id = EnrollmentId::parse("enr_11111111111111111111111111111111").unwrap();
    let digest = TokenDigest::new([0x11; 32]);
    store
        .enroll(VerifiedEnrollment {
            owner: owner.clone(),
            installation_id: id.installation_id,
            instance_id: id.instance_id,
            client_id: client_id.clone(),
            enrollment_id,
            token_digest: digest.clone(),
            grant_policy: GrantPolicy::ExecutionV1,
        })
        .unwrap();
    let auth = store.authenticate(client_id, digest).unwrap();
    assert!(
        !auth
            .granted_operations()
            .iter()
            .any(|g| g == RESULTS_DELETE_GRANT)
    );
    assert!(
        !auth
            .granted_operations()
            .iter()
            .any(|g| g == INPUTS_DELETE_GRANT)
    );

    let auth_del = enroll_with_storage_delete(&store, &owner, 0x22);
    assert!(
        auth_del
            .granted_operations()
            .iter()
            .any(|g| g == RESULTS_DELETE_GRANT)
    );
    assert!(
        auth_del
            .granted_operations()
            .iter()
            .any(|g| g == INPUTS_DELETE_GRANT)
    );
}

#[test]
fn input_delete_two_phase_tombstone_protects_pins_and_nonterminal_jobs_and_releases_charges() {
    let (_dir, root_path, owner, store) = open_test_store();
    let auth = enroll_with_storage_delete(&store, &owner, 0x33);
    let input_id = InputId::parse("inp_33333333333333333333333333333333").unwrap();

    // Seed one captured input + two referencing jobs (one terminal, one queued)
    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join(DATABASE_NAME)).unwrap();
        let now = now_ms().unwrap();
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state)
             VALUES(?1,?2,'model/obj',1024,?3,?4,?5,'complete')",
            rusqlite::params![input_id.as_str(), auth.client_id.as_str(), &[0xaa_u8; 32][..], now, now + 86_400_000],
        )
        .unwrap();
        for (seq, jid, state) in [
            (1_i64, "job_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "succeeded"),
            (2_i64, "job_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "queued"),
        ] {
            db.execute(
                "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
                 VALUES(?1,?2,?3,?4,'{}','verified')",
                rusqlite::params![jid, auth.client_id.as_str(), seq, now],
            )
            .unwrap();
            db.execute(
                "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
                 VALUES(?1,1,?2,?2,'confirmed',?3)",
                rusqlite::params![jid, state, now],
            )
            .unwrap();
            db.execute(
                "INSERT INTO job_inputs(job_id,input_id) VALUES(?1,?2)",
                rusqlite::params![jid, input_id.as_str()],
            )
            .unwrap();
        }
    }

    // Refused while job_2 is queued
    let key = IdempotencyKey::parse("k-del-1").unwrap();
    let err = store
        .begin_input_delete(auth.clone(), key.clone(), input_id.as_str().to_owned())
        .unwrap_err();
    assert_eq!(
        err,
        StorageDeleteError::ReferenceProtected {
            reason: "nonterminal_job_reference",
            blocking_job_count: 1,
            retryable: false,
        }
    );

    // Transition job_2 to canceled (terminal) -> active pin still protects!
    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture update in disposable store"
    )]
    {
        let db = Connection::open(root_path.join(DATABASE_NAME)).unwrap();
        db.execute(
            "UPDATE job_execution SET state='canceled', phase='canceled' WHERE job_id='job_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'",
            [],
        )
        .unwrap();
    }
    let pin = store
        .pin_verified_inputs(auth.clone(), vec![input_id.clone()])
        .unwrap();
    let pin_err = store
        .begin_input_delete(auth.clone(), key.clone(), input_id.as_str().to_owned())
        .unwrap_err();
    assert_eq!(
        pin_err,
        StorageDeleteError::ReferenceProtected {
            reason: "active_submission_pin",
            blocking_job_count: 0,
            retryable: false,
        }
    );
    drop(pin);

    // Now Phase 1 succeeds with the previously-unbound key; retained_input_bytes stays charged until Phase 2!
    let accepted = store
        .begin_input_delete(auth.clone(), key.clone(), input_id.as_str().to_owned())
        .unwrap();
    assert!(accepted.execute_phase2);
    assert_eq!(accepted.receipt.state, OperationState::Queued);
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .retained_input_bytes,
        1024
    );

    // Concurrent second key while deleting -> retryable deletion_in_progress
    let key2 = IdempotencyKey::parse("k-del-2").unwrap();
    assert_eq!(
        store
            .begin_input_delete(auth.clone(), key2.clone(), input_id.as_str().to_owned())
            .unwrap_err(),
        StorageDeleteError::ReferenceProtected {
            reason: "deletion_in_progress",
            blocking_job_count: 0,
            retryable: true,
        }
    );

    // Exact replay of key1 returns replayed: true
    let replayed = store
        .begin_input_delete(auth.clone(), key.clone(), input_id.as_str().to_owned())
        .unwrap();
    assert!(!replayed.execute_phase2);
    assert!(replayed.receipt.replayed);
    assert_eq!(replayed.receipt.operation_id, accepted.receipt.operation_id);

    // Reusing key1 with a different or malformed input_id returns IdempotencyConflict
    assert_eq!(
        store
            .begin_input_delete(auth.clone(), key.clone(), "not-a-valid-input-id".to_owned())
            .unwrap_err(),
        StorageDeleteError::IdempotencyConflict
    );

    // Phase 2 completion releases retained_input_bytes and settles operation
    let claim = store
        .claim_deleting_input(input_id.clone())
        .unwrap()
        .expect("one exclusive input claim");
    store.confirm_deleting_input_removed(&claim).unwrap();
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .retained_input_bytes,
        0
    );
    let snap = store
        .show_storage_delete_operation(auth.clone(), accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");

    // Fresh delete with key2 -> already_deleted
    let already = store
        .begin_input_delete(auth, key2, input_id.as_str().to_owned())
        .unwrap();
    assert!(!already.execute_phase2);
    assert_eq!(already.receipt.state, OperationState::Succeeded);
    assert_eq!(already.receipt.phase, "already_deleted");
}

#[test]
fn result_delete_tombstones_reads_releases_bytes_and_restarts_as_interrupted() {
    let (_dir, root_path, owner, store) = open_test_store();
    let auth = enroll_with_storage_delete(&store, &owner, 0x66);
    let id = store.identity().unwrap();
    let res_id = "res_66666666666666666666666666666666".to_owned();
    let pub_id = "pub_66666666666666666666666666666666".to_owned();
    let art_id = "art_66666666666666666666666666666666".to_owned();
    let job_id = "job_66666666666666666666666666666666";
    let att_id = "att_66666666666666666666666666666666";

    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join(DATABASE_NAME)).unwrap();
        db.execute(
            "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
             VALUES(?1,?2,1,100,'{}','verified')",
            rusqlite::params![job_id, auth.client_id.as_str()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
             VALUES(?1,1,'succeeded','succeeded','confirmed',100)",
            [job_id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,dispatched_at_ms,cleanup_status)
             VALUES(?1,?2,?3,'ses_66666666666666666666666666666666','grt_66666666666666666666666666666666',100,'confirmed')",
            rusqlite::params![att_id, job_id, id.instance_id.as_str()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO publication_allocations(result_id,publication_id,job_id,attempt_id,instance_id,state,reserved_bytes,created_at_ms,updated_at_ms)
             VALUES(?1,?2,?3,?4,?5,'published',768,100,100)",
            rusqlite::params![&res_id, &pub_id, job_id, att_id, id.instance_id.as_str()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO result_files(object_name,result_id,role,filename,media_type,byte_length,sha256)
             VALUES(?1,?2,'manifest','manifest.json','application/json',256,?3)",
            rusqlite::params![&pub_id, &res_id, &[0x11_u8; 32][..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO result_files(object_name,result_id,role,filename,media_type,byte_length,sha256)
             VALUES(?1,?2,'artifact','mesh.obj','application/octet-stream',512,?3)",
            rusqlite::params![&art_id, &res_id, &[0x22_u8; 32][..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO results(result_id,job_id,attempt_id,publication_sequence,manifest_version,published_at_ms)
             VALUES(?1,?2,?3,1,'1.0',100)",
            rusqlite::params![&res_id, job_id, att_id],
        )
        .unwrap();
        db.execute(
            "UPDATE publication_sequence SET value=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    }

    let key = IdempotencyKey::parse("res-del-1").unwrap();
    let accepted = store
        .begin_result_delete(auth.clone(), key, res_id.clone())
        .unwrap();
    assert!(accepted.execute_phase2);

    assert_eq!(
        store
            .result_manifest_file(auth.clone(), res_id.clone())
            .unwrap_err(),
        CoreError::DataDeleted
    );
    assert_eq!(
        store
            .result_artifact_file(auth.clone(), art_id)
            .unwrap_err(),
        CoreError::DataDeleted
    );
    let page = store
        .list_results_raw(auth.clone(), dissect3d_api::ResultsQuery::default())
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert!(page.rows[0].deleted);
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        768
    );

    let op_id = accepted.receipt.operation_id;
    drop(store);
    let root = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let reopened = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let snap = reopened
        .show_storage_delete_operation(auth.clone(), op_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Interrupted);
    assert_eq!(snap.phase, "interrupted");
    let claims = reopened.claim_deleting_results(None).unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].result_id, res_id);
    assert_eq!(claims[0].objects.len(), 2);
    reopened
        .confirm_deleting_result_removed(&claims[0])
        .unwrap();
    assert_eq!(
        reopened
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        0
    );

    let key2 = IdempotencyKey::parse("res-del-2").unwrap();
    let already = reopened
        .begin_result_delete(auth.clone(), key2, res_id)
        .unwrap();
    assert!(!already.execute_phase2);
    assert_eq!(already.receipt.state, OperationState::Succeeded);
    assert_eq!(already.receipt.phase, "already_deleted");

    // GET /v1/operations lists both storage-delete operations cleanly
    let ops_page = reopened
        .list_preparation_operations(auth, dissect3d_api::OperationListQuery::default())
        .unwrap();
    assert_eq!(ops_page.items.len(), 2);
    assert!(
        ops_page
            .items
            .iter()
            .all(|item| matches!(item, dissect3d_api::OperationListItem::StorageDelete(_)))
    );
}

#[test]
fn cleanup_unconfirmed_foreign_isolation_and_data_deleted_vs_ttl_distinction() {
    let (_dir, root_path, owner, store) = open_test_store();
    let auth_a = enroll_with_storage_delete(&store, &owner, 0x77);
    let auth_b = enroll_with_storage_delete(&store, &owner, 0x88);
    let inp_cleanup = InputId::parse("inp_77777777777777777777777777777777").unwrap();
    let inp_ttl = InputId::parse("inp_88888888888888888888888888888888").unwrap();
    let inp_deleted = InputId::parse("inp_99999999999999999999999999999999").unwrap();

    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join(DATABASE_NAME)).unwrap();
        let now = now_ms().unwrap();
        // 1. Input referenced by a terminal job whose cleanup_status is still 'pending'
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state)
             VALUES(?1,?2,'model/obj',256,?3,?4,?5,'complete')",
            rusqlite::params![inp_cleanup.as_str(), auth_a.client_id.as_str(), &[0x77_u8; 32][..], now, now + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
             VALUES('job_77777777777777777777777777777777',?1,1,?2,'{}','verified')",
            rusqlite::params![auth_a.client_id.as_str(), now],
        )
        .unwrap();
        db.execute(
            "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
             VALUES('job_77777777777777777777777777777777',1,'failed','failed','pending',?1)",
            [now],
        )
        .unwrap();
        db.execute(
            "INSERT INTO job_inputs(job_id,input_id) VALUES('job_77777777777777777777777777777777',?1)",
            [inp_cleanup.as_str()],
        )
        .unwrap();

        // 2. Input transiently in TTL cleanup_state='deleting' with deleting_operation_id IS NULL
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state,deleting_operation_id)
             VALUES(?1,?2,'model/obj',256,?3,?4,?5,'deleting',NULL)",
            rusqlite::params![inp_ttl.as_str(), auth_a.client_id.as_str(), &[0x88_u8; 32][..], now - 2000, now - 1000],
        )
        .unwrap();

        // 3. Explicitly deleted input
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state,deleted_at_ms)
             VALUES(?1,?2,'model/obj',256,?3,?4,?5,'deleted',?4)",
            rusqlite::params![inp_deleted.as_str(), auth_a.client_id.as_str(), &[0x99_u8; 32][..], now, now + 60_000],
        )
        .unwrap();
    }

    // Foreign client gets NotFound (never leaks reference_protected)
    assert_eq!(
        store
            .begin_input_delete(
                auth_b,
                IdempotencyKey::parse("foreign-1").unwrap(),
                inp_cleanup.as_str().to_owned()
            )
            .unwrap_err(),
        StorageDeleteError::NotFound
    );

    // Owner gets ReferenceProtected(cleanup_unconfirmed)
    assert_eq!(
        store
            .begin_input_delete(
                auth_a.clone(),
                IdempotencyKey::parse("cleanup-1").unwrap(),
                inp_cleanup.as_str().to_owned()
            )
            .unwrap_err(),
        StorageDeleteError::ReferenceProtected {
            reason: "cleanup_unconfirmed",
            blocking_job_count: 1,
            retryable: false,
        }
    );

    // pin_verified_inputs distinguishes explicit deleted (DataDeleted) from TTL deleting (NotFound)
    assert_eq!(
        store
            .pin_verified_inputs(auth_a.clone(), vec![inp_deleted])
            .err(),
        Some(CoreError::DataDeleted)
    );
    assert_eq!(
        store.pin_verified_inputs(auth_a, vec![inp_ttl]).err(),
        Some(CoreError::NotFound)
    );

    // SubmissionError mapping preserves ErrorCode::DataDeleted
    let mapped = crate::domain::SubmissionError::from(CoreError::DataDeleted);
    assert_eq!(mapped.code, dissect3d_api::ErrorCode::DataDeleted);
}
