use super::*;
use crate::CorePolicy;
use crate::credentials::{GrantPolicy, ScopeBundle, VerifiedEnrollment};
use crate::store::reauthorization::VerifiedAuthorization;
use dissect3d_api::{ClientId, EnrollmentId, IdempotencyKey, InputId, OperationState, TokenDigest};
use dissect3d_platform::{
    AuthorityLease, OwnedRoot, OwnerIdentity, RootPurpose, current_owner_identity,
};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::Arc;

fn setup_service() -> (
    tempfile::TempDir,
    PathBuf,
    OwnerIdentity,
    Arc<Store>,
    Arc<OwnedRoot>,
    StorageLifecycleService,
) {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    let owner = current_owner_identity().unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let service_root = Arc::new(OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap());
    let service = StorageLifecycleService::new(store.clone(), service_root.clone());
    (dir, root_path, owner, store, service_root, service)
}

fn enroll_client(store: &Store, owner: &OwnerIdentity, byte: u8) -> AuthContext {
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

fn seed_published_result(
    root: &OwnedRoot,
    root_path: &std::path::Path,
    store: &Store,
    client_id: &str,
) -> (String, String, String) {
    let id = store.identity().unwrap();
    let res_id = "res_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let pub_id = "pub_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let art_id = "art_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let job_id = "job_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let att_id = "att_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.execute(
            "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
             VALUES(?1,?2,1,100,'{}','verified')",
            rusqlite::params![job_id, client_id],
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
             VALUES(?1,?2,?3,'ses_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','grt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',100,'confirmed')",
            rusqlite::params![att_id, job_id, id.instance_id.as_str()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO publication_allocations(result_id,publication_id,job_id,attempt_id,instance_id,state,reserved_bytes,created_at_ms,updated_at_ms)
             VALUES(?1,?2,?3,?4,?5,'published',512,100,100)",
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
             VALUES(?1,?2,'artifact','mesh.obj','application/octet-stream',256,?3)",
            rusqlite::params![&art_id, &res_id, &[0x22_u8; 32][..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO results(result_id,job_id,attempt_id,publication_sequence,manifest_version,published_at_ms)
             VALUES(?1,?2,?3,1,'1.0',100)",
            rusqlite::params![&res_id, job_id, att_id],
        )
        .unwrap();
    }
    root.ensure_private_directory(&RelativePath::parse("results/objects").unwrap())
        .unwrap();
    root.write_atomic(
        &RelativePath::parse(format!("results/objects/{pub_id}")).unwrap(),
        &vec![b'{'; 256],
    )
    .unwrap();
    root.write_atomic(
        &RelativePath::parse(format!("results/objects/{art_id}")).unwrap(),
        &vec![b'v'; 256],
    )
    .unwrap();
    (res_id, pub_id, art_id)
}

#[tokio::test]
async fn drain_recovery_turn_removes_deleting_result_files_and_releases_charges() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x44);
    let (res_id, pub_id, art_id) =
        seed_published_result(&root, &root_path, &store, auth.client_id.as_str());

    // Commit Phase 1 only (simulating crash before Phase 2 finishes)
    let key = IdempotencyKey::parse("rec-res-1").unwrap();
    let accepted = store
        .begin_result_delete(auth.clone(), key, res_id.clone())
        .unwrap();
    assert!(accepted.execute_phase2);
    assert!(root_path.join("results/objects").join(&pub_id).is_file());
    assert!(root_path.join("results/objects").join(&art_id).is_file());
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        512
    );

    // Recovery drain removes files and transitions deleting -> deleted
    let progressed = service.drain_recovery_turn().unwrap();
    assert!(progressed);
    assert!(!root_path.join("results/objects").join(&pub_id).exists());
    assert!(!root_path.join("results/objects").join(&art_id).exists());
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        0
    );
    assert_eq!(
        store.result_manifest_file(auth, res_id).unwrap_err(),
        CoreError::DataDeleted
    );
}

#[cfg(unix)]
#[tokio::test]
async fn phase2_symlink_fault_retains_deleting_state_and_charge_and_settles_failed() {
    use std::os::unix::fs::symlink;

    let (_dir, root_path, owner, store, _root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x55);
    let input_id = InputId::parse("inp_55555555555555555555555555555555").unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state)
             VALUES(?1,?2,'model/obj',512,?3,100,9999999999999,'complete')",
            rusqlite::params![input_id.as_str(), auth.client_id.as_str(), &[0x55_u8; 32][..]],
        )
        .unwrap();
    }
    // Plant a symlink inside inputs/data to trigger fail-closed PlatformError on removal
    let data_dir = root_path.join("inputs/data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let outside = root_path.join("outside.txt");
    std::fs::write(&outside, b"do not touch").unwrap();
    symlink(
        &outside,
        data_dir.join(format!("{}.bin", input_id.as_str())),
    )
    .unwrap();

    let key = IdempotencyKey::parse("fault-inp-1").unwrap();
    let accepted = store
        .begin_input_delete(auth.clone(), key, input_id.as_str().to_owned())
        .unwrap();
    assert!(accepted.execute_phase2);
    service.run_input_delete(input_id);

    let snap = store
        .show_storage_delete_operation(auth.clone(), accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Failed);
    assert_eq!(snap.phase, "failed");
    assert!(snap.error.is_some());
    // Byte charge must remain held while target stays `deleting`
    assert_eq!(
        store
            .creator_storage_usage(auth)
            .unwrap()
            .private_staging_bytes,
        512
    );
    assert!(outside.is_file());
}

fn seed_captured_input(root: &OwnedRoot, root_path: &std::path::Path, client_id: &str) -> InputId {
    let input_id = InputId::parse(format!("inp_{}", "aa".repeat(16))).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "Test fixture seeding in disposable store"
    )]
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.execute(
            "INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms,cleanup_state)
             VALUES(?1,?2,'model/obj',512,?3,100,9999999999999,'complete')",
            rusqlite::params![input_id.as_str(), client_id, &[0x55_u8; 32][..]],
        )
        .unwrap();
    }
    root.ensure_private_directory(&RelativePath::parse("inputs/data").unwrap())
        .unwrap();
    root.write_atomic(
        &RelativePath::parse(format!("inputs/data/{}.bin", input_id.as_str())).unwrap(),
        &vec![b'i'; 512],
    )
    .unwrap();
    input_id
}

#[tokio::test]
async fn accepted_result_delete_survives_disconnect_and_recovery_settles_live_receipt() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x44);
    let (res_id, pub_id, art_id) =
        seed_published_result(&root, &root_path, &store, auth.client_id.as_str());

    // The request committed its Phase-1 intent and then vanished before a
    // live Phase-2 worker could start. Recovery must finish the accepted work.
    let accepted = store
        .begin_result_delete(
            auth.clone(),
            IdempotencyKey::parse("disc-res-1").unwrap(),
            res_id.clone(),
        )
        .unwrap();
    assert!(accepted.execute_phase2);
    assert!(root_path.join("results/objects").join(&pub_id).is_file());
    assert!(root_path.join("results/objects").join(&art_id).is_file());

    assert!(service.drain_recovery_turn().unwrap());
    assert!(!root_path.join("results/objects").join(&pub_id).exists());
    assert!(!root_path.join("results/objects").join(&art_id).exists());
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        0
    );
    let snap = store
        .show_storage_delete_operation(auth, accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
}

#[tokio::test]
async fn accepted_input_delete_survives_disconnect_and_recovery_settles_live_receipt() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x45);
    let input_id = seed_captured_input(&root, &root_path, auth.client_id.as_str());

    let accepted = store
        .begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("disc-inp-1").unwrap(),
            input_id.as_str().to_owned(),
        )
        .unwrap();
    assert!(accepted.execute_phase2);
    assert!(
        root_path
            .join("inputs/data")
            .join(format!("{}.bin", input_id.as_str()))
            .is_file()
    );

    assert!(service.drain_recovery_turn().unwrap());
    assert!(
        !root_path
            .join("inputs/data")
            .join(format!("{}.bin", input_id.as_str()))
            .exists()
    );
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .private_staging_bytes,
        0
    );
    let snap = store
        .show_storage_delete_operation(auth, accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
}

#[tokio::test]
async fn input_delete_restart_recovery_preserves_interrupted_receipt() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x46);
    let input_id = seed_captured_input(&root, &root_path, auth.client_id.as_str());
    let accepted = store
        .begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("restart-inp-1").unwrap(),
            input_id.as_str().to_owned(),
        )
        .unwrap();
    let op_id = accepted.receipt.operation_id.clone();
    drop(service);
    drop(root);
    drop(store);

    let root = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let service_root = Arc::new(OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap());
    let service = StorageLifecycleService::new(store.clone(), service_root);

    let snap = store
        .show_storage_delete_operation(auth.clone(), op_id.clone())
        .unwrap();
    assert_eq!(snap.state, OperationState::Interrupted);
    assert_eq!(snap.phase, "interrupted");

    assert!(service.drain_recovery_turn().unwrap());
    assert!(
        !root_path
            .join("inputs/data")
            .join(format!("{}.bin", input_id.as_str()))
            .exists()
    );
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .private_staging_bytes,
        0
    );
    let snap = store.show_storage_delete_operation(auth, op_id).unwrap();
    assert_eq!(snap.state, OperationState::Interrupted);
    assert_eq!(snap.phase, "interrupted");
}

#[tokio::test]
async fn phase_two_claims_are_exclusive_for_results_and_inputs() {
    let (_dir, root_path, owner, store, root, _service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x47);
    let (res_id, _pub_id, _art_id) =
        seed_published_result(&root, &root_path, &store, auth.client_id.as_str());
    let input_id = seed_captured_input(&root, &root_path, auth.client_id.as_str());

    store
        .begin_result_delete(
            auth.clone(),
            IdempotencyKey::parse("claim-res-1").unwrap(),
            res_id.clone(),
        )
        .unwrap();
    let live_result = store
        .claim_deleting_result(res_id.clone())
        .unwrap()
        .expect("the first claimant owns the result");
    assert!(
        store
            .claim_deleting_result(res_id.clone())
            .unwrap()
            .is_none(),
        "a second live claimant must not own the same result"
    );
    assert!(
        store.claim_deleting_results(None).unwrap().is_empty(),
        "recovery must not claim a result already owned by live execution"
    );
    store
        .fail_result_delete_claim(&live_result, "storage_unavailable")
        .unwrap();
    let recovered_result = store
        .claim_deleting_results(None)
        .unwrap()
        .pop()
        .expect("a settled failure hands the target to recovery");
    assert_ne!(recovered_result.claim_token, live_result.claim_token);
    assert_eq!(
        store
            .confirm_deleting_result_removed(&live_result)
            .unwrap_err(),
        CoreError::Conflict,
        "a stale claimant must not settle another claim's result"
    );

    store
        .begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("claim-inp-1").unwrap(),
            input_id.as_str().to_owned(),
        )
        .unwrap();
    let live_input = store
        .claim_deleting_input(input_id.clone())
        .unwrap()
        .expect("the first claimant owns the input");
    assert!(
        store
            .claim_deleting_input(input_id.clone())
            .unwrap()
            .is_none(),
        "a second live claimant must not own the same input"
    );
    assert!(
        store.claim_deleting_inputs(None).unwrap().is_empty(),
        "recovery must not claim an input already owned by live execution"
    );
    store
        .fail_input_delete_claim(&live_input, "storage_unavailable")
        .unwrap();
    let recovered_input = store
        .claim_deleting_inputs(None)
        .unwrap()
        .pop()
        .expect("a settled failure hands the target to recovery");
    assert_ne!(recovered_input.claim_token, live_input.claim_token);
    assert_eq!(
        store
            .confirm_deleting_input_removed(&live_input)
            .unwrap_err(),
        CoreError::Conflict,
        "a stale claimant must not settle another claim's input"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn transient_settlement_failure_after_removal_is_retried_without_restart() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x48);

    // Result: physical removal happened, then the confirming transaction failed.
    let (res_id, pub_id, art_id) =
        seed_published_result(&root, &root_path, &store, auth.client_id.as_str());
    let accepted = store
        .begin_result_delete(
            auth.clone(),
            IdempotencyKey::parse("retry-res-1").unwrap(),
            res_id.clone(),
        )
        .unwrap();
    store.fail_next_storage_delete_settle().unwrap();
    // The claim owner retries the rejected confirmation without dropping its
    // claim, so one turn now converges after pressure clears.
    assert!(service.drain_recovery_turn().unwrap());
    assert!(!root_path.join("results/objects").join(&pub_id).exists());
    assert!(!root_path.join("results/objects").join(&art_id).exists());
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .published_output_bytes,
        0
    );
    let snap = store
        .show_storage_delete_operation(auth.clone(), accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");

    // Input: same transient settlement failure after its file was removed.
    let input_id = seed_captured_input(&root, &root_path, auth.client_id.as_str());
    let accepted = store
        .begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("retry-inp-1").unwrap(),
            input_id.as_str().to_owned(),
        )
        .unwrap();
    store.fail_next_storage_delete_settle().unwrap();
    assert!(service.drain_recovery_turn().unwrap());
    assert!(
        !root_path
            .join("inputs/data")
            .join(format!("{}.bin", input_id.as_str()))
            .exists()
    );
    assert_eq!(
        store
            .creator_storage_usage(auth.clone())
            .unwrap()
            .private_staging_bytes,
        0
    );
    let snap = store
        .show_storage_delete_operation(auth, accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
}

#[tokio::test]
async fn explicit_result_delete_leaves_unrelated_staging_entry_and_ignores_it() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x49);
    let (res_id, pub_id, art_id) =
        seed_published_result(&root, &root_path, &store, auth.client_id.as_str());
    // An uncommitted staging entry may share a candidate name with a committed
    // object. It is not the committed result's property and must not block it.
    let staging = root_path.join("results/staging").join(&pub_id);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("unrelated.txt"), b"keep me").unwrap();

    let accepted = store
        .begin_result_delete(
            auth.clone(),
            IdempotencyKey::parse("stage-res-1").unwrap(),
            res_id.clone(),
        )
        .unwrap();
    assert!(service.drain_recovery_turn().unwrap());
    assert!(!root_path.join("results/objects").join(&pub_id).exists());
    assert!(!root_path.join("results/objects").join(&art_id).exists());
    assert_eq!(
        std::fs::read(staging.join("unrelated.txt")).unwrap(),
        b"keep me"
    );
    let snap = store
        .show_storage_delete_operation(auth, accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
}

#[tokio::test]
async fn explicit_input_delete_leaves_unrelated_staging_entry_and_ignores_it() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x4a);
    let input_id = seed_captured_input(&root, &root_path, auth.client_id.as_str());
    let staging = root_path
        .join("inputs/staging")
        .join(format!("{}.part", input_id.as_str()));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("unrelated.txt"), b"keep me").unwrap();

    let accepted = store
        .begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("stage-inp-1").unwrap(),
            input_id.as_str().to_owned(),
        )
        .unwrap();
    assert!(service.drain_recovery_turn().unwrap());
    assert!(
        !root_path
            .join("inputs/data")
            .join(format!("{}.bin", input_id.as_str()))
            .exists()
    );
    assert_eq!(
        std::fs::read(staging.join("unrelated.txt")).unwrap(),
        b"keep me"
    );
    let snap = store
        .show_storage_delete_operation(auth, accepted.receipt.operation_id)
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
}
