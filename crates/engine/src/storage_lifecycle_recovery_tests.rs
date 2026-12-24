#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "Test-only module behind cfg(all(test, feature = \"test-support\")); direct SQLite \
              inspection plants or observes store state and unwrap is permitted in test setup"
)]

//! Deterministic recovery regressions for storage-deletion ownership,
//! failed-receipt preservation and bounded shutdown (test-support only).
//!
//! These tests drive the real `Store` actor queue and the real
//! `StorageLifecycleService` Phase-2 paths. The queue is saturated by parking
//! the actor thread and filling its bounded admission channel to capacity, so
//! callers observe the genuine `Busy` outcome rather than a simulated error.

use super::*;
use super::{RemovalKind, test_support::Hooks};
use crate::CorePolicy;
use crate::StartupError;
use crate::credentials::{GrantPolicy, ScopeBundle, VerifiedEnrollment};
use crate::store::reauthorization::VerifiedAuthorization;
use crate::support::Catalog;
use dissect3d_api::{
    Client, ClientId, ConnectionMaterial, DiscoveryRecord, EnrollmentId, IdempotencyKey, InputId,
    OperationId, OperationState, SecretToken, TokenDigest, decode_json,
};
use dissect3d_platform::{
    AuthorityLease, OwnedRoot, OwnerIdentity, RootPurpose, current_owner_identity,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const QUEUE_CAPACITY: usize = 64;
/// A planted symlink surfaces as the safe native-removal failure category.
#[cfg(unix)]
const FAULT_CODE: &str = "storage_unavailable";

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

fn seed_published_result_files(
    root: &OwnedRoot,
    root_path: &Path,
    store: &Store,
    client_id: &str,
) -> (String, PathBuf, PathBuf) {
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
    let pub_path = root_path.join("results/objects").join(&pub_id);
    let art_path = root_path.join("results/objects").join(&art_id);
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
    // `result_files` are removed in ascending object_name order; `art_...`
    // sorts before `pub_...`, so this is the first native removal.
    (res_id, art_path, pub_path)
}

fn seed_captured_input_files(
    root: &OwnedRoot,
    root_path: &Path,
    client_id: &str,
) -> (InputId, PathBuf) {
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
    let path = root_path
        .join("inputs/data")
        .join(format!("{}.bin", input_id.as_str()));
    root.write_atomic(
        &RelativePath::parse(format!("inputs/data/{}.bin", input_id.as_str())).unwrap(),
        &vec![b'i'; 512],
    )
    .unwrap();
    (input_id, path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Result,
    Input,
}

impl Kind {
    fn claim_kind(self) -> &'static str {
        match self {
            Self::Result => "result",
            Self::Input => "input",
        }
    }
}

#[derive(Clone, Copy)]
enum Owner {
    Live,
    Recovery,
}

fn claim_count(root_path: &Path, kind: Kind) -> i64 {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    db.query_row(
        "SELECT count(*) FROM storage_delete_claims WHERE target_kind=?1",
        [kind.claim_kind()],
        |row| row.get(0),
    )
    .unwrap()
}

#[cfg(unix)]
fn claim_token(root_path: &Path, kind: Kind) -> String {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    db.query_row(
        "SELECT claim_token FROM storage_delete_claims WHERE target_kind=?1",
        [kind.claim_kind()],
        |row| row.get(0),
    )
    .unwrap()
}

fn target_state(root_path: &Path, kind: Kind, target_id: &str) -> String {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    match kind {
        Kind::Result => db
            .query_row(
                "SELECT deletion_state FROM results WHERE result_id=?1",
                [target_id],
                |row| row.get(0),
            )
            .unwrap(),
        Kind::Input => db
            .query_row(
                "SELECT cleanup_state FROM captured_inputs WHERE input_id=?1",
                [target_id],
                |row| row.get(0),
            )
            .unwrap(),
    }
}

fn charge(store: &Store, auth: &AuthContext, kind: Kind) -> u64 {
    let usage = store.creator_storage_usage(auth.clone()).unwrap();
    match kind {
        Kind::Result => usage.published_output_bytes,
        Kind::Input => usage.private_staging_bytes,
    }
}

/// Read the same charge accounting through SQLite while the Store actor is
/// parked behind a full queue, so a saturated test can still observe whether
/// the charge was released.
fn raw_charge(root_path: &Path, client_id: &str, kind: Kind) -> i64 {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    match kind {
        Kind::Result => db
            .query_row(
                "SELECT coalesce(sum(f.byte_length),0) FROM result_files f
                 JOIN publication_allocations a USING(result_id)
                 JOIN jobs j USING(job_id)
                 WHERE j.client_id=?1 AND a.state IN ('published','deleting')",
                [client_id],
                |row| row.get(0),
            )
            .unwrap(),
        Kind::Input => db
            .query_row(
                "SELECT coalesce(sum(byte_length),0) FROM captured_inputs
                 WHERE client_id=?1 AND cleanup_state<>'deleted'
                   AND NOT EXISTS (
                       SELECT 1 FROM job_inputs WHERE job_inputs.input_id=captured_inputs.input_id
                   )",
                [client_id],
                |row| row.get(0),
            )
            .unwrap(),
    }
}

fn raw_operation(root_path: &Path, operation_id: &OperationId) -> (String, String, Option<String>) {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    db.query_row(
        "SELECT state, phase, error_code FROM core_operations WHERE operation_id=?1",
        [operation_id.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

enum Target {
    Result { id: String, paths: Vec<PathBuf> },
    Input { id: InputId, paths: Vec<PathBuf> },
}

impl Target {
    fn id(&self) -> String {
        match self {
            Self::Result { id, .. } => id.clone(),
            Self::Input { id, .. } => id.as_str().to_owned(),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Result { .. } => Kind::Result,
            Self::Input { .. } => Kind::Input,
        }
    }

    fn all_absent(&self) -> bool {
        match self {
            Self::Result { paths, .. } | Self::Input { paths, .. } => {
                paths.iter().all(|path| !path.exists())
            }
        }
    }
}

fn seed_target(
    root: &OwnedRoot,
    root_path: &Path,
    store: &Store,
    auth: &AuthContext,
    kind: Kind,
) -> Target {
    match kind {
        Kind::Result => {
            let (res_id, art_path, pub_path) =
                seed_published_result_files(root, root_path, store, auth.client_id.as_str());
            Target::Result {
                id: res_id,
                paths: vec![art_path, pub_path],
            }
        }
        Kind::Input => {
            let (input_id, path) =
                seed_captured_input_files(root, root_path, auth.client_id.as_str());
            Target::Input {
                id: input_id,
                paths: vec![path],
            }
        }
    }
}

fn begin_delete(store: &Store, auth: &AuthContext, target: &Target, key: &str) -> OperationId {
    let accepted = match target {
        Target::Result { id, .. } => store
            .begin_result_delete(
                auth.clone(),
                IdempotencyKey::parse(key).unwrap(),
                id.clone(),
            )
            .unwrap(),
        Target::Input { id, .. } => store
            .begin_input_delete(
                auth.clone(),
                IdempotencyKey::parse(key).unwrap(),
                id.as_str().to_owned(),
            )
            .unwrap(),
    };
    assert!(accepted.execute_phase2, "first delete must own Phase 2");
    accepted.receipt.operation_id
}

/// Assert the target is fenced (`410 data_deleted`) while still charged.
fn assert_fenced(store: &Store, auth: &AuthContext, target: &Target) {
    match target {
        Target::Result { id, .. } => assert_eq!(
            store
                .result_manifest_file(auth.clone(), id.clone())
                .unwrap_err(),
            CoreError::DataDeleted
        ),
        Target::Input { id, .. } => assert_eq!(
            store
                .pin_verified_inputs(auth.clone(), vec![id.clone()])
                .err(),
            Some(CoreError::DataDeleted)
        ),
    }
}

fn assert_terminal_at(
    root_path: &Path,
    store: &Store,
    auth: &AuthContext,
    target: &Target,
    operation_id: &OperationId,
) {
    let snap = store
        .show_storage_delete_operation(auth.clone(), operation_id.clone())
        .unwrap();
    assert_eq!(snap.state, OperationState::Succeeded);
    assert_eq!(snap.phase, "delete_committed");
    assert!(target.all_absent(), "committed files are gone");
    assert_eq!(charge(store, auth, target.kind()), 0, "charge released");
    assert_eq!(claim_count(root_path, target.kind()), 0);
    assert_eq!(
        target_state(root_path, target.kind(), &target.id()),
        "deleted"
    );
    assert_fenced(store, auth, target);
}

fn spawn_live_worker(
    service: &StorageLifecycleService,
    target: &Target,
) -> std::thread::JoinHandle<()> {
    let service = service.clone();
    let target = match target {
        Target::Result { id, .. } => Target::Result {
            id: id.clone(),
            paths: Vec::new(),
        },
        Target::Input { id, .. } => Target::Input {
            id: id.clone(),
            paths: Vec::new(),
        },
    };
    std::thread::spawn(move || match target {
        Target::Result { id, .. } => service.run_result_delete(id),
        Target::Input { id, .. } => service.run_input_delete(id),
    })
}

fn spawn_recovery_worker(service: &StorageLifecycleService) -> std::thread::JoinHandle<()> {
    let service = service.clone();
    std::thread::spawn(move || {
        let _ = service.drain_recovery_turn();
    })
}

fn removal_kind(kind: Kind) -> RemovalKind {
    match kind {
        Kind::Result => RemovalKind::Result,
        Kind::Input => RemovalKind::Input,
    }
}

fn arm_removal_barrier(
    hooks: &Hooks,
    kind: Kind,
) -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::SyncSender<()>,
) {
    hooks.pause_next_removal(Some(removal_kind(kind)))
}

/// Finding 1: while the Store queue is full across filesystem removal and
/// confirmation, the engine keeps its claim. Once pressure clears, the same
/// instance converges without a client retry or restart — for both deletion
/// kinds and both ownership paths.
#[test]
fn saturation_across_removal_and_confirmation_converges_for_both_kinds_and_owners() {
    for owner in [Owner::Live, Owner::Recovery] {
        for kind in [Kind::Result, Kind::Input] {
            run_saturation_across_removal(owner, kind);
        }
    }
}

fn run_saturation_across_removal(owner: Owner, kind: Kind) {
    let (_dir, root_path, owner_identity, store, root, service) = setup_service();
    let hooks = Arc::new(Hooks::default());
    test_support::register(&root_path, &hooks);
    let auth = enroll_client(&store, &owner_identity, 0x61);
    let target = seed_target(&root, &root_path, &store, &auth, kind);
    let operation_id = begin_delete(&store, &auth, &target, "sat-remove-1");

    let (entered, release) = arm_removal_barrier(&hooks, kind);
    let worker = match owner {
        Owner::Live => spawn_live_worker(&service, &target),
        Owner::Recovery => spawn_recovery_worker(&service),
    };
    assert!(
        entered.recv_timeout(Duration::from_secs(20)).is_ok(),
        "removal barrier reached"
    );
    assert_eq!(claim_count(&root_path, kind), 1, "one exclusive claim");
    assert!(!target.all_absent(), "files still present at barrier");
    assert_eq!(charge(&store, &auth, kind), 512);

    let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
    let _ = release.send(());
    // Wait until the native removal is done and the worker is retrying the
    // confirmation against the full queue while still holding its claim.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !target.all_absent() {
        assert!(Instant::now() < deadline, "removal did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        claim_count(&root_path, kind),
        1,
        "claim retained while confirmation is rejected"
    );
    assert_eq!(
        target_state(&root_path, kind, &target.id()),
        "deleting",
        "tombstone stays fenced while charge is held"
    );
    assert_eq!(
        raw_charge(&root_path, auth.client_id.as_str(), kind),
        512,
        "charge retained until confirmation commits"
    );
    let (state, phase, _) = raw_operation(&root_path, &operation_id);
    assert_eq!(state, "queued");
    assert_eq!(phase, "accepted");
    // A recovery turn under the same saturation must not claim or remove work.
    assert!(service.drain_recovery_turn().is_err());

    saturation.release();
    worker.join().expect("owner worker finishes");
    assert_terminal_at(&root_path, &store, &auth, &target, &operation_id);
    assert!(
        !service.drain_recovery_turn().unwrap(),
        "no work left after convergence"
    );
}

/// Finding 1: a worker whose claim acquisition is rejected by a full queue
/// keeps retrying; when pressure clears the same instance converges. A
/// recovery turn rejected by pressure claims nothing and converges on retry.
#[test]
fn saturation_at_claim_acquisition_converges_for_both_kinds_and_owners() {
    for kind in [Kind::Result, Kind::Input] {
        // Live claim acquisition under a full queue.
        {
            let (_dir, root_path, owner_identity, store, root, service) = setup_service();
            let auth = enroll_client(&store, &owner_identity, 0x62);
            let target = seed_target(&root, &root_path, &store, &auth, kind);
            let operation_id = begin_delete(&store, &auth, &target, "sat-claim-live");

            let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
            let worker = spawn_live_worker(&service, &target);
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(
                claim_count(&root_path, kind),
                0,
                "no claim while Store full"
            );
            assert!(!target.all_absent(), "files untouched while claim rejected");
            assert_eq!(raw_charge(&root_path, auth.client_id.as_str(), kind), 512);
            let (state, phase, _) = raw_operation(&root_path, &operation_id);
            assert_eq!(state, "queued");
            assert_eq!(phase, "accepted");
            saturation.release();
            worker
                .join()
                .expect("worker converges after pressure clears");
            assert_terminal_at(&root_path, &store, &auth, &target, &operation_id);
        }
        // Recovery claim acquisition under a full queue.
        {
            let (_dir, root_path, owner_identity, store, root, service) = setup_service();
            let auth = enroll_client(&store, &owner_identity, 0x63);
            let target = seed_target(&root, &root_path, &store, &auth, kind);
            let operation_id = begin_delete(&store, &auth, &target, "sat-claim-recovery");

            let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
            assert!(
                service.drain_recovery_turn().is_err(),
                "a rejected claim turn makes no progress"
            );
            assert_eq!(claim_count(&root_path, kind), 0);
            assert!(!target.all_absent());
            saturation.release();
            // The release wakes the actor, which drains the queued filler
            // commands first; retry the turn until the queue is available.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match service.drain_recovery_turn() {
                    Ok(progressed) => {
                        assert!(progressed);
                        break;
                    }
                    Err(CoreError::Busy) => {
                        assert!(Instant::now() < deadline, "queue did not drain");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(other) => panic!("unexpected recovery error: {other:?}"),
                }
            }
            assert_terminal_at(&root_path, &store, &auth, &target, &operation_id);
        }
    }
}

#[cfg(unix)]
fn plant_removal_fault(target: &Target, outside: &Path) -> PathBuf {
    use std::os::unix::fs::symlink;

    std::fs::write(outside, b"do not touch").unwrap();
    let path = match target {
        Target::Result { paths, .. } | Target::Input { paths, .. } => paths[0].clone(),
    };
    std::fs::remove_file(&path).unwrap();
    symlink(outside, &path).unwrap();
    path
}

#[cfg(unix)]
fn clear_removal_fault(path: &Path, outside: &Path) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::remove_file(path).unwrap();
    std::fs::write(path, vec![b'v'; 512]).unwrap();
    // `OwnedRoot::remove_durable` validates the private file mode; the
    // replacement file must be private just like a published artifact.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let _ = std::fs::remove_file(outside);
}

/// Finding 2: with exactly one free Store slot, the filesystem failure
/// transition must be one token-checked transaction. A split "fail then
/// release" would commit the failed receipt and strand the claim; the atomic
/// transition commits both, so later recovery can clean up while preserving
/// the terminal receipt and releasing the charge exactly once.
#[cfg(unix)]
#[test]
fn one_free_queue_slot_settles_failed_receipt_and_claim_atomically_for_both_kinds() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let hooks = Arc::new(Hooks::default());
        test_support::register(&root_path, &hooks);
        let auth = enroll_client(&store, &owner_identity, 0x64);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let outside = root_path.join("outside-race.txt");
        let fault_path = plant_removal_fault(&target, &outside);
        let operation_id = begin_delete(&store, &auth, &target, "race-1");

        let (entered, release) = arm_removal_barrier(&hooks, kind);
        let worker = spawn_live_worker(&service, &target);
        assert!(entered.recv_timeout(Duration::from_secs(20)).is_ok());
        assert_eq!(claim_count(&root_path, kind), 1);
        // Leave exactly one admission slot: the atomic failure transition fits
        // and is accepted before the actor resumes; a second release command
        // would be rejected by the full queue.
        let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY - 1);
        let _ = release.send(());
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(
            claim_count(&root_path, kind),
            1,
            "claim still owns the target before settlement is processed"
        );
        let (state, phase, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(
            (state.as_str(), phase.as_str()),
            ("queued", "accepted"),
            "failure transaction is queued, not committed, behind the paused actor"
        );
        assert_eq!(raw_charge(&root_path, auth.client_id.as_str(), kind), 512);
        assert!(outside.is_file(), "symlink target untouched");

        saturation.release();
        worker.join().expect("worker exits after atomic transition");
        let snap = store
            .show_storage_delete_operation(auth.clone(), operation_id.clone())
            .unwrap();
        assert_eq!(snap.state, OperationState::Failed);
        assert_eq!(snap.phase, "failed");
        assert_eq!(
            snap.error.as_deref(),
            Some(FAULT_CODE),
            "contract error is preserved"
        );
        assert_eq!(
            claim_count(&root_path, kind),
            0,
            "the same transaction cleared the claim"
        );
        assert_eq!(
            target_state(&root_path, kind, &target.id()),
            "deleting",
            "failed target stays fenced and charged"
        );
        assert_eq!(charge(&store, &auth, kind), 512);
        assert!(outside.is_file());

        // Clear the file fault only after the failure was durably acknowledged.
        clear_removal_fault(&fault_path, &outside);
        assert!(service.drain_recovery_turn().unwrap());
        assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
        // A second turn must not release the charge again or rewrite the receipt.
        assert!(!service.drain_recovery_turn().unwrap());
        assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
    }
}

/// Finding 2: a failed native removal settles `failed` with the claim
/// transition; later physical cleanup preserves that terminal receipt, marks
/// the tombstone deleted and releases the single charge once.
#[cfg(unix)]
#[test]
fn failed_receipt_survives_later_cleanup_for_both_kinds() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner_identity, 0x65);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let outside = root_path.join("outside-cleanup.txt");
        let fault_path = plant_removal_fault(&target, &outside);
        let operation_id = begin_delete(&store, &auth, &target, "fail-cleanup-1");

        assert!(
            !service.drain_recovery_turn().unwrap(),
            "failed removal does not mark the target deleted"
        );
        let snap = store
            .show_storage_delete_operation(auth.clone(), operation_id.clone())
            .unwrap();
        assert_eq!(snap.state, OperationState::Failed);
        assert_eq!(snap.phase, "failed");
        assert_eq!(snap.error.as_deref(), Some(FAULT_CODE));
        assert_eq!(claim_count(&root_path, kind), 0);
        assert_eq!(target_state(&root_path, kind, &target.id()), "deleting");
        assert_eq!(charge(&store, &auth, kind), 512);
        assert!(outside.is_file());

        // Later cleanup runs only after the fault is gone.
        clear_removal_fault(&fault_path, &outside);
        assert!(service.drain_recovery_turn().unwrap());
        assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
        assert!(
            !service.drain_recovery_turn().unwrap(),
            "no second cleanup after the target is deleted"
        );
        assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
    }
}

/// A full Store queue rejects the initial failed-settlement attempt without
/// dropping the original claim. Restoring Store access while the file fault
/// stays active lets a recovery turn observe the target, claim nothing and
/// attempt no second removal; only then does the original token-bound failure
/// transaction commit and preserve its receipt through later cleanup.
#[cfg(unix)]
#[test]
fn full_queue_rejects_failed_settlement_and_recovery_turn_waits_for_original_transaction_for_both_kinds_and_owners()
 {
    for owner in [Owner::Live, Owner::Recovery] {
        for kind in [Kind::Result, Kind::Input] {
            let (_dir, root_path, owner_identity, store, root, service) = setup_service();
            let hooks = Arc::new(Hooks::default());
            test_support::register(&root_path, &hooks);
            let auth = enroll_client(&store, &owner_identity, 0x67);
            let target = seed_target(&root, &root_path, &store, &auth, kind);
            let outside = root_path.join("outside-full-queue.txt");
            let fault_path = plant_removal_fault(&target, &outside);
            let operation_id = begin_delete(&store, &auth, &target, "full-queue-failure");
            let (entered, release) = arm_removal_barrier(&hooks, kind);
            let worker = match owner {
                Owner::Live => spawn_live_worker(&service, &target),
                Owner::Recovery => spawn_recovery_worker(&service),
            };
            assert!(entered.recv_timeout(Duration::from_secs(20)).is_ok());
            assert_eq!(claim_count(&root_path, kind), 1);
            assert_eq!(hooks.removal_attempts(removal_kind(kind)), 1);
            let token_before = claim_token(&root_path, kind);

            let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
            let _ = release.send(());
            let deadline = Instant::now() + Duration::from_secs(5);
            while hooks.settlement_attempts(removal_kind(kind)) == 0 {
                assert!(
                    Instant::now() < deadline,
                    "failure settlement attempt was not attempted"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(claim_count(&root_path, kind), 1);
            assert_eq!(target_state(&root_path, kind, &target.id()), "deleting");
            assert_eq!(raw_charge(&root_path, auth.client_id.as_str(), kind), 512);
            let (state, phase, _) = raw_operation(&root_path, &operation_id);
            assert_eq!(
                (state.as_str(), phase.as_str()),
                ("queued", "accepted"),
                "the rejected failure transaction changed nothing"
            );
            assert!(outside.is_file());

            // Hold the next attempt before it can send its Store transaction,
            // then restore Store access while the original claim still stands.
            let (settle_entered, settle_release) =
                hooks.pause_next_failure_settlement(Some(removal_kind(kind)));
            assert!(settle_entered.recv_timeout(Duration::from_secs(20)).is_ok());
            saturation.release();
            let deadline = Instant::now() + Duration::from_secs(5);
            let progressed = loop {
                match service.drain_recovery_turn() {
                    Ok(progressed) => break progressed,
                    Err(CoreError::Busy) => {
                        assert!(Instant::now() < deadline, "Store queue did not drain");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(other) => panic!("unexpected recovery error: {other:?}"),
                }
            };
            assert!(
                !progressed,
                "a recovery turn claims nothing while the original token owns the target"
            );
            assert_eq!(claim_count(&root_path, kind), 1);
            assert_eq!(claim_token(&root_path, kind), token_before);
            assert_eq!(
                hooks.removal_attempts(removal_kind(kind)),
                1,
                "no second native removal attempt before failure settlement"
            );
            assert_eq!(target_state(&root_path, kind, &target.id()), "deleting");
            assert_eq!(raw_charge(&root_path, auth.client_id.as_str(), kind), 512);
            let (state, phase, _) = raw_operation(&root_path, &operation_id);
            assert_eq!(
                (state.as_str(), phase.as_str()),
                ("queued", "accepted"),
                "the original failure transaction is still uncommitted"
            );
            assert!(outside.is_file());

            let _ = settle_release.send(());
            worker.join().expect("the original owner settles failed");
            let snap = store
                .show_storage_delete_operation(auth.clone(), operation_id.clone())
                .unwrap();
            assert_eq!(snap.state, OperationState::Failed);
            assert_eq!(snap.phase, "failed");
            assert_eq!(snap.error.as_deref(), Some(FAULT_CODE));
            assert_eq!(
                claim_count(&root_path, kind),
                0,
                "the same failure transaction cleared the claim"
            );
            assert_eq!(target_state(&root_path, kind, &target.id()), "deleting");
            assert_eq!(charge(&store, &auth, kind), 512);
            assert!(outside.is_file());

            // Release the file fault only after the failed receipt was acknowledged.
            clear_removal_fault(&fault_path, &outside);
            assert!(service.drain_recovery_turn().unwrap());
            assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
            assert!(!service.drain_recovery_turn().unwrap());
            assert_terminal_failed_preserved(&root_path, &store, &auth, &target, &operation_id);
        }
    }
}

#[cfg(unix)]
fn assert_terminal_failed_preserved(
    root_path: &Path,
    store: &Store,
    auth: &AuthContext,
    target: &Target,
    operation_id: &OperationId,
) {
    let snap = store
        .show_storage_delete_operation(auth.clone(), operation_id.clone())
        .unwrap();
    assert_eq!(
        snap.state,
        OperationState::Failed,
        "terminal receipt preserved"
    );
    assert_eq!(snap.phase, "failed");
    assert_eq!(snap.error.as_deref(), Some(FAULT_CODE));
    assert!(target.all_absent(), "cleanup removed committed files");
    assert_eq!(
        charge(store, auth, target.kind()),
        0,
        "charge released once"
    );
    assert_eq!(claim_count(root_path, target.kind()), 0);
    assert_eq!(
        target_state(root_path, target.kind(), &target.id()),
        "deleted",
        "later cleanup reaches the deleted tombstone"
    );
    assert_fenced(store, auth, target);
}

/// A stale claim token is refused for confirmation and failure settlement.
/// It can never settle another owner's work or release its charge.
#[test]
fn stale_claim_tokens_are_refused_for_confirm_and_failure() {
    let (_dir, root_path, owner_identity, store, root, _service) = setup_service();
    let auth = enroll_client(&store, &owner_identity, 0x66);
    let result = seed_target(&root, &root_path, &store, &auth, Kind::Result);
    let input = seed_target(&root, &root_path, &store, &auth, Kind::Input);
    let result_op = begin_delete(&store, &auth, &result, "stale-res");
    let input_op = begin_delete(&store, &auth, &input, "stale-inp");
    let Target::Result { id: result_id, .. } = &result else {
        unreachable!()
    };
    let Target::Input { id: input_id, .. } = &input else {
        unreachable!()
    };

    let result_claim = store
        .claim_deleting_result(result_id.clone())
        .unwrap()
        .expect("result claim");
    let mut stale_result = result_claim.clone();
    stale_result.claim_token = "cld_forged_result".to_owned();
    assert_eq!(
        store
            .confirm_deleting_result_removed(&stale_result)
            .unwrap_err(),
        CoreError::Conflict
    );
    assert_eq!(
        store
            .fail_result_delete_claim(&stale_result, "storage_unavailable")
            .unwrap_err(),
        CoreError::Conflict
    );
    assert_eq!(claim_count(&root_path, Kind::Result), 1, "claim unchanged");
    let snap = store
        .show_storage_delete_operation(auth.clone(), result_op.clone())
        .unwrap();
    assert_eq!(snap.state, OperationState::Queued);
    assert_eq!(charge(&store, &auth, Kind::Result), 512);

    let input_claim = store
        .claim_deleting_input(input_id.clone())
        .unwrap()
        .expect("input claim");
    let mut stale_input = input_claim.clone();
    stale_input.claim_token = "cld_forged_input".to_owned();
    assert_eq!(
        store
            .confirm_deleting_input_removed(&stale_input)
            .unwrap_err(),
        CoreError::Conflict
    );
    assert_eq!(
        store
            .fail_input_delete_claim(&stale_input, "storage_unavailable")
            .unwrap_err(),
        CoreError::Conflict
    );
    assert_eq!(claim_count(&root_path, Kind::Input), 1, "claim unchanged");
    let snap = store
        .show_storage_delete_operation(auth.clone(), input_op.clone())
        .unwrap();
    assert_eq!(snap.state, OperationState::Queued);
    assert_eq!(charge(&store, &auth, Kind::Input), 512);

    // Physical removal has to happen before the real owner confirms.
    remove_result_objects(&root, &result_claim.objects).unwrap();
    remove_input_object(&root, input_id).unwrap();
    // The real owner can still confirm both transitions.
    store
        .confirm_deleting_result_removed(&result_claim)
        .unwrap();
    store.confirm_deleting_input_removed(&input_claim).unwrap();
    assert_terminal_at(&root_path, &store, &auth, &result, &result_op);
    assert_terminal_at(&root_path, &store, &auth, &input, &input_op);
}

/// Finding 3: once shutdown starts, the service gate stops new recovery
/// claims, the Store refuses recovery batch claims and new delete intents,
/// while a live owner of already-accepted work may still take its single
/// claim until the deadline. Both targets remain fenced and charged for
/// restart reconciliation.
#[test]
fn shutdown_stops_admitting_new_recovery_claims_and_keeps_targets_for_restart() {
    let (_dir, root_path, owner_identity, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner_identity, 0x74);
    let result = seed_target(&root, &root_path, &store, &auth, Kind::Result);
    let input = seed_target(&root, &root_path, &store, &auth, Kind::Input);
    let _result_op = begin_delete(&store, &auth, &result, "stop-res");
    let _input_op = begin_delete(&store, &auth, &input, "stop-inp");

    // Service-level gate: recovery claims nothing after shutdown starts.
    service.begin_shutdown(Instant::now() + Duration::from_secs(5));
    assert!(
        !service.drain_recovery_turn().unwrap(),
        "no recovery claim is admitted after shutdown starts"
    );
    assert_eq!(claim_count(&root_path, Kind::Result), 0);
    assert_eq!(claim_count(&root_path, Kind::Input), 0);

    // Store-level hard stop: shutdown acceptance closes claim admission even
    // before the HTTP coordinator has observed the deadline.
    let instance = store.identity().unwrap().instance_id;
    store.signal_shutdown(instance, 5_000).unwrap();
    // Recovery batch claims are refused as soon as shutdown starts.
    assert!(store.claim_deleting_results(None).unwrap().is_empty());
    assert!(store.claim_deleting_inputs(None).unwrap().is_empty());
    // A live owner of already-accepted work may still take its single-target
    // claim during the drain, until the shared deadline.
    let _live_result = store
        .claim_deleting_result(result.id())
        .unwrap()
        .expect("the live result owner drains accepted work during shutdown");
    let Target::Input { id: input_id, .. } = &input else {
        unreachable!()
    };
    let _live_input = store
        .claim_deleting_input(input_id.clone())
        .unwrap()
        .expect("the live input owner drains accepted work during shutdown");
    assert!(matches!(
        store.begin_result_delete(
            auth.clone(),
            IdempotencyKey::parse("stop-res-new").unwrap(),
            result.id(),
        ),
        Err(StorageDeleteError::Busy)
    ));
    assert!(matches!(
        store.begin_input_delete(
            auth.clone(),
            IdempotencyKey::parse("stop-inp-new").unwrap(),
            input_id.as_str().to_owned(),
        ),
        Err(StorageDeleteError::Busy)
    ));

    assert!(!result.all_absent());
    assert!(!input.all_absent());
    assert_eq!(
        target_state(&root_path, Kind::Result, &result.id()),
        "deleting"
    );
    assert_eq!(
        target_state(&root_path, Kind::Input, &input.id()),
        "deleting"
    );
    assert_eq!(
        raw_charge(&root_path, auth.client_id.as_str(), Kind::Result),
        512
    );
    assert_eq!(
        raw_charge(&root_path, auth.client_id.as_str(), Kind::Input),
        512
    );
    // A later restart clears the unsettled intents; the targets are still
    // durable `deleting` tombstones ready for recovery.
    assert!(!service.drain_recovery_turn().unwrap());
}

// ---------------------------------------------------------------------------
// Bounded shutdown: real startup/shutdown path, authority lease and restart.
// ---------------------------------------------------------------------------

struct EngineEnv {
    _dir: tempfile::TempDir,
    root_path: PathBuf,
    auth: AuthContext,
    client_id: ClientId,
    secret: Vec<u8>,
    hooks: Arc<Hooks>,
}

fn prepare_engine(byte: u8) -> (EngineEnv, Store) {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    let owner = current_owner_identity().unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let id = store.identity().unwrap();
    let client_id = ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap();
    let secret = vec![byte; 32];
    // The client sends the raw secret; the engine persists SHA-256(secret).
    use sha2::{Digest, Sha256};
    let digest = TokenDigest::new(Sha256::digest(&secret).into());
    let enrollment_id = EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap();
    store
        .enroll(VerifiedEnrollment {
            owner: owner.clone(),
            installation_id: id.installation_id.clone(),
            instance_id: id.instance_id.clone(),
            client_id: client_id.clone(),
            enrollment_id,
            token_digest: digest.clone(),
            grant_policy: GrantPolicy::CoreV1,
        })
        .unwrap();
    store
        .authorize_scopes(
            VerifiedAuthorization {
                owner,
                installation_id: id.installation_id,
                instance_id: id.instance_id,
                client_id: client_id.clone(),
                token_digest: digest.clone(),
                authorization_id: "aut_0123456789abcdef0123456789abcdef".to_owned(),
            },
            &[ScopeBundle::StorageDelete],
        )
        .unwrap();
    let auth = store.authenticate(client_id.clone(), digest).unwrap();
    let hooks = Arc::new(Hooks::default());
    test_support::register(&root_path, &hooks);
    (
        EngineEnv {
            _dir: dir,
            root_path,
            auth,
            client_id,
            secret,
            hooks,
        },
        store,
    )
}

fn read_discovery(root_path: &Path) -> DiscoveryRecord {
    let bytes = std::fs::read(root_path.join("run/endpoint.json")).unwrap();
    decode_json::<DiscoveryRecord>(&bytes).unwrap()
}

fn make_client(root_path: &Path, client_id: &ClientId, secret: &[u8]) -> Client {
    let discovery = read_discovery(root_path);
    let pin = discovery.trust_anchor_sha256.clone().try_into().unwrap();
    let material = ConnectionMaterial::new(
        discovery.base_url.clone(),
        discovery.installation_id.clone(),
        discovery.instance_id.clone(),
        client_id.clone(),
        discovery.trust_anchor_der.clone(),
        pin,
        SecretToken::new(secret.to_vec()).unwrap(),
    );
    Client::new(material, Default::default()).unwrap()
}

async fn wait_ready(root_path: &Path, task: &tokio::task::JoinHandle<Result<(), StartupError>>) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if root_path.join("run/endpoint.json").is_file() {
            return;
        }
        assert!(!task.is_finished(), "engine exited before readiness");
        assert!(Instant::now() < deadline, "engine readiness deadline");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn start_engine(env: &EngineEnv) -> tokio::task::JoinHandle<Result<(), StartupError>> {
    let owned = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let data_root = env.root_path.clone();
    let task = tokio::spawn(async move {
        crate::startup::run_engine_with_lease(
            &data_root,
            owned,
            lease,
            Arc::new(Catalog::empty()),
            None,
        )
        .await
    });
    wait_ready(&env.root_path, &task).await;
    task
}

fn lease_is_free(root_path: &Path) -> bool {
    let owned = OwnedRoot::open(root_path, RootPurpose::EngineData).unwrap();
    AuthorityLease::acquire(&owned).is_ok()
}

fn raw_session_termination(root_path: &Path, instance_id: &str) -> String {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    db.query_row(
        "SELECT termination FROM service_sessions WHERE instance_id=?1",
        [instance_id],
        |row| row.get(0),
    )
    .unwrap()
}

async fn wait_for_operation(root_path: &Path, operation_id: &OperationId, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (state, _, _) = raw_operation(root_path, operation_id);
        if state == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "operation did not reach {expected} (last {state})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Finding 3 (live ownership): a stalled native removal during shutdown keeps
/// the authority lease until quiescence, withholds clean completion past the
/// shared deadline, exits uncleanly, and restart reconciles under the new
/// lease without resurrecting the deleted result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_live_removal_past_deadline_keeps_lease_and_exits_unclean() {
    let (env, store) = prepare_engine(0x71);
    let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let target = seed_target(&root, &env.root_path, &store, &env.auth, Kind::Result);
    drop(root);
    drop(store);

    let (entered, release) = arm_removal_barrier(&env.hooks, Kind::Result);
    let task = start_engine(&env).await;
    let old_instance = read_discovery(&env.root_path).instance_id;
    let client = make_client(&env.root_path, &env.client_id, &env.secret);

    let receipt = client
        .delete_result(
            target.id(),
            IdempotencyKey::parse("live-shutdown-del-1").unwrap(),
        )
        .await
        .unwrap();
    let operation_id = receipt.operation_id;
    assert_eq!(receipt.state, OperationState::Queued);
    assert!(
        entered.recv_timeout(Duration::from_secs(20)).is_ok(),
        "native removal barrier reached"
    );
    assert_eq!(claim_count(&env.root_path, Kind::Result), 1);
    assert!(!target.all_absent(), "native removal is stalled");
    assert_eq!(
        raw_charge(&env.root_path, env.auth.client_id.as_str(), Kind::Result),
        512
    );

    let shutdown = client
        .shutdown(IdempotencyKey::parse("live-shutdown-op").unwrap())
        .await
        .unwrap();
    let shutdown_id = shutdown.operation_id;
    // Hold the barrier past the 5,000 ms shared deadline.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !task.is_finished(),
        "engine keeps authority while a writer is active"
    );
    assert!(
        !lease_is_free(&env.root_path),
        "lease retained while stalled"
    );
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "active"
    );
    let (state, _, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_ne!(state, "succeeded", "no clean commit before quiescence");
    tokio::time::sleep(Duration::from_millis(5_000)).await;
    assert!(
        !task.is_finished(),
        "a deadline-bound exit must not release authority while work runs"
    );
    assert!(
        !lease_is_free(&env.root_path),
        "lease retained past the deadline while the writer is active"
    );
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "active",
        "session must not become clean"
    );
    let (state, _, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_ne!(state, "succeeded");

    let _ = release.send(());
    let result = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("engine exits after quiescence")
        .expect("engine task does not panic");
    assert!(
        matches!(result, Err(StartupError::ShutdownDeadline)),
        "deadline expiry withholds clean completion: {result:?}"
    );
    assert!(
        lease_is_free(&env.root_path),
        "lease released only after quiescence"
    );
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "active",
        "no late clean commit after the deadline"
    );
    let (state, _, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_ne!(state, "succeeded", "shutdown receipt stays unfinished");
    // The stalled live deletion completed after release, but the session was
    // already past the shared deadline: the restart below records it unclean.
    assert_eq!(
        (
            raw_operation(&env.root_path, &operation_id).0,
            raw_operation(&env.root_path, &operation_id).1
        ),
        ("succeeded".to_owned(), "delete_committed".to_owned()),
        "the accepted deletion still settles once the native writer is done"
    );
    assert_eq!(
        target_state(&env.root_path, Kind::Result, &target.id()),
        "deleted"
    );
    assert_eq!(
        raw_charge(&env.root_path, env.auth.client_id.as_str(), Kind::Result),
        0
    );
    assert_eq!(claim_count(&env.root_path, Kind::Result), 0);

    // Restart under a fresh lease: session is unclean, unfinished shutdown is
    // interrupted, terminal delete receipt is preserved.
    let owned = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let reopened = Store::open(owned, lease, &CorePolicy::default()).unwrap();
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "unclean"
    );
    let (state, phase, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("interrupted", "interrupted")
    );
    let (state, phase, _) = raw_operation(&env.root_path, &operation_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("succeeded", "delete_committed"),
        "terminal delete receipt survives restart reconciliation"
    );
    let service = StorageLifecycleService::new(
        Arc::new(reopened),
        Arc::new(OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap()),
    );
    assert!(!service.drain_recovery_turn().unwrap());
}

/// Finding 3 (recovery ownership): a stalled recovery removal shares the same
/// bounded shutdown path; the lease is retained, clean completion is withheld,
/// and no new recovery work is admitted after shutdown starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_recovery_removal_past_deadline_keeps_lease_and_withholds_clean_commit() {
    let (env, store) = prepare_engine(0x72);
    let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let target = seed_target(&root, &env.root_path, &store, &env.auth, Kind::Result);
    let accepted = store
        .begin_result_delete(
            env.auth.clone(),
            IdempotencyKey::parse("recovery-shutdown-del-1").unwrap(),
            target.id(),
        )
        .unwrap();
    let operation_id = accepted.receipt.operation_id;
    drop(root);
    drop(store);

    let (entered, release) = arm_removal_barrier(&env.hooks, Kind::Result);
    let task = start_engine(&env).await;
    let old_instance = read_discovery(&env.root_path).instance_id;
    let client = make_client(&env.root_path, &env.client_id, &env.secret);
    assert!(
        entered.recv_timeout(Duration::from_secs(20)).is_ok(),
        "recovery removal barrier reached"
    );
    assert_eq!(claim_count(&env.root_path, Kind::Result), 1);
    assert_eq!(
        raw_charge(&env.root_path, env.auth.client_id.as_str(), Kind::Result),
        512
    );
    // The operation was accepted by the prior instance; reopening under the
    // fresh lease reconciled it to interrupted while recovery still owns the
    // durable `deleting` target through its claim.
    let (state, phase, _) = raw_operation(&env.root_path, &operation_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("interrupted", "interrupted")
    );

    let shutdown = client
        .shutdown(IdempotencyKey::parse("recovery-shutdown-op").unwrap())
        .await
        .unwrap();
    let shutdown_id = shutdown.operation_id;
    tokio::time::sleep(Duration::from_millis(5_800)).await;
    assert!(
        !task.is_finished(),
        "engine keeps authority while recovery removal is stalled"
    );
    assert!(
        !lease_is_free(&env.root_path),
        "lease retained past the deadline while recovery writes"
    );
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "active"
    );
    let (state, _, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_ne!(state, "succeeded", "no clean commit before quiescence");

    let _ = release.send(());
    let result = tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("engine exits after quiescence")
        .expect("engine task does not panic");
    assert!(
        matches!(result, Err(StartupError::ShutdownDeadline)),
        "deadline expiry withholds clean completion: {result:?}"
    );
    assert!(lease_is_free(&env.root_path));
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "active",
        "no late clean commit"
    );
    assert_eq!(
        target_state(&env.root_path, Kind::Result, &target.id()),
        "deleted"
    );
    assert_eq!(
        raw_charge(&env.root_path, env.auth.client_id.as_str(), Kind::Result),
        0
    );
    assert_eq!(claim_count(&env.root_path, Kind::Result), 0);
    let (state, phase, _) = raw_operation(&env.root_path, &operation_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("interrupted", "interrupted"),
        "later cleanup preserves the interrupted receipt"
    );

    let owned = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let reopened = Store::open(owned, lease, &CorePolicy::default()).unwrap();
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "unclean"
    );
    let (state, phase, _) = raw_operation(&env.root_path, &shutdown_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("interrupted", "interrupted")
    );
    let service = StorageLifecycleService::new(
        Arc::new(reopened),
        Arc::new(OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap()),
    );
    assert!(!service.drain_recovery_turn().unwrap());
}

/// Clean control: without a stalled writer, the same shutdown path drains
/// within the shared budget and commits a clean session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_shutdown_control_settles_within_budget() {
    let (env, store) = prepare_engine(0x73);
    let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let target = seed_target(&root, &env.root_path, &store, &env.auth, Kind::Result);
    drop(root);
    drop(store);

    let task = start_engine(&env).await;
    let old_instance = read_discovery(&env.root_path).instance_id;
    let client = make_client(&env.root_path, &env.client_id, &env.secret);
    let receipt = client
        .delete_result(
            target.id(),
            IdempotencyKey::parse("clean-control-del-1").unwrap(),
        )
        .await
        .unwrap();
    wait_for_operation(&env.root_path, &receipt.operation_id, "succeeded").await;
    let shutdown = client
        .shutdown(IdempotencyKey::parse("clean-control-op").unwrap())
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("clean shutdown within budget")
        .expect("engine task does not panic");
    assert!(result.is_ok(), "clean control: {result:?}");
    assert_eq!(
        raw_session_termination(&env.root_path, old_instance.as_str()),
        "clean"
    );
    let (state, phase, _) = raw_operation(&env.root_path, &shutdown.operation_id);
    assert_eq!(
        (state.as_str(), phase.as_str()),
        ("succeeded", "shutdown_committed")
    );
}

/// Finding 3 follow-up: an already-accepted live deletion must still drain
/// through its single-target claim while shutdown is in progress, within the
/// shared deadline, rather than becoming an unsettled operation.
#[test]
fn live_owner_claims_and_settles_accepted_delete_during_shutdown() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner_identity, 0x75);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let operation_id = begin_delete(&store, &auth, &target, "shutdown-drain-1");
        let instance = store.identity().unwrap().instance_id;
        // Shutdown accepted: new delete admission and recovery claims are
        // closed, but accepted live work still drains for its owner.
        let deadline = store.signal_shutdown(instance, 5_000).unwrap();
        service.begin_shutdown(deadline);
        let worker = spawn_live_worker(&service, &target);
        worker
            .join()
            .expect("the live owner drains the accepted deletion during shutdown");
        assert_terminal_at(&root_path, &store, &auth, &target, &operation_id);
        assert_eq!(claim_count(&root_path, kind), 0);
    }
}

/// Finding 3 follow-up: if the Store stays saturated through the deadline so
/// the accepted live deletion never acquires its claim, clean completion is
/// withheld; restart marks the operation interrupted and recovery drains the
/// target once, releasing the charge once.
#[test]
fn saturated_claim_acquisition_during_shutdown_withholds_clean_completion_and_recovers_on_restart()
{
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner_identity, 0x76);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let operation_id = begin_delete(&store, &auth, &target, "shutdown-saturated-1");
        let instance = store.identity().unwrap().instance_id;
        let deadline = store.signal_shutdown(instance.clone(), 400).unwrap();
        service.begin_shutdown(deadline);
        let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
        let worker = spawn_live_worker(&service, &target);
        // Hold the queue full past the shared deadline: the accepted live
        // deletion cannot claim in budget and stops at expiry.
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(claim_count(&root_path, kind), 0);
        assert!(!target.all_absent(), "no native removal was started");
        let (state, _, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(state, "queued", "the accepted intent is still unsettled");
        saturation.release();
        worker
            .join()
            .expect("the worker stops at the shared shutdown deadline");
        // The Store must not publish a clean commit while an accepted
        // deletion is unsettled; a deadline miss is also refused.
        assert_eq!(
            store.complete_shutdown(instance.clone()),
            Err(CoreError::Busy)
        );
        assert_eq!(
            raw_session_termination(&root_path, instance.as_str()),
            "active"
        );
        assert!(
            !service.drain_recovery_turn().unwrap(),
            "no new recovery claim after shutdown starts"
        );

        // Restart under the exclusive lease: the unfinished operation becomes
        // interrupted, claims are cleared, and recovery drains the target.
        drop(service);
        drop(root);
        drop(store);
        let owned = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
        let lease = AuthorityLease::acquire(&owned).unwrap();
        let reopened = Store::open(owned, lease, &CorePolicy::default()).unwrap();
        assert_eq!(
            raw_session_termination(&root_path, instance.as_str()),
            "unclean"
        );
        let (state, phase, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(
            (state.as_str(), phase.as_str()),
            ("interrupted", "interrupted")
        );
        assert_eq!(claim_count(&root_path, kind), 0);
        let service = StorageLifecycleService::new(
            Arc::new(reopened),
            Arc::new(OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap()),
        );
        assert!(service.drain_recovery_turn().unwrap());
        assert_eq!(
            target_state(&root_path, kind, &target.id()),
            "deleted",
            "restart recovery finishes the tombstone"
        );
        assert_eq!(
            raw_charge(&root_path, auth.client_id.as_str(), kind),
            0,
            "charge released once"
        );
        assert_eq!(claim_count(&root_path, kind), 0);
        let (state, phase, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(
            (state.as_str(), phase.as_str()),
            ("interrupted", "interrupted"),
            "later cleanup preserves the interrupted receipt"
        );
    }
}

/// Finding 3 follow-up: restart after a durable claim was held retires the
/// claim only under the new exclusive lease, preserves the interrupted
/// receipt, and drains the target for both deletion kinds.
#[test]
fn restart_clears_a_held_claim_and_preserves_the_interrupted_receipt_for_both_kinds() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner_identity, 0x77);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let operation_id = begin_delete(&store, &auth, &target, "restart-held-1");
        match kind {
            Kind::Result => {
                let claim = store
                    .claim_deleting_result(target.id())
                    .unwrap()
                    .expect("held result claim");
                assert_eq!(claim_count(&root_path, Kind::Result), 1);
                drop(claim);
            }
            Kind::Input => {
                let Target::Input { id, .. } = &target else {
                    unreachable!()
                };
                let claim = store
                    .claim_deleting_input(id.clone())
                    .unwrap()
                    .expect("held input claim");
                assert_eq!(claim_count(&root_path, Kind::Input), 1);
                drop(claim);
            }
        }
        // Simulate process loss with the claim still durable.
        drop(service);
        drop(root);
        drop(store);

        let owned = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
        let lease = AuthorityLease::acquire(&owned).unwrap();
        let reopened = Store::open(owned, lease, &CorePolicy::default()).unwrap();
        assert_eq!(
            claim_count(&root_path, kind),
            0,
            "startup reconciliation retires the stale claim under the lease"
        );
        let (state, phase, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(
            (state.as_str(), phase.as_str()),
            ("interrupted", "interrupted")
        );
        let service = StorageLifecycleService::new(
            Arc::new(reopened),
            Arc::new(OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap()),
        );
        assert!(service.drain_recovery_turn().unwrap());
        assert_eq!(
            target_state(&root_path, kind, &target.id()),
            "deleted",
            "recovery completes what the held claim owned"
        );
        assert_eq!(claim_count(&root_path, kind), 0);
        assert_eq!(raw_charge(&root_path, auth.client_id.as_str(), kind), 0);
        let (state, phase, _) = raw_operation(&root_path, &operation_id);
        assert_eq!(
            (state.as_str(), phase.as_str()),
            ("interrupted", "interrupted"),
            "the terminal receipt is preserved by later cleanup"
        );
    }
}

/// Finding 3 positive branch: pressure that clears before the shared deadline
/// lets the live owner of an already-accepted deletion claim, remove and
/// settle in budget, after which the clean commit succeeds.
#[test]
fn saturation_released_before_deadline_lets_live_owner_settle_within_shutdown_budget() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner_identity, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner_identity, 0x78);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let operation_id = begin_delete(&store, &auth, &target, "shutdown-drain-pressure");
        let instance = store.identity().unwrap().instance_id;
        let deadline = store.signal_shutdown(instance.clone(), 5_000).unwrap();
        service.begin_shutdown(deadline);

        let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
        let worker = spawn_live_worker(&service, &target);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            claim_count(&root_path, kind),
            0,
            "claim is blocked while full"
        );
        assert!(!target.all_absent(), "no native removal before the claim");

        // Pressure clears well before the shared deadline: the same live
        // owner retries, claims, removes and settles, and the clean commit is
        // then allowed.
        saturation.release();
        worker
            .join()
            .expect("the live owner settles after pressure clears");
        assert_terminal_at(&root_path, &store, &auth, &target, &operation_id);
        assert!(
            store.complete_shutdown(instance.clone()).is_ok(),
            "all accepted deletions settled within the shutdown budget"
        );
        assert_eq!(
            raw_session_termination(&root_path, instance.as_str()),
            "clean"
        );
    }
}

/// Finding 3 gate: once the shared deadline has passed, a single-target live
/// claim is refused for both deletion kinds (no new native work after expiry).
#[test]
fn expired_shutdown_refuses_live_claim_for_both_kinds() {
    let (_dir, root_path, owner_identity, store, root, _service) = setup_service();
    let auth = enroll_client(&store, &owner_identity, 0x79);
    let result = seed_target(&root, &root_path, &store, &auth, Kind::Result);
    let input = seed_target(&root, &root_path, &store, &auth, Kind::Input);
    let _result_op = begin_delete(&store, &auth, &result, "expired-res");
    let _input_op = begin_delete(&store, &auth, &input, "expired-inp");
    let instance = store.identity().unwrap().instance_id;
    let deadline = store.signal_shutdown(instance, 120).unwrap();
    while Instant::now() < deadline + Duration::from_millis(20) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        store.claim_deleting_result(result.id()).unwrap().is_none(),
        "no live result claim after the deadline"
    );
    let Target::Input { id: input_id, .. } = &input else {
        unreachable!()
    };
    assert!(
        store
            .claim_deleting_input(input_id.clone())
            .unwrap()
            .is_none(),
        "no live input claim after the deadline"
    );
    assert!(store.claim_deleting_results(None).unwrap().is_empty());
    assert!(store.claim_deleting_inputs(None).unwrap().is_empty());
    assert_eq!(claim_count(&root_path, Kind::Result), 0);
    assert_eq!(claim_count(&root_path, Kind::Input), 0);
}

#[path = "storage_lifecycle_disconnect_tests.rs"]
mod disconnect_tests;

#[path = "storage_lifecycle_resilience_tests.rs"]
mod resilience_tests;

#[path = "storage_lifecycle_connected_tests.rs"]
mod connected_tests;
