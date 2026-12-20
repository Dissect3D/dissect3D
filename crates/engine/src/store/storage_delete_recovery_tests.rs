#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "Test-only module behind cfg(all(test, feature = \"test-support\")); direct SQLite \
              inspection plants or observes store state and unwrap is permitted in test setup"
)]

//! Store-level bounded-shutdown regressions for storage-deletion claims.
//!
//! A clean commit that was queued before the shared deadline must still be
//! refused by the Store actor if it is reached after expiry.

use super::*;
use crate::CorePolicy;
use crate::credentials::{GrantPolicy, VerifiedEnrollment};
use crate::store::actor::Command;
use dissect3d_api::{ClientId, EnrollmentId, TokenDigest};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use rusqlite::Connection;
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn enroll_client(store: &Store) -> String {
    let owner = current_owner_identity().unwrap();
    let identity = store.identity().unwrap();
    let client_id = ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap();
    store
        .enroll(VerifiedEnrollment {
            owner,
            installation_id: identity.installation_id,
            instance_id: identity.instance_id,
            client_id: client_id.clone(),
            enrollment_id: EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap(),
            token_digest: TokenDigest::new([0x5a; 32]),
            grant_policy: GrantPolicy::CoreV1,
        })
        .unwrap();
    client_id.as_str().to_owned()
}

fn open_store() -> (tempfile::TempDir, std::path::PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    (dir, root_path, store)
}

#[test]
fn clean_commit_is_refused_after_the_deadline_even_when_queued_before_expiry() {
    let (_dir, root_path, store) = open_store();
    let identity = store.identity().unwrap();
    let instance = identity.instance_id.clone();
    // Short shared deadline; the clean commit is enqueued while the actor is
    // parked and is therefore accepted before expiry but executed after it.
    let deadline = store.signal_shutdown(instance.clone(), 400).unwrap();

    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    store
        .sender
        .try_send(Command::PauseExecutionQueue(entered_tx, release_rx))
        .unwrap();
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let result = std::thread::scope(|scope| {
        let handle = scope.spawn(|| store.complete_shutdown(instance.clone()));
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !handle.is_finished(),
            "the clean commit must be queued (but not executed) before expiry"
        );
        let wait = deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(80);
        std::thread::sleep(wait);
        let _ = release_tx.send(());
        handle.join().unwrap()
    });
    assert_eq!(
        result,
        Err(CoreError::Busy),
        "a clean commit reached after the shared deadline must be refused"
    );

    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    let termination: String = db
        .query_row(
            "SELECT termination FROM service_sessions WHERE instance_id=?1",
            [instance.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(termination, "active", "session was not marked clean");
    let state: String = db
        .query_row(
            "SELECT state FROM internal_shutdowns WHERE instance_id=?1",
            [instance.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_ne!(
        state, "succeeded",
        "the shutdown record was not committed after expiry"
    );
}

#[test]
fn complete_shutdown_refuses_unsettled_delete_operations() {
    let (_dir, root_path, store) = open_store();
    let identity = store.identity().unwrap();
    let instance = identity.instance_id.clone();
    let client_id = enroll_client(&store);
    // A generous deadline: the refusal below is due to the unsettled accepted
    // deletion, not to a missed deadline.
    let _deadline = store.signal_shutdown(instance.clone(), 5_000).unwrap();
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        // A queued result deletion and a running input deletion are both
        // unsettled accepted work.
        db.execute(
            "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
                fingerprint,state,phase,created_at_ms,updated_at_ms,error_code,target_json)
             VALUES('op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',?1,'unsettled-delete-1','results.delete',
                ?2,zeroblob(32),'queued','accepted',1000,1000,NULL,?3)",
            rusqlite::params![
                client_id,
                instance.as_str(),
                r#"{"kind":"result","result_id":"res_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
                fingerprint,state,phase,created_at_ms,updated_at_ms,error_code,target_json)
             VALUES('op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',?1,'unsettled-delete-2','storage.inputs.delete',
                ?2,zeroblob(32),'running','deleting',1000,1000,NULL,?3)",
            rusqlite::params![
                client_id,
                instance.as_str(),
                r#"{"kind":"input","input_id":"inp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            ],
        )
        .unwrap();
    }
    assert_eq!(
        store.complete_shutdown(instance.clone()),
        Err(CoreError::Busy),
        "a clean commit must wait for accepted deletions to settle"
    );
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        let termination: String = db
            .query_row(
                "SELECT termination FROM service_sessions WHERE instance_id=?1",
                [instance.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(termination, "active");
        let state: String = db
            .query_row(
                "SELECT state FROM internal_shutdowns WHERE instance_id=?1",
                [instance.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(state, "succeeded");
    }
    // One terminal deletion is not enough while the other kind is unsettled;
    // with both terminal and the deadline still ahead, the clean commit is
    // allowed.
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.execute(
            "UPDATE core_operations SET state='succeeded', phase='delete_committed'
             WHERE operation_id='op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        store.complete_shutdown(instance.clone()),
        Err(CoreError::Busy),
        "an unsettled input deletion still withholds clean completion"
    );
    {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.execute(
            "UPDATE core_operations SET state='succeeded', phase='delete_committed'
             WHERE operation_id='op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'",
            [],
        )
        .unwrap();
    }
    assert!(store.complete_shutdown(instance).is_ok());
}

#[path = "storage_delete_authority_tests.rs"]
mod authority_tests;
