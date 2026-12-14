//! Store reopen behavior and dispatch of queued jobs after fresh verification.

use dissect3d_engine::{CorePolicy, Store};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose};

#[test]
fn store_reopen_preserves_installation_identity_and_advances_instance_id() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_root = temp.path().join("engine");

    let first_identity = {
        let owned = OwnedRoot::create_private(&data_root, RootPurpose::EngineData)
            .expect("create private data root");
        let lease = AuthorityLease::acquire(&owned).expect("acquire initial lease");
        let store = Store::open(owned, lease, &CorePolicy::default()).expect("open initial store");
        store.identity().expect("read initial identity")
    };

    let second_identity = {
        let owned =
            OwnedRoot::open(&data_root, RootPurpose::EngineData).expect("reopen private data root");
        let lease = AuthorityLease::acquire(&owned).expect("reacquire lease after close");
        let store = Store::open(owned, lease, &CorePolicy::default()).expect("reopen store");
        store.identity().expect("read reopened identity")
    };

    assert_eq!(
        second_identity.installation_id, first_identity.installation_id,
        "reopening the same Store must preserve installation_id"
    );
    assert_ne!(
        second_identity.instance_id, first_identity.instance_id,
        "reopening the same Store must mint a fresh instance_id"
    );
}

#[test]
#[ignore = "Requires managed dispatch to accept equivalent verification after restart and a prepared Python runtime fixture"]
fn equivalent_verification_dispatches_after_queued_restart() {}

#[test]
#[ignore = "Requires a managed runtime fixture to check replay and credential revocation"]
fn exact_verify_replay_job_replay_and_revocation_controls() {}

#[test]
#[ignore = "Requires matching job authority and physical device readiness before substituting a verification"]
fn required_identity_absent_or_changed_refuses_substitution() {}

#[test]
#[ignore = "Requires a managed runtime fixture with asset tampering and interrupted verification controls"]
fn integrity_interruption_recovery_and_post_dispatch_byte_race() {}

#[test]
#[ignore = "Requires a managed runtime fixture to check standalone runtime verification"]
fn standalone_runtime_verify_does_not_authorize_model_job() {}

#[test]
#[ignore = "Requires task-specific authorization during queued dispatch"]
fn exact_execution_authority_and_verifier_grant_isolation() {}

#[test]
#[ignore = "Requires atomic validation at dispatch and launch binding"]
fn dispatch_and_launch_bind_fences_and_duplicate_dispatch_witness() {}

#[test]
#[ignore = "Requires failure handling that invalidates the readiness record used by the attempt"]
fn offline_finalization_invalidates_only_chosen_structured_scope() {}

#[test]
#[ignore = "Requires fresh linked retry to enforce exact readiness while preserving retained replay"]
fn fresh_linked_retry_keeps_exact_readiness_while_retained_replay_preserved() {}
