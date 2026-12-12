//! FEAT-07b T-06 durable live-unload acceptance and settlement (CR-RM-03),
//! on disposable stores only: the immutable original members, overlapping
//! receipts that share one release, settlement inside the allocation release
//! transaction, binding-first replay and restart interruption. Native
//! evidence is a constructed witness for a recorded test identity.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::allocations::{AllocationId, IdleRelease, NewIdleAllocation};
use super::cleanup::{CleanupEvidence, test_identity};
use super::execution_page_tests::reopen;
use super::retry_tests::db;
use super::unload_release::{UnloadAcceptance, UnloadMatch};
use super::*;
use crate::domain::operations::{MaintenanceOperationRecord, UnloadPhase, UnloadTargetRecord};
use crate::domain::resources::{DeviceSample, SampledMemory};

/// Explicit resource-management authorization, then a fresh context.
fn resource_context(f: &Fixture) -> AuthContext {
    let identity = f.store.identity().unwrap();
    let (client, digest) = fixture_credentials();
    f.store
        .authorize_resource_management(reauthorization::VerifiedAuthorization {
            owner: current_owner_identity().unwrap(),
            installation_id: identity.installation_id,
            instance_id: identity.instance_id,
            client_id: client.clone(),
            token_digest: digest.clone(),
            authorization_id: "aut_77777777777777777777777777777777".into(),
        })
        .unwrap();
    f.store.authenticate(client, digest).unwrap()
}

#[test]
fn an_expired_release_queued_behind_the_store_actor_cannot_commit_after_resume() {
    let f = Fixture::new();
    let context = resource_context(&f);
    let (allocation, identity) = launched(&f, "test-a", "mps:0", "release-timeout");
    let key = "queued-release-timeout";
    let (receipt, _, _) =
        created(accept(&f, &context, key, model("test-a"), Some("test-a")).unwrap());
    let (entered, parked) = mpsc::sync_channel(1);
    let (resume, ready) = mpsc::sync_channel(1);
    f.store
        .sender
        .send(Command::PauseExecutionQueue(entered, ready))
        .unwrap();
    parked.recv_timeout(Duration::from_secs(1)).unwrap();
    let result = f.store.release_idle_allocation_before(
        allocation.clone(),
        IdleRelease::Confirmed(
            CleanupEvidence::for_test(identity.clone()).with_reclamation(unified("mps:0")),
        ),
        Instant::now() + Duration::from_millis(50),
    );
    resume.send(()).unwrap();
    assert_eq!(result, Err(CoreError::Busy));
    // Both reads run behind the expired write in the same actor queue.
    let observed = f
        .store
        .unload_binding(&context, IdempotencyKey::parse(key).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        (observed.operation_id, observed.state),
        (receipt.operation_id.clone(), OperationState::Queued)
    );
    assert!(
        f.store
            .unreleased_allocation(allocation.clone())
            .unwrap()
            .is_some()
    );
    f.store
        .release_idle_allocation(
            allocation.clone(),
            IdleRelease::Confirmed(
                CleanupEvidence::for_test(identity).with_reclamation(unified("mps:0")),
            ),
        )
        .unwrap();
    assert!(f.store.unreleased_allocation(allocation).unwrap().is_none());
    assert_eq!(shown(&f, &receipt.operation_id).0, "succeeded");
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

/// A launched standalone idle grant of `model` and the identity it carries.
fn launched(
    f: &Fixture,
    model: &str,
    device: &str,
    marker: &str,
) -> (AllocationId, dissect3d_platform::WorkerIdentity) {
    let grant = f
        .store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: model.into(),
            profile_ref: format!("{model}/profile@1"),
            tracked_bytes: None,
            sample: unified(device),
        })
        .unwrap();
    let mut identity = test_identity("ses_00000000000000000000000000000000", marker);
    identity.session_nonce = grant.launch_nonce;
    f.store
        .record_idle_launch(grant.grant.allocation_id.clone(), identity.clone())
        .unwrap();
    (grant.grant.allocation_id, identity)
}

fn model(id: &str) -> UnloadTargetRecord {
    UnloadTargetRecord::Model {
        model_id: id.into(),
        selector: format!("{id}@r1"),
    }
}

fn matching(model_id: Option<&str>) -> UnloadMatch {
    UnloadMatch {
        model_id: model_id.map(str::to_owned),
        support_ref: model_id.map(|id| format!("{id}@r1")),
        accounting: Vec::new(),
    }
}

fn accept(
    f: &Fixture,
    context: &AuthContext,
    key: &str,
    target: UnloadTargetRecord,
    model_id: Option<&str>,
) -> Result<UnloadAcceptance, CoreError> {
    f.store.accept_unload_operation(
        context,
        IdempotencyKey::parse(key).unwrap(),
        target,
        matching(model_id),
    )
}

fn created(
    outcome: UnloadAcceptance,
) -> (
    MaintenanceOperationRecord,
    Vec<AllocationId>,
    Vec<AllocationId>,
) {
    match outcome {
        UnloadAcceptance::Created {
            record,
            mut started,
            mut joined,
            ..
        } => {
            started.sort();
            joined.sort();
            (record, started, joined)
        }
        other => panic!("expected a new receipt, got {other:?}"),
    }
}

fn shown(f: &Fixture, id: &OperationId) -> (String, String, Option<String>) {
    db(f)
        .query_row(
            "SELECT state,phase,error_code FROM core_operations WHERE operation_id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

fn members(f: &Fixture, id: &OperationId) -> Vec<String> {
    let db = db(f);
    let mut statement = db
        .prepare(
            "SELECT allocation_id FROM unload_operation_allocations
             WHERE operation_id=?1 ORDER BY allocation_id",
        )
        .unwrap();
    statement
        .query_map([id.as_str()], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn overlapping_receipts_bind_original_members_and_settle_in_the_release() {
    let f = Fixture::new();
    let context = resource_context(&f);
    let (a, a_identity) = launched(&f, "model-m", "mps:0", "a");
    let (c, _) = launched(&f, "model-n", "mps:1", "c");

    let (first, started, joined) =
        created(accept(&f, &context, "u-first", model("model-m"), Some("model-m")).unwrap());
    assert_eq!(started, vec![a.clone()]);
    assert!(joined.is_empty());
    assert_eq!(
        (first.state, first.phase),
        (OperationState::Queued, UnloadPhase::Accepted)
    );
    // A distinct overlapping binding gets its own receipt and joins the
    // member already releasing; only the new member is started.
    let (second, started, joined) =
        created(accept(&f, &context, "u-all", UnloadTargetRecord::AllLoaded, None).unwrap());
    assert_eq!(started, vec![c.clone()]);
    assert_eq!(joined, vec![a.clone()]);
    let mut all = vec![a.as_str().to_owned(), c.as_str().to_owned()];
    all.sort();
    assert_eq!(members(&f, &second.operation_id), all);
    assert_eq!(
        members(&f, &first.operation_id),
        vec![a.as_str().to_owned()]
    );

    // The phase follows the shared release, for every receipt naming it.
    f.store
        .unload_release_phase(
            a.clone(),
            UnloadPhase::Unloading,
            Instant::now() + CONTROL_WRITE_WINDOW,
        )
        .unwrap();
    for id in [&first.operation_id, &second.operation_id] {
        assert_eq!(shown(&f, id).1, "unloading");
    }
    assert_eq!(
        f.store.unload_release_phase(
            a.clone(),
            UnloadPhase::UnloadCommitted,
            Instant::now() + CONTROL_WRITE_WINDOW
        ),
        Err(CoreError::Conflict),
        "only release phases are written here"
    );
    f.store
        .release_idle_allocation(
            a.clone(),
            IdleRelease::Confirmed(
                CleanupEvidence::for_test(a_identity).with_reclamation(unified("mps:0")),
            ),
        )
        .unwrap();
    // The receipt whose members are all released succeeds; the overlapping
    // one still waits for its other member.
    assert_eq!(
        shown(&f, &first.operation_id),
        ("succeeded".into(), "unload_committed".into(), None)
    );
    assert_eq!(shown(&f, &second.operation_id).0, "running");
    // One faulted member fails every unfinished receipt naming it, with its
    // reason.
    f.store
        .release_idle_allocation(c.clone(), IdleRelease::Fault("reclamation_timeout".into()))
        .unwrap();
    assert_eq!(
        shown(&f, &second.operation_id),
        (
            "failed".into(),
            "failed".into(),
            Some("reclamation_timeout".into())
        )
    );
    assert_eq!(
        shown(&f, &first.operation_id).0,
        "succeeded",
        "terminal stays"
    );
    // The faulted hold keeps refusing new unloads of its model.
    assert_eq!(
        accept(&f, &context, "u-later", model("model-n"), Some("model-n")).unwrap(),
        UnloadAcceptance::CleanupUnconfirmed
    );
    // A released member keeps its row while a receipt names it.
    let released: i64 = db(&f)
        .query_row(
            "SELECT count(*) FROM accelerator_allocations WHERE state='released'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(released, 1);
}

#[test]
fn a_failed_receipt_does_not_abandon_its_other_in_flight_release() {
    let f = Fixture::new();
    let context = resource_context(&f);
    let (faulting, _) = launched(&f, "model-a", "mps:0", "a");
    let (remaining, identity) = launched(&f, "model-b", "mps:1", "b");
    let (first, started, joined) = created(
        accept(
            &f,
            &context,
            "u-all-first",
            UnloadTargetRecord::AllLoaded,
            None,
        )
        .unwrap(),
    );
    assert_eq!(started.len(), 2);
    assert!(joined.is_empty());

    f.store
        .release_idle_allocation(faulting, IdleRelease::Fault("cleanup_unconfirmed".into()))
        .unwrap();
    assert_eq!(shown(&f, &first.operation_id).0, "failed");

    let (second, started, joined) = created(
        accept(
            &f,
            &context,
            "u-join-remaining",
            model("model-b"),
            Some("model-b"),
        )
        .unwrap(),
    );
    assert!(
        started.is_empty(),
        "the original sequence still owns this release"
    );
    assert_eq!(joined, vec![remaining.clone()]);
    f.store
        .release_idle_allocation(
            remaining,
            IdleRelease::Confirmed(
                CleanupEvidence::for_test(identity).with_reclamation(unified("mps:1")),
            ),
        )
        .unwrap();
    assert_eq!(shown(&f, &second.operation_id).0, "succeeded");
    assert_eq!(shown(&f, &first.operation_id).0, "failed");
}

#[test]
fn every_member_released_succeeds_and_a_late_release_changes_nothing_terminal() {
    let f = Fixture::new();
    let context = resource_context(&f);
    let (a, a_identity) = launched(&f, "model-m", "mps:0", "a");
    let (receipt, started, _) =
        created(accept(&f, &context, "u-one", model("model-m"), Some("model-m")).unwrap());
    assert_eq!(started, vec![a.clone()]);
    f.store
        .unload_release_phase(
            a.clone(),
            UnloadPhase::Reclaiming,
            Instant::now() + CONTROL_WRITE_WINDOW,
        )
        .unwrap();
    let cleanup = CleanupEvidence::for_test(a_identity.clone());
    for incomplete in [cleanup.clone(), cleanup.with_reclamation(unified("mps:1"))] {
        assert_eq!(
            f.store
                .release_idle_allocation(a.clone(), IdleRelease::Confirmed(incomplete)),
            Err(CoreError::Conflict)
        );
    }
    f.store
        .release_idle_allocation(
            a.clone(),
            IdleRelease::Confirmed(
                CleanupEvidence::for_test(a_identity.clone()).with_reclamation(unified("mps:0")),
            ),
        )
        .unwrap();
    assert_eq!(
        shown(&f, &receipt.operation_id),
        ("succeeded".into(), "unload_committed".into(), None)
    );
    // Exactly once: a second release of the same member is refused.
    assert_eq!(
        f.store.release_idle_allocation(
            a.clone(),
            IdleRelease::Confirmed(
                CleanupEvidence::for_test(a_identity).with_reclamation(unified("mps:0"))
            )
        ),
        Err(CoreError::Conflict)
    );
    // Nothing loaded any more: a new key commits `already_unloaded`.
    let (empty, started, joined) =
        created(accept(&f, &context, "u-empty", model("model-m"), Some("model-m")).unwrap());
    assert!(started.is_empty() && joined.is_empty());
    assert_eq!(
        (empty.state, empty.phase),
        (OperationState::Succeeded, UnloadPhase::AlreadyUnloaded)
    );
}

#[test]
fn replay_resolves_the_retained_binding_and_restart_interrupts_unfinished_receipts() {
    let f = Fixture::new();
    let context = resource_context(&f);
    let (a, _) = launched(&f, "model-m", "mps:0", "a");
    let (receipt, started, _) =
        created(accept(&f, &context, "u-key", model("model-m"), Some("model-m")).unwrap());
    assert_eq!(started, vec![a.clone()]);
    // The exact canonical target replays without starting anything.
    assert_eq!(
        accept(&f, &context, "u-key", model("model-m"), Some("model-m")).unwrap(),
        UnloadAcceptance::Replayed(receipt.clone())
    );
    // A changed target under the same key conflicts; the binding stays.
    assert_eq!(
        accept(&f, &context, "u-key", UnloadTargetRecord::AllLoaded, None),
        Err(CoreError::Conflict)
    );
    assert_eq!(
        f.store
            .unload_binding(&context, IdempotencyKey::parse("u-key").unwrap())
            .unwrap(),
        Some(receipt.clone())
    );

    let f = reopen(f);
    let context = f
        .store
        .authenticate(fixture_credentials().0, fixture_credentials().1)
        .unwrap();
    // Restart interrupts the unfinished receipt; its member stays held.
    assert_eq!(
        shown(&f, &receipt.operation_id),
        ("interrupted".into(), "interrupted".into(), None)
    );
    let replayed = f
        .store
        .unload_binding(&context, IdempotencyKey::parse("u-key").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(replayed.state, OperationState::Interrupted);
    match accept(&f, &context, "u-key", model("model-m"), Some("model-m")).unwrap() {
        UnloadAcceptance::Replayed(record) => assert_eq!(record.state, OperationState::Interrupted),
        other => panic!("a replay starts nothing: {other:?}"),
    }
    // A new key cannot take over the still-held member from restart
    // reconciliation. The old receipt remains interrupted.
    assert_eq!(
        accept(&f, &context, "u-new", model("model-m"), Some("model-m")).unwrap(),
        UnloadAcceptance::CleanupUnconfirmed
    );
    assert!(f.store.unreleased_allocation(a).unwrap().is_some());
}

#[test]
fn acceptance_needs_the_resource_grant_and_records_nothing_when_refused() {
    let f = Fixture::new();
    launched(&f, "model-m", "mps:0", "a");
    // The fixture context holds only submission access.
    assert_eq!(
        accept(&f, &f.auth, "u-denied", model("model-m"), Some("model-m")),
        Err(CoreError::Unauthorized)
    );
    let operations: i64 = db(&f)
        .query_row("SELECT count(*) FROM core_operations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(operations, 0);
}
