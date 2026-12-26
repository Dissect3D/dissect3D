//! Restart reconciliation of unresolved discrete accelerator holds and
//! atomic release after cleanup confirmation on disposable Stores. The
//! native verdict comes from restart reconciliation of a recorded test
//! identity (no such process exists); memory samples are constructed.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize"
)]
use super::allocations::DispatchEvidence;
#[cfg(not(target_os = "macos"))]
use super::cleanup::{AttemptRef, CleanupOutcome, CleanupReport};
use super::execution_page_tests::reopen;
#[cfg(not(target_os = "macos"))]
use super::launch_identity_tests::record_launch;
#[cfg(not(target_os = "macos"))]
use super::retry_tests::authorize;
use super::retry_tests::{accept, db};
use super::*;
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, SampledMemory};
use crate::execution::recovery::reconcile_all;
#[cfg(not(target_os = "macos"))]
use crate::execution::recovery::{HoldTarget, Recovered, reconcile};

#[path = "production_hold_observation_regressions.rs"]
mod production_hold_observation_regressions;

const GIB: u64 = 1 << 30;
const GPU_A: &str = "GPU-0123abcd-0000-4000-8000-00000000000a";
#[cfg(not(target_os = "macos"))]
const GPU_B: &str = "GPU-0123abcd-0000-4000-8000-00000000000b";

/// A sample whose probe starts now, after any evidence established earlier.
fn discrete(device: &str, gpu: &str, total: u64, free: u64) -> DeviceSample {
    std::thread::sleep(Duration::from_millis(2));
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

/// A discrete job grant on GPU_A (20 GiB total, 16 GiB free baseline) whose
/// launch identity is recorded, as a crashed engine leaves it.
#[cfg(not(target_os = "macos"))]
fn launched_grant(f: &Fixture, key: &str) -> execution::DispatchRecord {
    let job = accept(f, key).job_id;
    let resolved: String = db(f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let record = f
        .store
        .dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                job_id: job,
                expected_revision: 1,
                resolved_json: resolved,
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: "partcrafter-object".into(),
                sample: discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: Some(4 * GIB),
                tracked_on_device: 0,
            },
        )
        .unwrap();
    record_launch(f, &record);
    record
}

/// (state, cleanup status, cleanup reason, revision, events, held keys,
/// attempt id, result count)
type Facts = (String, String, Option<String>, i64, i64, i64, String, i64);
fn facts(f: &Fixture, job: &dissect3d_api::JobId) -> Facts {
    db(f)
        .query_row(
            "SELECT e.state,e.cleanup_status,e.cleanup_reason,e.snapshot_revision,
                    (SELECT count(*) FROM job_events v WHERE v.job_id=e.job_id),
                    (SELECT count(*) FROM resource_reservations r JOIN job_attempts a
                       USING(attempt_id) WHERE a.job_id=e.job_id AND r.released=0),
                    a.attempt_id,
                    (SELECT count(*) FROM results s WHERE s.job_id=e.job_id)
             FROM job_execution e JOIN job_attempts a USING(job_id) WHERE e.job_id=?1",
            [job.as_str()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .unwrap()
}

#[cfg(not(target_os = "macos"))]
fn only_hold(recovered: &Recovered) -> &crate::execution::recovery::UnresolvedHold {
    assert_eq!(recovered.holds.len(), 1, "{:?}", recovered.report);
    &recovered.holds[0]
}

#[cfg(not(target_os = "macos"))]
fn settle(
    f: &Fixture,
    hold: &crate::execution::recovery::UnresolvedHold,
    sample: DeviceSample,
) -> Result<cleanup::CleanupReceipt, CoreError> {
    let HoldTarget::Job(attempt) = &hold.target else {
        panic!("job hold expected");
    };
    f.store.record_attempt_cleanup(CleanupReport {
        attempt: attempt.clone(),
        outcome: CleanupOutcome::Confirmed(hold.evidence.clone().with_reclamation(sample)),
    })
}

#[cfg(not(target_os = "macos"))]
#[test]
fn unified_restart_requires_a_fresh_observation_of_the_original_slot() {
    let f = Fixture::new();
    let sample = |slot: &str| {
        let now = Instant::now();
        DeviceSample {
            device_id: slot.into(),
            memory: SampledMemory::Unified,
            started: now,
            observed: now,
        }
    };
    let job = accept(&f, "unified-restart").job_id;
    let resolved_json = db(&f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let old_sample = sample("mps:0");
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
                model_id: "partcrafter-object".into(),
                sample: old_sample.clone(),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
        .unwrap();
    record_launch(&f, &record);
    let f = reopen(f);
    let recovered = reconcile_all(&f.store, &f.root).unwrap();
    let hold = only_hold(&recovered);
    let pending = facts(&f, &job);
    assert_eq!(
        (pending.0.as_str(), pending.1.as_str(), pending.5),
        ("interrupted", "pending", 1)
    );
    assert!(
        f.store
            .record_attempt_cleanup(CleanupReport {
                attempt: AttemptRef::from(&record),
                outcome: CleanupOutcome::Confirmed(hold.evidence.clone())
            })
            .is_err()
    );
    for invalid in [old_sample, sample("mps:1")] {
        assert!(!hold.qualifies(&invalid));
        assert!(settle(&f, hold, invalid).is_err());
        assert_eq!(facts(&f, &job), pending);
    }
    // No qualifying observation in this lifetime. Reopening starts with the hold.
    let f = reopen(f);
    let again = reconcile_all(&f.store, &f.root).unwrap();
    let hold = only_hold(&again);
    let fresh = sample("mps:0");
    assert!(hold.qualifies(&fresh));
    settle(&f, hold, fresh).unwrap();
    let released = facts(&f, &job);
    assert_eq!(
        (
            released.0.as_str(),
            released.1.as_str(),
            released.3,
            released.4,
            released.5
        ),
        ("interrupted", "confirmed", pending.3 + 1, pending.4 + 1, 0)
    );
}

// macOS confirms only from a guardian verdict; the recorded test identity
// has none, so its restart is a native fault there.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_restarted_discrete_hold_needs_native_and_memory_evidence_and_releases_once() {
    let f = Fixture::new();
    let record = launched_grant(&f, "hold-cancel");
    let job = record.job_id.clone();
    // A cancellation committed first stays requested while cleanup is open.
    f.store
        .cancel_execution_job(authorize(&f), job.clone())
        .unwrap();
    // The engine dies during execution, before any reclamation fault.
    let f = reopen(f);
    let before = facts(&f, &job);
    assert_eq!(
        (before.0.as_str(), before.1.as_str(), before.5),
        ("cancel_requested", "pending", 1)
    );
    // Native reconciliation alone neither fails startup nor releases.
    let recovered = reconcile_all(&f.store, &f.root).unwrap();
    assert_eq!(
        (recovered.report.confirmed, recovered.report.faulted),
        (0, 0)
    );
    let hold = only_hold(&recovered).clone();
    assert_eq!(hold.target, HoldTarget::Job(AttemptRef::from(&record)));
    assert_eq!(
        hold.grant.physical_id,
        PhysicalDeviceId::parse(GPU_A),
        "the private physical key survives restart"
    );
    assert_eq!(hold.grant.tracked_bytes, Some(4 * GIB));
    assert_eq!(facts(&f, &job), before, "reconciliation wrote nothing");
    // Repeating it offers the same hold and still writes nothing.
    assert_eq!(reconcile_all(&f.store, &f.root).unwrap().holds.len(), 1);
    assert_eq!(facts(&f, &job), before);
    // A conflicting grant stays refused while the hold is unresolved.
    let other = accept(&f, "hold-successor").job_id;
    let resolved: String = db(&f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [other.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let successor = || {
        f.store.dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                job_id: other.clone(),
                expected_revision: 1,
                resolved_json: resolved.clone(),
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: "partcrafter-object".into(),
                sample: discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
    };
    assert_eq!(successor().err(), Some(CoreError::Busy));
    // Low, wrong-GPU (even at the old ordinal) and wrong-total samples keep
    // the hold and write nothing.
    let low = 16 * GIB - 64 * 1024 * 1024 - 1;
    for sample in [
        discrete("cuda:0", GPU_A, 20 * GIB, low),
        discrete("cuda:0", GPU_B, 20 * GIB, 16 * GIB),
        discrete("cuda:0", GPU_A, 21 * GIB, 16 * GIB),
    ] {
        assert_eq!(settle(&f, &hold, sample).err(), Some(CoreError::Conflict));
        assert_eq!(facts(&f, &job), before);
    }
    // The original GPU, now at another ordinal, qualifies: one revision and
    // one ordered event release it and complete the pending cancellation.
    let receipt = settle(&f, &hold, discrete("cuda:2", GPU_A, 20 * GIB, low + 1)).unwrap();
    assert!(receipt.changed);
    let after = facts(&f, &job);
    assert_eq!(after.0, "canceled");
    assert_eq!(after.1, "confirmed");
    assert_eq!(after.3, before.3 + 1);
    assert_eq!(after.4, before.4 + 1);
    assert_eq!(after.5, 0);
    assert_eq!(after.6, before.6, "same attempt");
    assert_eq!(after.7, 0, "no result");
    // Equivalent evidence again: no new revision or event.
    let repeat = settle(&f, &hold, discrete("cuda:2", GPU_A, 20 * GIB, 16 * GIB)).unwrap();
    assert!(!repeat.changed);
    assert_eq!(facts(&f, &job), after);
    // The conflicting grant is possible only now.
    assert!(successor().is_ok());
    // Another restart keeps the committed release and finds nothing left.
    let f = reopen(f);
    let restarted = facts(&f, &job);
    assert_eq!(
        (&restarted.0, &restarted.1, restarted.3, restarted.5),
        (&after.0, &after.1, after.3, 0)
    );
    let again = reconcile_all(&f.store, &f.root).unwrap();
    assert!(
        again
            .holds
            .iter()
            .all(|hold| hold.target != HoldTarget::Job(AttemptRef::from(&record)))
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn a_terminal_outcome_and_recorded_fault_survive_late_release() {
    let f = Fixture::new();
    let record = launched_grant(&f, "hold-fault");
    let job = record.job_id.clone();
    let attempt = AttemptRef::from(&record);
    // Restart marks the running job interrupted; a reclamation fault then
    // records before this engine dies again.
    let f = reopen(f);
    let hold = only_hold(&reconcile_all(&f.store, &f.root).unwrap()).clone();
    f.store
        .record_attempt_cleanup(CleanupReport {
            attempt: attempt.clone(),
            outcome: CleanupOutcome::Fault {
                reason: "reclamation_timeout".into(),
            },
        })
        .unwrap();
    drop(hold);
    let f = reopen(f);
    let faulted = facts(&f, &job);
    assert_eq!(
        (faulted.0.as_str(), faulted.1.as_str(), faulted.2.as_deref()),
        ("interrupted", "fault", Some("reclamation_timeout"))
    );
    let outcome = |f: &Fixture| -> Option<String> {
        db(f)
            .query_row(
                "SELECT outcome_code FROM job_execution WHERE job_id=?1",
                [job.as_str()],
                |r| r.get(0),
            )
            .unwrap()
    };
    let original = outcome(&f);
    let recovered = reconcile_all(&f.store, &f.root).unwrap();
    let hold = only_hold(&recovered);
    assert_eq!(hold.reason.as_deref(), Some("reclamation_timeout"));
    assert_eq!(facts(&f, &job), faulted);
    settle(&f, hold, discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB)).unwrap();
    let released = facts(&f, &job);
    assert_eq!(released.0, "interrupted", "terminal state preserved");
    assert_eq!(released.1, "confirmed");
    assert_eq!(released.3, faulted.3 + 1);
    assert_eq!(released.5, 0);
    assert_eq!(outcome(&f), original, "outcome preserved");
}

#[test]
fn missing_identity_keeps_the_discrete_hold_without_memory_probes() {
    let f = Fixture::new();
    let job = accept(&f, "hold-unrecorded").job_id;
    let resolved: String = db(&f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    f.store
        .dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                job_id: job.clone(),
                expected_revision: 1,
                resolved_json: resolved,
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: "partcrafter-object".into(),
                sample: discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: None,
                tracked_on_device: 0,
            },
        )
        .unwrap();
    let f = reopen(f);
    let recovered = reconcile_all(&f.store, &f.root).unwrap();
    assert_eq!(
        (recovered.report.faulted, recovered.holds.len()),
        (1, 0),
        "memory evidence never stands in for the native verdict"
    );
    let state: String = db(&f)
        .query_row(
            "SELECT state FROM accelerator_allocations WHERE origin='job'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "fault");
    assert_eq!(facts(&f, &job).5, 1);
}

// More than one batch of earlier attempts, the oldest persistently faulted:
// recovery must still reach the newest.
#[cfg(not(target_os = "macos"))]
#[test]
fn reconciliation_pages_past_more_than_a_batch_of_persistent_faults() {
    let f = Fixture::new();
    let total = super::recovery::RECOVERY_BATCH + 2;
    let mut last = None;
    for index in 0..total {
        // Every attempt but the newest stays an unconfirmed earlier-instance
        // hold (RECOVERY_BATCH is small under cfg(test)).
        let job = accept(&f, &format!("page-{index}")).job_id;
        // A distinct resource each: every earlier attempt keeps its hold.
        let resolved: String = db(&f)
            .query_row(
                "SELECT resolved_json FROM jobs WHERE job_id=?1",
                [job.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let record = f
            .store
            .dispatch_attempt(execution::DispatchRequest {
                job_id: job,
                expected_revision: 1,
                resolved_json: resolved,
                resources: vec![format!("cpu:page-{index}")],
            })
            .unwrap();
        // Only the newest has a recorded identity; every earlier one stays
        // an unrecorded-identity fault on every pass.
        if index + 1 == total {
            record_launch(&f, &record);
            last = Some(record);
        }
    }
    let f = reopen(f);
    let report = reconcile(&f.store, &f.root).unwrap();
    assert_eq!(report.faulted, total - 1);
    assert_eq!(report.confirmed, 1);
    let last = AttemptRef::from(&last.unwrap());
    let cleanup: String = db(&f)
        .query_row(
            "SELECT cleanup_status FROM job_attempts WHERE attempt_id=?1",
            [last.attempt_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cleanup, "confirmed");
}

/// A standalone idle grant on `sample`, its launch bound when `launched`.
#[cfg(not(target_os = "macos"))]
fn idle(f: &Fixture, sample: DeviceSample, launched: bool) -> super::allocations::IdleGrant {
    let grant = f
        .store
        .prepare_idle_allocation(super::allocations::NewIdleAllocation {
            model_id: "partcrafter-object".into(),
            profile_ref: "fixture.idle/profile@1".into(),
            tracked_bytes: None,
            sample,
        })
        .unwrap();
    if launched {
        let mut identity =
            super::cleanup::test_identity("ses_00000000000000000000000000000000", "idle");
        identity.session_nonce = grant.launch_nonce;
        f.store
            .record_idle_launch(grant.grant.allocation_id.clone(), identity)
            .unwrap();
    }
    grant
}

#[cfg(not(target_os = "macos"))]
fn allocation_state(f: &Fixture, id: &super::allocations::AllocationId) -> Option<String> {
    db(f)
        .query_row(
            "SELECT state FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

// Standalone idle grants have no attempt: recovery pages the ledger.
#[cfg(not(target_os = "macos"))]
#[test]
fn restart_reconciles_standalone_grants_from_the_ledger() {
    use super::allocations::IdleRelease;
    let f = Fixture::new();
    let discrete_grant = idle(&f, discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB), true);
    let unbound = idle(&f, discrete("cuda:1", GPU_B, 20 * GIB, 16 * GIB), false);
    let f = reopen(f);
    let recovered = reconcile_all(&f.store, &f.root).unwrap();
    let discrete_id = discrete_grant.grant.allocation_id.clone();
    assert_eq!(
        (recovered.report.confirmed, recovered.report.faulted),
        (0, 1),
        "the unbound launch is a native fault"
    );
    assert_eq!(
        allocation_state(&f, &unbound.grant.allocation_id).as_deref(),
        Some("fault")
    );
    let hold = only_hold(&recovered).clone();
    assert_eq!(hold.target, HoldTarget::Standalone(discrete_id.clone()));
    assert_eq!(allocation_state(&f, &discrete_id).as_deref(), Some("fault"));
    // A repeated pass keeps the recorded fault and offers the hold again.
    let again = reconcile_all(&f.store, &f.root).unwrap();
    assert_eq!((again.report.faulted, again.holds.len()), (1, 1));
    // Only a qualifying sample of its own GPU releases it, allocation-only.
    let release = |sample| {
        f.store.release_idle_allocation(
            discrete_id.clone(),
            IdleRelease::Confirmed(hold.evidence.clone().with_reclamation(sample)),
        )
    };
    assert_eq!(
        release(discrete("cuda:0", GPU_B, 20 * GIB, 16 * GIB)).err(),
        Some(CoreError::Conflict)
    );
    release(discrete("cuda:3", GPU_A, 20 * GIB, 16 * GIB)).unwrap();
    assert_eq!(
        allocation_state(&f, &discrete_id),
        None,
        "no receipt names it"
    );
}
