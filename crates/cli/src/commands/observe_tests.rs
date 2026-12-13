use super::*;
use dissect3d_api::{StorageStatus, decode_execution_json};

fn snapshot() -> ExecutionJobSnapshot {
    let mut snapshot: ExecutionJobSnapshot = decode_execution_json(
        include_bytes!("../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap();
    snapshot.summary.snapshot_revision = 10;
    snapshot
}

#[test]
fn first_newer_and_equivalent_snapshots_are_valid() {
    let first = snapshot();
    let id = &first.summary.job_id;
    assert_eq!(validate_snapshot(id, None, &first), Ok(true));
    assert_eq!(validate_snapshot(id, Some(&first), &first), Ok(false));

    let mut newer = first.clone();
    newer.summary.snapshot_revision += 1;
    assert_eq!(validate_snapshot(id, Some(&first), &newer), Ok(true));
}

#[test]
fn wrong_identity_older_revision_and_equal_revision_conflicts_are_invalid() {
    let first = snapshot();
    let id = &first.summary.job_id;
    let mut wrong_job = first.clone();
    wrong_job.summary.job_id = JobId::parse("job_ffffffffffffffffffffffffffffffff").unwrap();
    assert_eq!(validate_snapshot(id, None, &wrong_job), Err(()));
    assert_eq!(validate_snapshot(id, Some(&first), &wrong_job), Err(()));

    let mut older = first.clone();
    older.summary.snapshot_revision -= 1;
    assert_eq!(validate_snapshot(id, Some(&first), &older), Err(()));

    let mut conflict = first.clone();
    conflict.summary.phase.push_str("-unexpected");
    assert_eq!(validate_snapshot(id, Some(&first), &conflict), Err(()));
    let mut conflict = first.clone();
    conflict.summary.cleanup.reason = Some("unexpected_reason".to_owned());
    assert_eq!(validate_snapshot(id, Some(&first), &conflict), Err(()));
}

fn queued(blockers: &[&str]) -> ExecutionJobSnapshot {
    let mut snapshot = snapshot();
    snapshot.summary.state = ExecutionJobState::Queued;
    snapshot.summary.blockers = blockers.iter().map(|&b| b.to_owned()).collect();
    snapshot
}

#[test]
fn queued_blocker_only_changes_at_equal_revision_are_valid_changed_reads() {
    // Exercise blockers appearing, changing, and clearing on one queued job.
    let sequence = [
        queued(&[]),
        queued(&["insufficient_memory"]),
        queued(&["hardware_unknown"]),
        queued(&[]),
    ];
    let id = &sequence[0].summary.job_id;
    assert_eq!(validate_snapshot(id, None, &sequence[0]), Ok(true));
    for pair in sequence.windows(2) {
        assert_eq!(
            validate_snapshot(id, Some(&pair[0]), &pair[1]),
            Ok(true),
            "{:?} -> {:?}",
            pair[0].summary.blockers,
            pair[1].summary.blockers,
        );
        // Full equality stays a duplicate, not a change.
        assert_eq!(validate_snapshot(id, Some(&pair[1]), &pair[1]), Ok(false));
    }
}

#[test]
fn blocker_changes_combined_with_other_differences_or_nonqueued_states_are_invalid() {
    let first = queued(&[]);
    let id = &first.summary.job_id;

    let mut storage = queued(&["insufficient_memory"]);
    storage.summary.storage_status = StorageStatus::StorageIntegrityFault;
    assert_eq!(validate_snapshot(id, Some(&first), &storage), Err(()));

    let mut diagnostics = queued(&["insufficient_memory"]);
    diagnostics.summary.cleanup.reason = Some("unexpected_reason".to_owned());
    assert_eq!(validate_snapshot(id, Some(&first), &diagnostics), Err(()));

    let mut phase = queued(&["insufficient_memory"]);
    phase.summary.phase.push_str("-unexpected");
    assert_eq!(validate_snapshot(id, Some(&first), &phase), Err(()));

    for state in [
        ExecutionJobState::Running,
        ExecutionJobState::CancelRequested,
    ] {
        let (mut before, mut after) = (queued(&[]), queued(&["insufficient_memory"]));
        before.summary.state = state;
        after.summary.state = state;
        assert_eq!(
            validate_snapshot(id, Some(&before), &after),
            Err(()),
            "{state:?}"
        );
    }
    // Only one side queued is a state change, never a blocker-only update.
    let mut running = queued(&["insufficient_memory"]);
    running.summary.state = ExecutionJobState::Running;
    assert_eq!(validate_snapshot(id, Some(&first), &running), Err(()));
    assert_eq!(validate_snapshot(id, Some(&running), &first), Err(()));

    let mut wrong_job = queued(&["insufficient_memory"]);
    wrong_job.summary.job_id = JobId::parse("job_ffffffffffffffffffffffffffffffff").unwrap();
    assert_eq!(validate_snapshot(id, Some(&first), &wrong_job), Err(()));
    let mut older = queued(&["insufficient_memory"]);
    older.summary.snapshot_revision -= 1;
    assert_eq!(validate_snapshot(id, Some(&first), &older), Err(()));
    let mut newer = queued(&["insufficient_memory"]);
    newer.summary.snapshot_revision += 1;
    assert_eq!(validate_snapshot(id, Some(&first), &newer), Ok(true));
}

#[test]
fn remaining_budget_distinguishes_unbounded_expired_and_live_deadlines() {
    let now = tokio::time::Instant::now();
    assert_eq!(remaining_until(None), None);
    assert_eq!(remaining_until(Some(now)), Some(Duration::ZERO));
    assert!(remaining_until(Some(now + Duration::from_secs(30))) > Some(Duration::ZERO));
}
