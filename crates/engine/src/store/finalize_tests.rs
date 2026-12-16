//! Store finalization and observation with constructed cleanup evidence.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize"
)]
use super::cleanup::{AttemptRef, CleanupOutcome, CleanupReport};
use super::execution_page_tests::reopen;
use super::finalize::AttemptCleanup;
use super::finalize::{AttemptFinalization, AttemptObservation, FinalizationPath};
use super::launch_identity_tests::{evidence, launched};
use super::retry_tests::{accept, authorize, db, dispatch};
use super::*;
use crate::domain::adapter_platform::ValidationFindings;
use crate::domain::attempt_observation::{AttemptPhase, KnownProgress, ObservationUpdate};
use crate::domain::attempt_outcome::{AttemptEnd, StopIntent};
use crate::domain::preparation::{
    ReadinessFreshness, ReadinessInvalidationReason, ReadinessRecord, ReadinessScope,
    ReadinessStatus, ResolvedPreparationTarget,
};

/// (state, phase, outcome, job cleanup, reason, attempt cleanup, revision)
type Facts = (
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
    i64,
);
fn facts(f: &Fixture, job: &JobId) -> Facts {
    db(f)
        .query_row(
            "SELECT e.state,e.phase,e.outcome_code,e.cleanup_status,e.cleanup_reason,
                    a.cleanup_status,e.snapshot_revision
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
                ))
            },
        )
        .unwrap()
}
fn held(f: &Fixture, attempt: &AttemptRef) -> i64 {
    db(f)
        .query_row(
            "SELECT count(*) FROM resource_reservations WHERE attempt_id=?1 AND released=0",
            [attempt.attempt_id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}
fn event_count(f: &Fixture, job: &JobId) -> i64 {
    db(f)
        .query_row(
            "SELECT count(*) FROM job_events WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}
fn finalization(
    attempt: &AttemptRef,
    end: AttemptEnd,
    cleanup: AttemptCleanup,
) -> AttemptFinalization {
    AttemptFinalization {
        attempt: attempt.clone(),
        end,
        cleanup,
        validation_findings: ValidationFindings::default(),
    }
}
fn confirmed(attempt: &AttemptRef) -> AttemptCleanup {
    AttemptCleanup::Confirmed(evidence(attempt))
}
fn running(f: &Fixture, key: &str) -> (JobId, AttemptRef) {
    let job = accept(f, key).job_id;
    let attempt = AttemptRef::from(&launched(f, &job));
    (job, attempt)
}

fn ready_installation(f: &Fixture, runtime: &str, revision: &str) -> ReadinessRecord {
    let target = ResolvedPreparationTarget::Runtime {
        runtime_id: runtime.to_owned(),
    };
    let realization_id = format!("realization_{runtime}");
    let fingerprint = dissect3d_api::ContentDigest::parse("1".repeat(64)).unwrap();
    let db = db(f);
    db.execute(
        "INSERT INTO prepared_realizations VALUES (?1, 'runtime', ?2, ?3, ?4)",
        rusqlite::params![
            realization_id,
            runtime,
            serde_json::to_string(&target).unwrap(),
            fingerprint.as_str()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO active_installations VALUES ('runtime', ?1, ?2, 1)",
        rusqlite::params![runtime, realization_id],
    )
    .unwrap();
    let record = ReadinessRecord {
        configuration_id: target.readiness_configuration(&realization_id, revision),
        check_id: format!("check_{runtime}"),
        realization_id,
        fingerprint,
        scope: None,
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: Vec::new(),
        invalidation_reasons: Vec::new(),
    };
    f.store
        .record_preparation_readiness(record.clone())
        .unwrap();
    record
}

fn bind_readiness(f: &Fixture, job: &JobId, record: &ReadinessRecord) {
    let db = db(f);
    db.execute(
        "INSERT INTO job_preparation_refs VALUES (?1, ?2)",
        rusqlite::params![job.as_str(), record.realization_id],
    )
    .unwrap();
    db.execute(
        "UPDATE jobs SET resolved_json=json_set(resolved_json, '$.readiness.check_id', ?2,
               '$.readiness.fingerprint', ?3, '$.readiness.runtime_realization', ?4) WHERE job_id=?1",
        rusqlite::params![job.as_str(), record.check_id, record.fingerprint.as_str(), record.realization_id],
    ).unwrap();
}

fn readiness_history(f: &Fixture, record: &ReadinessRecord) -> Vec<String> {
    let db = db(f);
    let mut statement = db
        .prepare(
            "SELECT record_json FROM readiness_records WHERE configuration_id=?1 ORDER BY sequence",
        )
        .unwrap();
    statement
        .query_map([&record.configuration_id], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

pub(super) fn install_model_check(
    f: &Fixture,
    selection: &dissect3d_api::SelectionSnapshot,
    admitted: &dissect3d_api::PreparedReadiness,
    revision: &str,
    scope: Option<ReadinessScope>,
) -> (ResolvedPreparationTarget, ReadinessRecord) {
    let db = db(f);
    let model = selection.support_id.clone();
    let target = ResolvedPreparationTarget::Model {
        model_id: model.clone(),
        runtime_id: selection.runtime_id.clone(),
        variant: Some(selection.variant.clone()),
    };
    let record = ReadinessRecord {
        configuration_id: target.readiness_configuration(&admitted.runtime_realization, revision),
        check_id: admitted.check_id.clone(),
        realization_id: admitted.runtime_realization.clone(),
        fingerprint: admitted.fingerprint.clone(),
        scope: scope.map(crate::domain::preparation::StoredReadinessScope::V1),
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: vec![],
        invalidation_reasons: vec![],
    };
    db.execute(
        "INSERT INTO prepared_realizations VALUES (?1,'model',?2,?3,?4)",
        rusqlite::params![
            admitted.runtime_realization,
            model,
            serde_json::to_string(&target).unwrap(),
            admitted.integrity_sha256.as_str()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO active_installations VALUES ('model',?1,?2,1)",
        rusqlite::params![model, admitted.runtime_realization],
    )
    .unwrap();
    f.store
        .record_preparation_readiness(record.clone())
        .unwrap();
    (target, record)
}

#[test]
fn final_admission_rechecks_installation_after_input_validation_and_preserves_exact_replay() {
    let f = Fixture::new();
    let request = f.request(&f.capture());
    let key = dissect3d_api::IdempotencyKey::parse("admission-race").unwrap();
    let revision = &f.prepared.catalog.revision;
    let candidate = |check: &str| {
        let mut readiness = f.prepared.readiness.snapshot.clone();
        readiness.check_id = check.to_owned();
        let prepared = crate::submission::admission::PreparedAdmission::from_verified_profile(
            f.prepared.readiness.resolved.clone(),
            readiness,
            revision,
        );
        f.candidate_with_prepared(&request, &prepared)
    };
    let before = candidate("admitted_check");
    let (_, ready) = install_model_check(
        &f,
        &before.facts().resolved.selection,
        &before.facts().resolved.readiness,
        revision,
        None,
    );
    let mut invalid = ready.clone();
    invalid.check_id = "concurrent_invalid".into();
    invalid.status = ReadinessStatus::Invalid;
    invalid.freshness = ReadinessFreshness::Invalidated;
    f.store.record_preparation_readiness(invalid).unwrap();
    let submit = |proof| {
        f.store
            .accept_execution_job(f.auth.clone(), key.clone(), request.clone(), proof)
    };
    assert_eq!(
        submit(before).unwrap_err().code,
        dissect3d_api::ErrorCode::NotPrepared
    );
    assert_eq!(
        db(&f)
            .query_row("SELECT count(*) FROM jobs", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    let restored = ReadinessRecord {
        check_id: "restored_check".into(),
        ..ready
    };
    f.store.record_preparation_readiness(restored).unwrap();
    let accepted = submit(candidate("restored_check")).unwrap();
    assert!(!accepted.replayed);
    let replayed = submit(candidate("admitted_check")).unwrap();
    assert!(replayed.replayed);
    assert_eq!(accepted.job_id, replayed.job_id);
}

#[test]
fn preparation_ref_binds_only_the_running_attempt_and_its_current_admitted_check() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "prepared_ref");
    let db = db(&f);
    let json: String = db
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let resolved: dissect3d_api::ResolvedJob = serde_json::from_str(&json).unwrap();
    // The legacy CPU fixture uses a display-style check ID; Store preparation
    // accepts the bounded code emitted by the production coordinator.
    let mut admitted = resolved.readiness;
    admitted.check_id = "prepared_bind_check".into();
    db.execute("UPDATE jobs SET resolved_json=json_set(resolved_json,'$.readiness.check_id',?2) WHERE job_id=?1",
        rusqlite::params![job.as_str(), admitted.check_id]).unwrap();
    let revision = "catalog-for-preparation-bind";
    let (target, record) = install_model_check(&f, &resolved.selection, &admitted, revision, None);
    let bind = |attempt_id: &str, rev: &str, snapshot: &dissect3d_api::PreparedReadiness| {
        f.store.bind_job_preparation_refs(
            job.clone(),
            attempt_id.into(),
            target.clone(),
            rev.into(),
            snapshot.clone(),
            None,
        )
    };
    let count = || {
        db.query_row(
            "SELECT count(*) FROM job_preparation_refs WHERE job_id=?1",
            [job.as_str()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    let mut spoofed = admitted.clone();
    spoofed.check_id = "other_check".into();
    assert!(bind(&attempt.attempt_id, revision, &spoofed).is_err());
    assert!(bind("other_attempt", revision, &admitted).is_err());
    assert!(bind(&attempt.attempt_id, "other_catalog", &admitted).is_err());
    assert_eq!(count(), 0);
    bind(&attempt.attempt_id, revision, &admitted).unwrap();
    bind(&attempt.attempt_id, revision, &admitted).unwrap();
    assert_eq!(count(), 1);
    f.store
        .record_preparation_readiness(ReadinessRecord {
            check_id: "newer_admission_check".into(),
            checked_at_ms: 2,
            ..record
        })
        .unwrap();
    assert!(bind(&attempt.attempt_id, revision, &admitted).is_err());
    assert_eq!(count(), 1);
}

#[test]
fn offline_dependency_missing_finalization_and_readiness_invalidation_are_atomic() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "offline-invalidation");
    let attached = ready_installation(&f, "attached", "catalog-a");
    let unrelated = ready_installation(&f, "unrelated", "catalog-a");
    bind_readiness(&f, &job, &attached);
    let target = ResolvedPreparationTarget::Runtime {
        runtime_id: "attached".into(),
    };
    let other_configuration = ReadinessRecord {
        configuration_id: target.readiness_configuration(&attached.realization_id, "catalog-b"),
        check_id: "check_attached_new_catalog".into(),
        ..attached.clone()
    };
    f.store
        .record_preparation_readiness(other_configuration.clone())
        .unwrap();
    for (revision, expected) in [
        ("catalog-a", &attached),
        ("catalog-b", &other_configuration),
    ] {
        let selected = f
            .store
            .query_active_readiness(target.clone(), revision.to_owned())
            .unwrap()
            .unwrap();
        assert_eq!(selected.installation.target, target);
        assert_eq!(selected.readiness.unwrap().check_id, expected.check_id);
    }
    assert!(
        f.store
            .query_active_readiness(target, "unverified-catalog".into())
            .unwrap()
            .unwrap()
            .readiness
            .is_none()
    );
    let old_history = readiness_history(&f, &attached);
    let unrelated_history = readiness_history(&f, &unrelated);
    let other_configuration_history = readiness_history(&f, &other_configuration);
    let old_facts = facts(&f, &job);
    let old_events = event_count(&f, &job);
    let old_holds = held(&f, &attempt);
    let finish = || {
        f.store.finalize_attempt(finalization(
            &attempt,
            AttemptEnd::OfflineDependencyMissing,
            confirmed(&attempt),
        ))
    };

    db(&f)
        .execute_batch(
            "CREATE TRIGGER fail_invalidation BEFORE INSERT ON readiness_records
         BEGIN SELECT RAISE(ABORT, 'injected readiness write failure'); END;",
        )
        .unwrap();
    assert!(finish().is_err());
    assert_eq!(facts(&f, &job), old_facts);
    assert_eq!(event_count(&f, &job), old_events);
    assert_eq!(held(&f, &attempt), old_holds);
    assert_eq!(readiness_history(&f, &attached), old_history);
    db(&f)
        .execute_batch("DROP TRIGGER fail_invalidation;")
        .unwrap();

    assert!(finish().unwrap().receipt.changed);
    let terminal = facts(&f, &job);
    assert_eq!(terminal.0, "failed");
    assert_eq!(terminal.2.as_deref(), Some("offline_dependency_missing"));
    assert_eq!(terminal.3, "confirmed");
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert!(!snapshot.summary.outcome.unwrap().retryable);
    assert!(snapshot.summary.result_ids.is_empty());
    assert_eq!(event_count(&f, &job), old_events + 1);
    assert_eq!(held(&f, &attempt), 0);
    let history = readiness_history(&f, &attached);
    assert_eq!(history.len(), 2);
    assert_eq!(history[..1], old_history);
    let invalid: ReadinessRecord = serde_json::from_str(&history[1]).unwrap();
    assert_eq!(invalid.status, ReadinessStatus::Invalid);
    assert_eq!(invalid.freshness, ReadinessFreshness::Invalidated);
    assert_eq!(
        invalid.invalidation_reasons,
        [ReadinessInvalidationReason::OfflineDependencyMissing]
    );
    assert_eq!(invalid.findings[0].code, "offline_dependency_missing");
    assert_eq!(invalid.fingerprint, attached.fingerprint);
    let operation: Option<String> = db(&f)
        .query_row(
            "SELECT operation_id FROM readiness_records WHERE check_id=?1",
            [&invalid.check_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(operation.is_none());
    assert!(!finish().unwrap().receipt.changed);
    assert_eq!(readiness_history(&f, &attached), history);
    assert_eq!(readiness_history(&f, &unrelated), unrelated_history);
    assert_eq!(
        readiness_history(&f, &other_configuration),
        other_configuration_history
    );
}

#[test]
fn canceled_or_unbound_jobs_preserve_readiness() {
    let f = Fixture::new();
    let ready = ready_installation(&f, "attached", "catalog-a");
    let old = readiness_history(&f, &ready);
    let (unbound, unbound_attempt) = running(&f, "offline-unbound");
    f.store
        .finalize_attempt(finalization(
            &unbound_attempt,
            AttemptEnd::OfflineDependencyMissing,
            confirmed(&unbound_attempt),
        ))
        .unwrap();
    assert_eq!(
        facts(&f, &unbound).2.as_deref(),
        Some("offline_dependency_missing")
    );
    let (canceled, canceled_attempt) = running(&f, "offline-canceled");
    bind_readiness(&f, &canceled, &ready);
    let auth = authorize(&f);
    f.store
        .cancel_execution_job(auth, canceled.clone())
        .unwrap();
    assert_eq!(
        f.store
            .finalize_attempt(finalization(
                &canceled_attempt,
                AttemptEnd::OfflineDependencyMissing,
                confirmed(&canceled_attempt),
            ))
            .unwrap()
            .path,
        FinalizationPath::Cancellation
    );
    assert_eq!(facts(&f, &canceled).0, "canceled");
    assert_eq!(readiness_history(&f, &ready), old);
}

#[test]
fn engine_fault_does_not_invalidate_changed_scope_or_other_outcomes() {
    let f = Fixture::new();
    let ready = ready_installation(&f, "changed", "catalog-a");
    for (key, end) in [
        ("network-denied", AttemptEnd::NetworkDenied),
        ("release-denied", AttemptEnd::ReleaseNetworkDenied),
        ("prehello", AttemptEnd::WorkerFailed),
    ] {
        let (job, attempt) = running(&f, key);
        bind_readiness(&f, &job, &ready);
        f.store
            .finalize_attempt(finalization(&attempt, end, confirmed(&attempt)))
            .unwrap();
    }
    assert_eq!(readiness_history(&f, &ready).len(), 1);

    let (job, attempt) = running(&f, "old-host-scope");
    bind_readiness(&f, &job, &ready);
    let later = ReadinessRecord {
        check_id: "check_changed_new_scope".into(),
        fingerprint: dissect3d_api::ContentDigest::parse("2".repeat(64)).unwrap(),
        checked_at_ms: 2,
        ..ready.clone()
    };
    f.store.record_preparation_readiness(later).unwrap();
    let old = readiness_history(&f, &ready);
    f.store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::OfflineDependencyMissing,
            confirmed(&attempt),
        ))
        .unwrap();
    assert_eq!(readiness_history(&f, &ready), old);
}

#[test]
fn committed_shutdown_precedes_post_candidate_release_denial() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "release-after-shutdown");
    let mut connection = db(&f);
    let tx = connection.transaction().unwrap();
    super::execution::mark_shutdown_intent(&tx).unwrap();
    tx.commit().unwrap();
    f.store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::ReleaseNetworkDenied,
            confirmed(&attempt),
        ))
        .unwrap();
    let row = facts(&f, &job);
    assert_eq!(row.0, "interrupted");
    assert_eq!(row.2.as_deref(), Some("engine_shutdown"));
}

#[test]
fn each_typed_end_finalizes_running_work_with_its_safe_outcome_and_releases_on_confirmation() {
    let f = Fixture::new();
    for (i, (end, state, code)) in [
        (
            AttemptEnd::DeadlineExceeded,
            "failed",
            "execution_deadline_exceeded",
        ),
        (AttemptEnd::ProtocolError, "failed", "worker_protocol_error"),
        (AttemptEnd::LaunchFailed, "failed", "worker_launch_failed"),
        (AttemptEnd::WorkerFailed, "failed", "worker_failed"),
        (
            AttemptEnd::CleanupUnconfirmed,
            "failed",
            "cleanup_unconfirmed",
        ),
        (
            AttemptEnd::Stopped(StopIntent::EngineShutdown),
            "interrupted",
            "engine_shutdown",
        ),
        // Publication refusals after confirmed cleanup.
        (
            AttemptEnd::ResultValidationFailed,
            "failed",
            "result_validation_failed",
        ),
        (
            AttemptEnd::ResultStorageFailed,
            "failed",
            "result_storage_failed",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (job, attempt) = running(&f, &format!("end-{i}"));
        let before = event_count(&f, &job);
        let receipt = f
            .store
            .finalize_attempt(finalization(&attempt, end, confirmed(&attempt)))
            .unwrap();
        assert_eq!(receipt.path, FinalizationPath::Finalized);
        assert_eq!(
            (receipt.receipt.snapshot_revision, receipt.receipt.changed),
            (3, true)
        );
        assert_eq!(
            facts(&f, &job),
            (
                state.into(),
                state.into(),
                Some(code.into()),
                "confirmed".into(),
                None,
                "confirmed".into(),
                3
            ),
            "{end:?}"
        );
        // One revision, one event, reservations released, live timing gone.
        assert_eq!(event_count(&f, &job), before + 1);
        assert_eq!(held(&f, &attempt), 0);
        assert!(matches!(
            f.store.attempt_timing(attempt.attempt_id.clone()),
            Err(CoreError::NotFound)
        ));
        // The public read agrees.
        let snapshot = f
            .store
            .execution_job_snapshot(f.auth.clone(), job.clone())
            .unwrap();
        assert_eq!(snapshot.summary.outcome.unwrap().code, code);
    }
}

#[test]
fn cleanup_fault_keeps_holds_until_the_cleanup_writer_confirms_and_repeats_are_idempotent() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "fault");
    f.store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::WorkerFailed,
            AttemptCleanup::Fault("cleanup_deadline"),
        ))
        .unwrap();
    let after = facts(&f, &job);
    assert_eq!(
        (after.0.as_str(), after.3.as_str(), after.4.as_deref()),
        ("failed", "fault", Some("cleanup_deadline"))
    );
    assert_eq!(held(&f, &attempt), 1);
    // The live record stays until cleanup is reconciled.
    assert!(f.store.attempt_timing(attempt.attempt_id.clone()).is_ok());
    // An identical repeat writes nothing; another outcome conflicts.
    let repeat = f
        .store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::WorkerFailed,
            AttemptCleanup::Fault("cleanup_deadline"),
        ))
        .unwrap();
    assert!(!repeat.receipt.changed);
    assert!(matches!(
        f.store.finalize_attempt(finalization(
            &attempt,
            AttemptEnd::DeadlineExceeded,
            confirmed(&attempt)
        )),
        Err(CoreError::Conflict)
    ));
    assert_eq!(facts(&f, &job), after);
    // Later established termination: the outcome stays failed.
    f.store
        .record_attempt_cleanup(CleanupReport {
            attempt: attempt.clone(),
            outcome: CleanupOutcome::Confirmed(evidence(&attempt)),
        })
        .unwrap();
    let last = facts(&f, &job);
    assert_eq!(
        (last.0.as_str(), last.2.as_deref(), last.3.as_str()),
        ("failed", Some("worker_failed"), "confirmed")
    );
    assert_eq!(held(&f, &attempt), 0);
}

#[test]
fn committed_user_cancellation_wins_over_a_later_failure_finalization() {
    let f = Fixture::new();
    let auth = authorize(&f);
    let (job, attempt) = running(&f, "canceled");
    f.store.cancel_execution_job(auth, job.clone()).unwrap();
    let receipt = f
        .store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::DeadlineExceeded,
            confirmed(&attempt),
        ))
        .unwrap();
    assert_eq!(receipt.path, FinalizationPath::Cancellation);
    let after = facts(&f, &job);
    assert_eq!(
        (after.0.as_str(), after.2.as_deref(), after.3.as_str()),
        ("canceled", None, "confirmed")
    );
    // A repeat on the canceled job is an idempotent cancellation-path repeat.
    let repeat = f
        .store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::Stopped(StopIntent::UserCancel),
            confirmed(&attempt),
        ))
        .unwrap();
    assert_eq!(
        (repeat.path, repeat.receipt.changed),
        (FinalizationPath::Cancellation, false)
    );
}

#[test]
fn stale_identity_user_stop_on_running_work_and_unsafe_codes_reject_without_writing() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "source");
    let before = (facts(&f, &job), event_count(&f, &job));
    let mut wrong = attempt.clone();
    wrong.session_id = "ses_0123456789abcdef0123456789abcdef".into();
    let rejected = [
        finalization(&wrong, AttemptEnd::WorkerFailed, confirmed(&attempt)),
        finalization(
            &attempt,
            AttemptEnd::Stopped(StopIntent::UserCancel),
            confirmed(&attempt),
        ),
        finalization(
            &attempt,
            AttemptEnd::WorkerFailed,
            AttemptCleanup::Fault("C:\\Users\\path"),
        ),
    ];
    for f_ in rejected {
        assert!(matches!(
            f.store.finalize_attempt(f_),
            Err(CoreError::Conflict)
        ));
    }
    assert_eq!((facts(&f, &job), event_count(&f, &job)), before);
    assert_eq!(held(&f, &attempt), 1);
}

#[test]
fn coalesced_observations_persist_phase_and_known_progress_for_running_work_only() {
    let f = Fixture::new();
    let auth = authorize(&f);
    let (job, attempt) = running(&f, "observed");
    let observe = |phase, progress: Option<(&'static str, f64)>| {
        f.store.record_attempt_observation(AttemptObservation {
            attempt: attempt.clone(),
            update: ObservationUpdate {
                phase,
                progress: progress.map(|(stage, fraction)| KnownProgress {
                    stage: std::borrow::Cow::Borrowed(stage),
                    fraction,
                }),
            },
        })
    };
    let r = observe(AttemptPhase::Executing, Some(("copy", 0.25))).unwrap();
    assert_eq!((r.snapshot_revision, r.changed), (3, true));
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert_eq!(snapshot.summary.phase, "executing");
    let progress = snapshot.summary.progress.unwrap();
    assert_eq!((progress.stage.as_str(), progress.fraction), ("copy", 0.25));
    // The same snapshot again writes nothing.
    assert!(
        !observe(AttemptPhase::Executing, Some(("copy", 0.25)))
            .unwrap()
            .changed
    );
    // Unknown progress persists as null, never a guess.
    observe(AttemptPhase::Executing, None).unwrap();
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert_eq!(snapshot.summary.progress, None);
    // Invalid values reject before the actor.
    for bad in [("copy", 1.5), ("copy", f64::NAN), ("Bad Stage", 0.5)] {
        assert!(matches!(
            observe(AttemptPhase::Executing, Some(bad)),
            Err(CoreError::Conflict)
        ));
    }
    // Once cancellation is committed, progress cannot overwrite it.
    f.store.cancel_execution_job(auth, job.clone()).unwrap();
    let canceled = facts(&f, &job);
    assert!(matches!(
        observe(AttemptPhase::Executing, Some(("copy", 0.9))),
        Err(CoreError::Conflict)
    ));
    assert_eq!(facts(&f, &job), canceled);
}

#[test]
fn ad04_wall_time_edits_cannot_move_the_store_owned_deadline() {
    let f = Fixture::new();
    let mut req = f.request(&f.capture());
    req.execution.timeout_ms = Some(60_000);
    let accepted = f
        .store
        .accept_execution_job(
            f.auth.clone(),
            IdempotencyKey::parse("wall-clock").unwrap(),
            req.clone(),
            f.candidate(&req),
        )
        .unwrap();
    let record = dispatch(&f, &accepted.job_id);
    let original = record.timing.deadline().unwrap();
    // Diagnostic wall readings jump backward and forward.
    for wall in [0_i64, 4_102_444_800_000, 1] {
        db(&f)
            .execute(
                "UPDATE job_attempts SET dispatched_at_ms=?2 WHERE attempt_id=?1",
                rusqlite::params![record.attempt_id, wall],
            )
            .unwrap();
        let timing = f.store.attempt_timing(record.attempt_id.clone()).unwrap();
        assert!(Arc::ptr_eq(&timing, &record.timing));
        assert_eq!(timing.deadline(), Some(original));
        assert!(!timing.expired());
    }
}

#[test]
fn ad05_restart_never_recreates_a_live_timer_or_accepts_a_late_outcome() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "restart");
    let f = reopen(f);
    // No live record exists, so no supervisor can be given one.
    assert!(matches!(
        f.store.attempt_timing(attempt.attempt_id.clone()),
        Err(CoreError::NotFound)
    ));
    let interrupted = facts(&f, &job);
    assert_eq!(interrupted.2.as_deref(), Some("engine_restarted"));
    // A late outcome from the previous run cannot replace the interruption.
    assert!(matches!(
        f.store.finalize_attempt(finalization(
            &attempt,
            AttemptEnd::WorkerFailed,
            confirmed(&attempt)
        )),
        Err(CoreError::Conflict)
    ));
    assert_eq!(facts(&f, &job), interrupted);
    assert_eq!(held(&f, &attempt), 1);
}

fn stored_findings(f: &Fixture, job: &JobId) -> (Option<String>, Option<String>) {
    db(f)
        .query_row(
            "SELECT e.validation_findings_json,a.validation_findings_json
             FROM job_execution e JOIN job_attempts a USING(job_id) WHERE e.job_id=?1",
            [job.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

#[test]
fn validation_findings_persist_and_surface_only_when_present() {
    let f = Fixture::new();
    let findings = vec![
        dissect3d_api::ValidationFinding {
            severity: "error".into(),
            code: "degenerate_geometry".into(),
            component_id: Some("part_1".into()),
            part_index: Some(1),
        },
        dissect3d_api::ValidationFinding {
            severity: "warning".into(),
            code: "thin_part".into(),
            component_id: None,
            part_index: None,
        },
    ];
    let (job, attempt) = running(&f, "findings");
    let mut report = finalization(
        &attempt,
        AttemptEnd::ResultValidationFailed,
        confirmed(&attempt),
    );
    report.validation_findings = ValidationFindings::new(findings.clone()).unwrap();
    f.store.finalize_attempt(report).unwrap();
    let (job_json, attempt_json) = stored_findings(&f, &job);
    assert!(job_json.is_some());
    assert_eq!(job_json, attempt_json);
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert_eq!(snapshot.validation_findings, findings);
    let outcome = snapshot.summary.outcome.clone().unwrap();
    assert_eq!(
        (outcome.code.as_str(), outcome.retryable),
        ("result_validation_failed", true)
    );
    assert!(
        serde_json::to_value(&snapshot)
            .unwrap()
            .get("validation_findings")
            .is_some()
    );

    // No findings: both columns stay NULL and the key is omitted.
    let (job, attempt) = running(&f, "no-findings");
    f.store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::ResultValidationFailed,
            confirmed(&attempt),
        ))
        .unwrap();
    assert_eq!(stored_findings(&f, &job), (None, None));
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert!(snapshot.validation_findings.is_empty());
    assert!(
        serde_json::to_value(&snapshot)
            .unwrap()
            .get("validation_findings")
            .is_none()
    );
}

#[test]
fn invalid_validation_findings_leave_attempt_and_store_untouched() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "invalid-findings");
    let before = facts(&f, &job);
    let before_holds = held(&f, &attempt);
    let before_events = event_count(&f, &job);
    let mut report = finalization(
        &attempt,
        AttemptEnd::ResultValidationFailed,
        confirmed(&attempt),
    );
    report.validation_findings =
        ValidationFindings::from_invalid_test_input(vec![dissect3d_api::ValidationFinding {
            severity: "error".into(),
            code: "x".repeat(129),
            component_id: None,
            part_index: None,
        }]);
    assert!(matches!(
        f.store.finalize_attempt(report),
        Err(CoreError::Conflict)
    ));
    assert_eq!(facts(&f, &job), before);
    assert_eq!(held(&f, &attempt), before_holds);
    assert_eq!(stored_findings(&f, &job), (None, None));
    assert_eq!(event_count(&f, &job), before_events);
}

/// Both offline failure codes are terminal, forbid linked retries and publish
/// nothing.
#[test]
fn offline_failures_fail_without_retry_or_publication() {
    let f = Fixture::new();
    for (key, end, code) in [
        ("denied", AttemptEnd::NetworkDenied, "network_denied"),
        (
            "missing",
            AttemptEnd::OfflineDependencyMissing,
            "offline_dependency_missing",
        ),
    ] {
        let (job, attempt) = running(&f, key);
        f.store
            .finalize_attempt(finalization(&attempt, end, confirmed(&attempt)))
            .unwrap();
        let (state, attempt_state, outcome, ..) = facts(&f, &job);
        assert_eq!(
            (state.as_str(), attempt_state.as_str(), outcome.as_deref()),
            ("failed", "failed", Some(code))
        );
        let summary = f
            .store
            .execution_job_snapshot(f.auth.clone(), job)
            .unwrap()
            .summary;
        assert!(summary.result_ids.is_empty());
        let outcome = summary.outcome.unwrap();
        assert_eq!((outcome.code.as_str(), outcome.retryable), (code, false));
    }
}

#[test]
fn an_undeclared_cpu_fallback_fails_without_retry() {
    let f = Fixture::new();
    let (job, attempt) = running(&f, "fallback");
    f.store
        .finalize_attempt(finalization(
            &attempt,
            AttemptEnd::UndeclaredCpuFallback,
            confirmed(&attempt),
        ))
        .unwrap();
    assert_eq!(
        facts(&f, &job),
        (
            "failed".into(),
            "failed".into(),
            Some("undeclared_cpu_fallback".into()),
            "confirmed".into(),
            None,
            "confirmed".into(),
            3
        )
    );
    let snapshot = f
        .store
        .execution_job_snapshot(f.auth.clone(), job.clone())
        .unwrap();
    assert!(snapshot.summary.result_ids.is_empty());
    let outcome = snapshot.summary.outcome.unwrap();
    assert_eq!(
        (outcome.code.as_str(), outcome.retryable),
        ("undeclared_cpu_fallback", false)
    );
    // `AttemptEnd` stays `Copy` with the new variant.
    let end = AttemptEnd::UndeclaredCpuFallback;
    let copied = end;
    assert_eq!(end, copied);
}
