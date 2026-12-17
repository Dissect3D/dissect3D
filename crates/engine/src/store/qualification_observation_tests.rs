#![expect(clippy::unwrap_used, reason = "Store fixture assertions")]

use super::execution_page_tests::reopen;
use super::launch_identity_tests::{evidence, launch_identity, launched};
use super::retry_tests::{accept, authorize, db, dispatch};
use super::*;
use crate::cleanup_proof::NeverLaunched;
use crate::domain::attempt_outcome::{AttemptEnd, StopIntent};
use crate::domain::qualification_observation::{
    AdapterIdentity, CandidateIdentity, CollectedObservation, NativeCleanupObservation,
    QualificationTarget,
};
use crate::store::cleanup::{AttemptRef, CleanupOutcome, CleanupReport};
use crate::store::finalize::{AttemptCleanup, AttemptFinalization};
use crate::store::launch_identity::LaunchRecord;
use serde_json::Value;

fn read(fixture: &Fixture, job: &JobId) -> Value {
    let bytes = fixture
        .store
        .qualification_observation(authorize(fixture), job.clone())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn stage(
    fixture: &Fixture,
    attempt: &AttemptRef,
    asset_digests: Vec<String>,
) -> Result<(), CoreError> {
    fixture.store.stage_qualification_observation(
        LaunchRecord {
            attempt: attempt.clone(),
            identity: launch_identity(attempt),
        },
        CollectedObservation {
            target: QualificationTarget {
                candidate: CandidateIdentity {
                    catalog_revision: "1".repeat(64),
                    support_ref: "support@1.0".into(),
                    support_doc_sha256: "2".repeat(64),
                    runtime_ref: "runtime@1.0".into(),
                    runtime_doc_sha256: "3".repeat(64),
                    variant: "fp16".into(),
                    task_id: "task".into(),
                    task_version: "1.0".into(),
                    adapter: AdapterIdentity {
                        id: "adapter".into(),
                        revision: "1".into(),
                        sha256: "4".repeat(64),
                        interface_version: "1.0".into(),
                    },
                    asset_digests,
                    runtime_component_digests: vec![],
                    worker_build_sha256: "5".repeat(64),
                },
                host_scope: None,
            },
            offline_guard: None,
            cancel_acknowledged: true,
            native_cleanup: NativeCleanupObservation::LIVE,
            complete: true,
            reclamation_window: Duration::from_secs(30),
        },
        Instant::now() + Duration::from_secs(2),
    )
}

fn finalize(fixture: &Fixture, attempt: &AttemptRef, end: AttemptEnd, cleanup: AttemptCleanup) {
    fixture
        .store
        .finalize_attempt(AttemptFinalization {
            attempt: attempt.clone(),
            end,
            cleanup,
            validation_findings: Default::default(),
        })
        .unwrap();
}

#[test]
fn qualification_observation_waits_for_late_cancellation_commit_and_clears_on_reopen() {
    let fixture = Fixture::new();
    let job = accept(&fixture, "qualification-late").job_id;
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "not_launched");
    let attempt = AttemptRef::from(&launched(&fixture, &job));
    stage(&fixture, &attempt, vec![]).unwrap();
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "in_progress");
    fixture
        .store
        .cancel_execution_job(authorize(&fixture), job.clone())
        .unwrap();
    finalize(
        &fixture,
        &attempt,
        AttemptEnd::Stopped(StopIntent::UserCancel),
        AttemptCleanup::Fault("reclamation_unconfirmed"),
    );
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "in_progress");
    fixture
        .store
        .record_attempt_cleanup(CleanupReport {
            attempt: attempt.clone(),
            outcome: CleanupOutcome::Confirmed(evidence(&attempt)),
        })
        .unwrap();
    let retained = read(&fixture, &job);
    assert_eq!(retained["available"], true);
    assert_eq!(retained["observation"]["attempt_id"], attempt.attempt_id);
    assert_eq!(retained["observation"]["cancel_acknowledged"], true);
    assert!(stage(&fixture, &attempt, vec![]).is_err());
    assert_eq!(read(&fixture, &job), retained);
    let fixture = reopen(fixture);
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "not_retained");
}

#[test]
fn qualification_observation_distinguishes_typed_never_launched_and_oversized() {
    let fixture = Fixture::new();
    let job = accept(&fixture, "qualification-never").job_id;
    let attempt = AttemptRef::from(&dispatch(&fixture, &job));
    finalize(
        &fixture,
        &attempt,
        AttemptEnd::LaunchFailed,
        AttemptCleanup::NeverLaunched(NeverLaunched::for_test(&attempt.attempt_id)),
    );
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "not_launched");

    let job = accept(&fixture, "qualification-oversized").job_id;
    let attempt = AttemptRef::from(&launched(&fixture, &job));
    stage(
        &fixture,
        &attempt,
        (0..1024).map(|digest| format!("{digest:064x}")).collect(),
    )
    .unwrap();
    finalize(
        &fixture,
        &attempt,
        AttemptEnd::WorkerFailed,
        AttemptCleanup::Confirmed(evidence(&attempt)),
    );
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "not_retained");
}

#[test]
fn qualification_observation_is_withheld_if_terminal_write_fails() {
    let fixture = Fixture::new();
    let job = accept(&fixture, "qualification-rollback").job_id;
    let attempt = AttemptRef::from(&launched(&fixture, &job));
    stage(&fixture, &attempt, vec![]).unwrap();
    db(&fixture)
        .execute_batch(
            "CREATE TRIGGER refuse_terminal BEFORE UPDATE OF state ON job_execution
         WHEN NEW.state = 'failed' BEGIN SELECT RAISE(ABORT, 'fixture refusal'); END;",
        )
        .unwrap();
    let result = fixture.store.finalize_attempt(AttemptFinalization {
        attempt: attempt.clone(),
        end: AttemptEnd::WorkerFailed,
        cleanup: AttemptCleanup::Confirmed(evidence(&attempt)),
        validation_findings: Default::default(),
    });
    assert!(matches!(result, Err(CoreError::StoreUnavailable)));
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "in_progress");
    db(&fixture)
        .execute_batch("DROP TRIGGER refuse_terminal")
        .unwrap();
    finalize(
        &fixture,
        &attempt,
        AttemptEnd::WorkerFailed,
        AttemptCleanup::Confirmed(evidence(&attempt)),
    );
    assert_eq!(read(&fixture, &job)["unavailable_reason"], "not_retained");
}
