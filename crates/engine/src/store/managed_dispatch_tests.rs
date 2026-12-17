//! Deterministic ordering controls for the Store's managed dispatch boundary.
#![expect(clippy::unwrap_used, reason = "isolated Store test setup")]

use super::finalize_tests::install_model_check;
use super::launch_identity_tests::{evidence as cleanup_evidence, record_launch};
use super::retry_tests::{accept, db};
use super::*;
use crate::cleanup_proof::NeverLaunched;
use crate::credentials::ScopeBundle;
use crate::domain::attempt_outcome::AttemptEnd;
use crate::domain::preparation::{
    DispatchReadinessWitness, ReadinessRecord, ReadinessScopeV2, ReadinessStatus,
    ResolvedPreparationTarget, StoredReadinessScope,
};
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, SampledMemory};
use crate::store::allocations::DispatchEvidence;
use crate::store::cleanup::AttemptRef;
use crate::store::execution::DispatchRecord;
use crate::store::finalize::{AttemptCleanup, AttemptFinalization};
use crate::store::preparation::{OperationUpdate, VerificationSettlement};
use dissect3d_api::{
    AcceleratorKind, JobId, PreparationOperationKind as Kind, PreparationOperationPhase as Phase,
    ResolvedJob,
};
use std::time::Instant;

const DEVICE: &str = "GPU-00000000-0000-4000-8000-000000000001";
const REVISION: &str = "managed-test-catalog";

fn managed_candidate(f: &Fixture, job: &JobId, scope: Option<&ReadinessScopeV2>) -> ResolvedJob {
    let db = db(f);
    let mut resolved: ResolvedJob = db
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |row| row.get::<_, String>(0),
        )
        .map(|json| serde_json::from_str(&json).unwrap())
        .unwrap();
    resolved.evidence_scope = "input-admission".into();
    if let Some(scope) = scope {
        let key = f.store.installation_hmac_key().unwrap();
        resolved.readiness.check_id = "check_original".into();
        resolved.readiness.fingerprint = scope
            .fingerprint(&resolved.readiness.integrity_sha256, &key)
            .unwrap();
    }
    db.execute(
        "UPDATE jobs SET resolved_json=?2 WHERE job_id=?1",
        rusqlite::params![job.as_str(), serde_json::to_string(&resolved).unwrap()],
    )
    .unwrap();
    resolved
}

fn request(job_id: JobId, resolved: &ResolvedJob) -> execution::DispatchRequest {
    execution::DispatchRequest {
        job_id,
        expected_revision: 1,
        resolved_json: serde_json::to_string(resolved).unwrap(),
        resources: vec!["cuda:0".into()],
    }
}

fn evidence(resolved: &ResolvedJob) -> DispatchEvidence {
    let now = Instant::now();
    DispatchEvidence {
        model_id: resolved.selection.support_id.clone(),
        sample: DeviceSample {
            device_id: "cuda:0".into(),
            memory: SampledMemory::Discrete {
                physical_id: PhysicalDeviceId::parse(DEVICE).unwrap(),
                total_bytes: 1000,
                free_bytes: 500,
            },
            started: now,
            observed: now,
        },
        deadline: now + Duration::from_secs(10),
        required_bytes: None,
        tracked_on_device: 0,
    }
}

#[test]
fn managed_dispatch_without_an_engine_readiness_witness_cannot_commit() {
    let f = Fixture::new();
    let job = accept(&f, "dispatch-without-readiness").job_id;
    let resolved = managed_candidate(&f, &job, None);
    assert!(matches!(
        f.store
            .dispatch_attempt_with_evidence(request(job, &resolved), evidence(&resolved)),
        Err(CoreError::Conflict)
    ));
    let attempts: i64 = db(&f)
        .query_row("SELECT count(*) FROM job_attempts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(attempts, 0);
}

struct ManagedJob {
    f: Fixture,
    job: JobId,
    resolved: ResolvedJob,
    target: ResolvedPreparationTarget,
    scope: ReadinessScopeV2,
    ready: ReadinessRecord,
    verifier: AuthContext,
}

impl ManagedJob {
    fn new() -> Self {
        let f = Fixture::new();
        let job = accept(&f, "managed-dispatch").job_id;
        let scope = ReadinessScopeV2 {
            scope_version: 2,
            os: "windows".into(),
            os_build: "19045.6466".into(),
            arch: "x86_64".into(),
            active_kit_version: "1.3".into(),
            accelerator_kind: AcceleratorKind::Cuda,
            selected_ordinal: "cuda:0".into(),
            driver_scope: Some("552.0".into()),
            keyed_physical_device_hmac: f
                .store
                .installation_hmac_key()
                .unwrap()
                .bind_device(AcceleratorKind::Cuda, DEVICE)
                .unwrap(),
        };
        let mut resolved = managed_candidate(&f, &job, Some(&scope));
        let (target, mut ready) =
            install_model_check(&f, &resolved.selection, &resolved.readiness, REVISION, None);
        ready.check_id = "check_scoped_admission".into();
        ready.scope = Some(StoredReadinessScope::V2(scope.clone()));
        ready.checked_at_ms = 2;
        f.store.record_preparation_readiness(ready.clone()).unwrap();
        resolved.readiness.check_id = ready.check_id.clone();
        db(&f)
            .execute(
                "UPDATE jobs SET resolved_json=?2 WHERE job_id=?1",
                rusqlite::params![job.as_str(), serde_json::to_string(&resolved).unwrap()],
            )
            .unwrap();
        let identity = f.store.identity().unwrap();
        let (client_id, token_digest) = fixture_credentials();
        f.store
            .authorize_scopes(
                reauthorization::VerifiedAuthorization {
                    owner: current_owner_identity().unwrap(),
                    installation_id: identity.installation_id,
                    instance_id: identity.instance_id,
                    client_id: client_id.clone(),
                    token_digest: token_digest.clone(),
                    authorization_id: "aut_22222222222222222222222222222222".into(),
                },
                &[ScopeBundle::Preparation],
            )
            .unwrap();
        let verifier = f.store.authenticate(client_id, token_digest).unwrap();
        Self {
            f,
            job,
            resolved,
            target,
            scope,
            ready,
            verifier,
        }
    }

    fn verify(&self, check_id: &str, valid: bool, scope: ReadinessScopeV2) {
        let op = self
            .f
            .store
            .accept_preparation_operation(
                self.verifier.clone(),
                IdempotencyKey::parse(check_id).unwrap(),
                Kind::ModelsVerify,
                self.target.clone(),
                None,
            )
            .unwrap()
            .operation_id;
        self.f
            .store
            .update_preparation_phase(
                op.clone(),
                OperationUpdate {
                    phase: Phase::Verifying,
                    findings: vec![],
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
        let mut record = self.ready.clone();
        record.check_id = check_id.into();
        record.scope = Some(StoredReadinessScope::V2(scope));
        record.status = if valid {
            ReadinessStatus::Ready
        } else {
            ReadinessStatus::Invalid
        };
        self.f
            .store
            .settle_preparation_verification(
                record,
                VerificationSettlement {
                    operation_id: op,
                    error: (!valid).then_some(ErrorCode::IntegrityCheckFailed),
                },
            )
            .unwrap();
    }

    fn witness(&self) -> Arc<DispatchReadinessWitness> {
        let checks = self
            .f
            .store
            .query_dispatch_verification(
                self.target.clone(),
                REVISION.into(),
                self.resolved.readiness.clone(),
            )
            .unwrap()
            .unwrap();
        Arc::new(DispatchReadinessWitness {
            original_check_id: checks.original.check_id,
            selected_check_id: checks.selected.check_id,
            selected_sequence: Some(checks.sequence),
            configuration_id: checks.selected.configuration_id,
            catalog_revision: REVISION.into(),
            realization_id: self.resolved.readiness.runtime_realization.clone(),
            realization_digest: self.resolved.readiness.integrity_sha256.clone(),
            scope_digest: checks.selected.fingerprint,
            scope: checks.selected.scope.unwrap(),
            target: self.target.clone(),
        })
    }

    fn dispatch(&self, proof: Arc<DispatchReadinessWitness>) -> Result<DispatchRecord, CoreError> {
        self.f.store.dispatch_managed_attempt(
            request(self.job.clone(), &self.resolved),
            Some(Box::new(evidence(&self.resolved))),
            proof,
        )
    }

    fn bind(&self, attempt: &DispatchRecord) -> Result<(), CoreError> {
        self.f.store.bind_dispatched_preparation_refs(
            attempt,
            self.target.clone(),
            self.resolved.readiness.clone(),
            Some(self.scope.clone()),
        )
    }

    fn results(&self) -> i64 {
        db(&self.f)
            .query_row("SELECT count(*) FROM results", [], |row| row.get(0))
            .unwrap()
    }

    fn state(&self) -> (String, i64, i64, i64, i64, i64) {
        db(&self.f)
            .query_row(
                "SELECT state,snapshot_revision, (SELECT count(*) FROM job_attempts),
                (SELECT count(*) FROM accelerator_allocations),
                (SELECT count(*) FROM resource_reservations WHERE NOT released),
                (SELECT count(*) FROM job_events)
             FROM job_execution WHERE job_id=?1",
                [self.job.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap()
    }
}

#[test]
fn supersession_before_dispatch_produces_no_durable_attempt_or_event() {
    use crate::execution::scheduler::{Eligibility, dispatch_turn};

    for valid in [true, false] {
        let run = ManagedJob::new();
        run.verify("check_eligible", true, run.scope.clone());
        let chosen = run.witness();
        let before = run.state();
        // Commit the intervening verification after selection has returned
        // and before submitting the dispatch transaction to the actor.
        let turn = dispatch_turn(
            &run.f.store,
            |_| {
                run.verify("check_newer", valid, run.scope.clone());
                Eligibility::Managed {
                    resources: vec!["cuda:0".into()],
                    evidence: Some(Box::new(evidence(&run.resolved))),
                    witness: chosen.clone(),
                }
            },
            1,
        );
        assert!(turn.dispatched.is_empty());
        assert!(turn.stopped.is_none());
        assert_eq!(run.state(), before);
        assert_eq!(before, ("queued".into(), 1, 0, 0, 0, 0));
        if !valid {
            run.verify("check_restored", true, run.scope.clone());
        }
        assert!(run.dispatch(run.witness()).is_ok());
    }
}

#[test]
fn pre_bind_supersession_preserves_the_duplicate_record_and_refuses_launch() {
    for valid in [true, false] {
        let run = ManagedJob::new();
        run.verify("check_dispatched", true, run.scope.clone());
        let chosen = run.witness();
        let dispatch = run.dispatch(chosen.clone()).unwrap();
        let committed = run.state();
        run.verify("check_pre_bind", valid, run.scope.clone());
        let replacement = if valid { run.witness() } else { chosen.clone() };
        let duplicate = run.dispatch(replacement).unwrap();
        assert_eq!(duplicate.attempt_id, dispatch.attempt_id);
        assert!(Arc::ptr_eq(&duplicate.timing, &dispatch.timing));
        assert_eq!(duplicate.readiness_witness, Some(chosen));
        assert_eq!(run.state(), committed);
        assert_eq!(run.bind(&duplicate), Err(CoreError::Conflict));
        let failed = run
            .f
            .store
            .finalize_attempt(AttemptFinalization {
                attempt: AttemptRef::from(&dispatch),
                end: AttemptEnd::LaunchFailed,
                cleanup: AttemptCleanup::NeverLaunched(NeverLaunched::for_test(
                    &dispatch.attempt_id,
                )),
                validation_findings: Default::default(),
            })
            .unwrap();
        assert!(failed.receipt.changed);
        assert_eq!(run.state(), ("failed".into(), 3, 1, 1, 0, 2));
        let committed_launches: i64 = db(&run.f)
            .query_row(
                "SELECT count(*) FROM job_attempts WHERE native_identity_json IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(committed_launches, 0);
        assert_eq!(run.results(), 0);
    }
}

#[test]
fn post_bind_supersession_keeps_launch_and_attributes_only_the_bound_scope() {
    for (different_scope, offline_missing, valid) in [
        (false, true, true),
        (true, true, true),
        (false, false, true),
        (false, false, false),
    ] {
        let run = ManagedJob::new();
        run.verify("check_bound", true, run.scope.clone());
        let dispatch = run.dispatch(run.witness()).unwrap();
        run.bind(&dispatch).unwrap();
        let mut scope = run.scope.clone();
        if different_scope {
            scope.active_kit_version = "1.4".into();
        }
        // The fixture deliberately keeps the fingerprint unchanged even
        // when it plants a contradictory structured scope.
        run.verify("check_after_bind", valid, scope);
        record_launch(&run.f, &dispatch);
        let attempt = AttemptRef::from(&dispatch);
        let cleanup = cleanup_evidence(&attempt).with_reclamation(evidence(&run.resolved).sample);
        run.f
            .store
            .finalize_attempt(AttemptFinalization {
                attempt,
                end: if offline_missing {
                    AttemptEnd::OfflineDependencyMissing
                } else {
                    AttemptEnd::NetworkDenied
                },
                cleanup: AttemptCleanup::Confirmed(cleanup),
                validation_findings: Default::default(),
            })
            .unwrap();
        assert_eq!(run.state(), ("failed".into(), 3, 1, 1, 0, 2));
        assert_eq!(run.results(), 0);
        let current = run
            .f
            .store
            .query_latest_readiness(run.ready.configuration_id.clone())
            .unwrap()
            .unwrap();
        if offline_missing && !different_scope {
            assert_eq!(current.status, ReadinessStatus::Invalid);
            assert_eq!(current.check_id, format!("offline_{}", dispatch.attempt_id));
        } else {
            assert_eq!(current.ready_and_fresh(), valid);
            assert_eq!(current.check_id, "check_after_bind");
        }
        let db = db(&run.f);
        let recorded: String = db
            .query_row("SELECT resolved_json FROM jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(recorded, dispatch.resolved_json);
        assert_eq!(recorded, serde_json::to_string(&run.resolved).unwrap());
        let bound_history: i64 = db.query_row(
            "SELECT count(*) FROM readiness_records WHERE check_id='check_bound' AND json_extract(record_json,'$.status')='ready'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(bound_history, 1);
    }
}
