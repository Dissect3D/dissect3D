//! Publication takes one candidate from confirmed cleanup to one outcome.
//!
//! Order: capture through the retained staging handle, verify the captured
//! input snapshot, validate independently, prepare durably and privately,
//! then ask the Store to commit. Only that commit succeeds a job. Every other
//! path ends the attempt through finalization with the same native cleanup
//! witness:
//! - an attempt deadline passed at any step: `execution_deadline_exceeded`;
//! - the candidate was refused, including by validation's own time bound:
//!   `result_validation_failed`;
//! - engine capture, input integrity, preparation or commit storage failed
//!   with no committed result: `result_storage_failed`;
//! - committed cancellation or the shutdown barrier won: their own
//!   transitions (`canceled`, `interrupted`).
//!
//! An uncertain commit is reconciled by reading the committed result for the
//! attempt. Failure is recorded only once that read proves nothing
//! committed. When neither commit nor finalization can be established, the
//! outcome is `Uncertain` and restart recovery reconciles it; nothing is
//! guessed. The whole sequence runs on one blocking task that owns its
//! inputs, so a caller that stops waiting cancels none of it.
use super::PublicationError;
use super::capture::{
    VerifiedAttemptInput, capture_candidate, capture_part_set_candidate, verified_input,
    verified_part_set_inputs,
};
use super::storage::{ResultLedger, prepare_validated_publication};
use super::validator::{CapturedCandidate, ValidationContext};
use crate::CoreError;
use crate::domain::adapter_platform::{PartSetPublishContext, ValidationFindings};
use crate::domain::attempt_outcome::{AttemptEnd, StopIntent};
#[cfg(feature = "test-support")]
use crate::domain::conformance::{AttemptEvidence, AttemptFact, EvidenceObserver};
#[cfg(feature = "test-support")]
use crate::store::cleanup::conformance_launch_id;
use crate::store::cleanup::{AttemptRef, CleanupEvidence};
use crate::store::execution::DispatchRecord;
use crate::store::finalize::{AttemptCleanup, AttemptFinalization, FinalizationReceipt};
use crate::store::results_commit::{
    CommitOutcome, CommitRefusal, PublicationCommit, PublicationReceipt,
};
#[cfg(test)]
use crate::support::task_registry;
use crate::support::task_registry::TaskBinding;
use crate::worker_protocol::CandidateReport;
use dissect3d_platform::{AttemptRoot, OwnedRoot};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Preparation bound for an attempt without an execution deadline. It is a
/// finite engineering default, not a measured capacity claim.
const UNTIMED_PREPARATION_BUDGET: Duration = Duration::from_secs(30);

/// The Store operations publication needs beyond its storage ledger.
pub(crate) trait PublicationStore: ResultLedger {
    fn commit(&self, commit: PublicationCommit) -> Result<CommitOutcome, CoreError>;
    fn committed_for(&self, attempt_id: &str) -> Result<Option<PublicationReceipt>, CoreError>;
    fn finalize(&self, finalization: AttemptFinalization)
    -> Result<FinalizationReceipt, CoreError>;
}

impl PublicationStore for crate::Store {
    fn commit(&self, commit: PublicationCommit) -> Result<CommitOutcome, CoreError> {
        self.commit_publication(commit)
    }
    fn committed_for(&self, attempt_id: &str) -> Result<Option<PublicationReceipt>, CoreError> {
        self.publication_for_attempt(attempt_id.to_owned())
    }
    fn finalize(
        &self,
        finalization: AttemptFinalization,
    ) -> Result<FinalizationReceipt, CoreError> {
        self.finalize_attempt(finalization)
    }
}

impl<S: PublicationStore + ?Sized> PublicationStore for Arc<S> {
    fn commit(&self, commit: PublicationCommit) -> Result<CommitOutcome, CoreError> {
        (**self).commit(commit)
    }
    fn committed_for(&self, attempt_id: &str) -> Result<Option<PublicationReceipt>, CoreError> {
        (**self).committed_for(attempt_id)
    }
    fn finalize(
        &self,
        finalization: AttemptFinalization,
    ) -> Result<FinalizationReceipt, CoreError> {
        (**self).finalize(finalization)
    }
}

/// Everything one publication owns: the attempt, its untrusted report, the
/// native cleanup witness, the retained staging folder and a fresh reader
/// of the captured input snapshot.
pub(crate) struct PublishRequest {
    pub(crate) dispatch: DispatchRecord,
    pub(crate) report: CandidateReport,
    pub(crate) cleanup: CleanupEvidence,
    pub(crate) staging: AttemptRoot,
    pub(crate) inputs: Vec<VerifiedAttemptInput>,
    pub(crate) part_set: Option<PartSetPublishContext>,
    pub(crate) part_set_validation_budget_ms: u32,
    #[cfg(feature = "test-support")]
    pub(crate) evidence: Option<EvidenceObserver>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PublishOutcome {
    /// The authoritative commit succeeded the job.
    Published(PublicationReceipt),
    /// The attempt ended through finalization: failed, interrupted, or the
    /// completion of a committed cancellation.
    Ended(FinalizationReceipt),
    /// This instance does not own a running attempt any more (already
    /// terminal, or from an earlier session). Nothing was written.
    NotOwned,
    /// Neither a commit nor a finalization could be established. Evidence
    /// and accounting are retained for restart reconciliation.
    Uncertain,
}

/// Which step refused, so a time-bound refusal is classified truthfully.
#[derive(Clone, Copy)]
pub(super) enum Step {
    Candidate,
    InputVerification,
    Storage,
}

pub(super) fn end_for(
    error: PublicationError,
    step: Step,
    dispatch: &DispatchRecord,
) -> AttemptEnd {
    use PublicationError as E;
    match error {
        // Only the Store-owned attempt clock makes a deadline failure.
        _ if dispatch.timing.expired() => AttemptEnd::DeadlineExceeded,
        E::InvalidCandidate
        | E::InvalidGeometry
        | E::CopyFidelity
        | E::InvalidManifest
        | E::Limit => AttemptEnd::ResultValidationFailed,
        E::Deadline => match step {
            Step::Candidate | Step::InputVerification => AttemptEnd::ResultValidationFailed,
            Step::Storage => AttemptEnd::ResultStorageFailed,
        },
        // The ledger refused the reservation. Its Conflict covers a committed
        // cancellation, an attempt that already has an allocation, and a
        // failed reservation write alike. Finalization tells them apart: it
        // completes a committed cancellation whatever the end, records this
        // storage failure for running work, and refuses terminal work.
        E::Stale | E::Busy | E::Storage | E::Capacity(_) | E::InputIntegrity => {
            AttemptEnd::ResultStorageFailed
        }
    }
}

fn finalize_with(
    store: &impl PublicationStore,
    dispatch: &DispatchRecord,
    cleanup: CleanupEvidence,
    end: AttemptEnd,
) -> PublishOutcome {
    finalize_with_findings(store, dispatch, cleanup, end, ValidationFindings::default())
}

fn finalize_with_findings(
    store: &impl PublicationStore,
    dispatch: &DispatchRecord,
    cleanup: CleanupEvidence,
    end: AttemptEnd,
    validation_findings: ValidationFindings,
) -> PublishOutcome {
    match store.finalize(AttemptFinalization {
        attempt: AttemptRef::from(dispatch),
        end,
        cleanup: AttemptCleanup::Confirmed(cleanup),
        validation_findings,
    }) {
        Ok(receipt) => PublishOutcome::Ended(receipt),
        // Already terminal with another outcome, or not this attempt.
        Err(CoreError::Conflict) => PublishOutcome::NotOwned,
        Err(_) => PublishOutcome::Uncertain,
    }
}

pub(crate) struct PinnedPublication {
    pub(crate) request: PublishRequest,
    pub(crate) binding: &'static TaskBinding,
}

#[cfg(test)]
impl From<PublishRequest> for PinnedPublication {
    fn from(request: PublishRequest) -> Self {
        let alias = request
            .part_set
            .as_ref()
            .map_or(task_registry::COPY, |p| p.task_shape.as_str());
        Self {
            binding: task_registry::builtin(alias).unwrap(),
            request,
        }
    }
}

/// Run one publication to its outcome on the current (blocking) thread.
pub(crate) fn publish_blocking(
    store: &impl PublicationStore,
    root: &OwnedRoot,
    publication: impl Into<PinnedPublication>,
) -> PublishOutcome {
    let PinnedPublication { request, binding } = publication.into();
    #[cfg(feature = "test-support")]
    let end = request.evidence.as_ref().map(|observer| {
        (
            observer.clone(),
            AttemptEvidence {
                job_id: request.dispatch.job_id.clone(),
                attempt_id: request.dispatch.attempt_id.clone(),
                launch_id: conformance_launch_id(request.cleanup.identity()),
                fact: AttemptFact::End,
            },
        )
    });
    let outcome = prepare_and_commit(store, root, request, binding);
    #[cfg(feature = "test-support")]
    if let Some((observer, end)) = end {
        observer.observe(end);
    }
    outcome
}

fn prepare_and_commit(
    store: &impl PublicationStore,
    root: &OwnedRoot,
    request: PublishRequest,
    binding: &TaskBinding,
) -> PublishOutcome {
    let PublishRequest {
        dispatch,
        report,
        cleanup,
        staging,
        inputs,
        part_set,
        part_set_validation_budget_ms,
        #[cfg(feature = "test-support")]
        evidence,
    } = request;
    if dispatch.timing.expired() {
        return finalize_with(store, &dispatch, cleanup, AttemptEnd::DeadlineExceeded);
    }
    let candidate_error = |error| (error, Step::Candidate, ValidationFindings::default());
    let storage_error = |error| (error, Step::Storage, ValidationFindings::default());
    #[cfg(feature = "test-support")]
    let mut omitted_face = None;
    let limit = Instant::now() + Duration::from_millis(u64::from(part_set_validation_budget_ms));
    let deadline = dispatch
        .timing
        .deadline()
        .map_or(limit, |deadline| limit.min(deadline));
    let captured = if binding.policy()
        == crate::domain::publication_policy::PublicationLimitsMode::PartSet10
    {
        capture_part_set_candidate(&dispatch, &report, &cleanup, &staging, deadline)
            .map_err(candidate_error)
            .and_then(|closed| {
                let inputs = verified_part_set_inputs(inputs, deadline).map_err(|error| {
                    (
                        error,
                        Step::InputVerification,
                        ValidationFindings::default(),
                    )
                })?;
                Ok(CapturedCandidate::Streaming(closed, inputs))
            })
    } else {
        let attempt_inputs: Result<[_; 1], _> = inputs.try_into();
        let Ok([input]) = attempt_inputs else {
            return finalize_with(store, &dispatch, cleanup, AttemptEnd::ResultStorageFailed);
        };
        capture_candidate(&dispatch, &report, &cleanup, &staging)
            .map_err(candidate_error)
            .and_then(|closed| {
                let VerifiedAttemptInput {
                    identity, reader, ..
                } = input;
                let inputs = verified_input(identity, reader).map_err(storage_error)?;
                Ok(CapturedCandidate::Buffered(closed, inputs))
            })
    };
    let validated = captured.and_then(|candidate| {
        let context = ValidationContext {
            dispatch: &dispatch,
            part_set: part_set.as_ref(),
            deadline,
        };
        binding
            .validator()
            .validate(candidate, &context)
            .map_err(|e| {
                #[cfg(feature = "test-support")]
                {
                    omitted_face = e.lowest_omitted_face;
                }
                (e.cause, Step::Candidate, e.findings)
            })
    });
    let validated = match validated {
        Ok(validated) => validated,
        Err((error, step, findings)) => {
            let end = end_for(error, step, &dispatch);
            if end == AttemptEnd::ResultValidationFailed {
                #[cfg(feature = "test-support")]
                let observation = omitted_face.map(|index| AttemptEvidence {
                    job_id: dispatch.job_id.clone(),
                    attempt_id: dispatch.attempt_id.clone(),
                    launch_id: conformance_launch_id(cleanup.identity()),
                    fact: AttemptFact::LowestOmittedFace { index },
                });
                let receipt = finalize_with_findings(store, &dispatch, cleanup, end, findings);
                #[cfg(feature = "test-support")]
                if let (Some(observer), Some(observation), PublishOutcome::Ended(finalized)) =
                    (evidence, observation, &receipt)
                    && finalized.path == crate::store::finalize::FinalizationPath::Finalized
                {
                    observer.observe(observation);
                }
                return receipt;
            }
            return finalize_with(store, &dispatch, cleanup, end);
        }
    };
    // A successful validator cannot change the admission contract or allocation caps.
    use crate::domain::publication_policy::PublicationLimitsMode;
    let (policy, schema) = match &validated {
        super::ValidatedPublication::Buffered(candidate) => {
            (PublicationLimitsMode::Rp01, candidate.schema())
        }
        super::ValidatedPublication::PartSet10(_) => {
            (PublicationLimitsMode::PartSet10, "part-set-1.0")
        }
    };
    if binding.check_output(policy, schema).is_err() {
        return finalize_with(
            store,
            &dispatch,
            cleanup,
            end_for(
                PublicationError::InvalidCandidate,
                Step::Candidate,
                &dispatch,
            ),
        );
    }
    let deadline = dispatch
        .timing
        .deadline()
        .unwrap_or_else(|| Instant::now() + UNTIMED_PREPARATION_BUDGET);
    let prepared = match prepare_validated_publication(store, root, &validated, deadline) {
        Ok(prepared) => prepared,
        Err(error) => {
            let end = end_for(error, Step::Storage, &dispatch);
            return finalize_with(store, &dispatch, cleanup, end);
        }
    };
    let commit = match prepared.into_commit(&dispatch, cleanup.clone()) {
        Ok(commit) => commit,
        Err(_) => {
            return finalize_with(store, &dispatch, cleanup, AttemptEnd::ResultStorageFailed);
        }
    };
    match store.commit(commit) {
        Ok(CommitOutcome::Committed(receipt)) => PublishOutcome::Published(receipt),
        Ok(CommitOutcome::Refused(refusal)) => {
            let end = match refusal {
                CommitRefusal::Canceled => AttemptEnd::Stopped(StopIntent::UserCancel),
                CommitRefusal::ShutdownBarrier => AttemptEnd::Stopped(StopIntent::EngineShutdown),
                CommitRefusal::DeadlineExpired => AttemptEnd::DeadlineExceeded,
                CommitRefusal::NotPrepared => AttemptEnd::ResultStorageFailed,
                CommitRefusal::NotRunning | CommitRefusal::NotCurrentSession => {
                    return PublishOutcome::NotOwned;
                }
            };
            finalize_with(store, &dispatch, cleanup, end)
        }
        // The transaction refused before COMMIT (identity, witness or store
        // invariant): nothing committed, so this is a storage failure.
        Err(CoreError::Conflict | CoreError::InvalidStore) => {
            finalize_with(store, &dispatch, cleanup, AttemptEnd::ResultStorageFailed)
        }
        // COMMIT may or may not have happened: read before deciding.
        Err(_) => match store.committed_for(&dispatch.attempt_id) {
            Ok(Some(receipt)) => PublishOutcome::Published(receipt),
            Ok(None) => finalize_with(store, &dispatch, cleanup, AttemptEnd::ResultStorageFailed),
            Err(_) => PublishOutcome::Uncertain,
        },
    }
}

/// Publish on a blocking task that owns every input until it finishes.
/// Dropping the returned future stops only the waiting.
pub(crate) async fn publish<S>(
    store: S,
    root: Arc<OwnedRoot>,
    request: impl Into<PinnedPublication> + Send + 'static,
) -> PublishOutcome
where
    S: PublicationStore + Send + 'static,
{
    tokio::task::spawn_blocking(move || publish_blocking(&store, &root, request))
        .await
        .unwrap_or(PublishOutcome::Uncertain)
}
