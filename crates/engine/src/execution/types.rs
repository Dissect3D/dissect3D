//! Supervisor-owned execution types (WE-P04; coordination "Shared internal
//! interface proposal"). Nothing here is serialized or public API.
use crate::domain::publication_policy::PublicationLimitsMode;
use crate::store::cleanup::CleanupEvidence;
use crate::worker_protocol::{CandidateReport, DiagnosticSummary, ExecuteInput};
use std::time::Duration;

/// External stop request delivered on a `watch` channel. A deadline is not a
/// stop intent: expiry is the supervisor's own typed failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopIntent {
    Continue,
    /// Durable user cancellation is already committed (`cancel_requested`).
    UserCancel,
    /// The shutdown barrier is committed.
    EngineShutdown,
}

/// Separate finite supervision bounds (WE-004). They are never the attempt
/// deadline, never renewed by a pong, and no bound proves termination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SupervisionLimits {
    pub(crate) launch: Duration,
    pub(crate) handshake: Duration,
    pub(crate) load: Duration,
    pub(crate) cooperative_cancel: Duration,
    pub(crate) termination: Duration,
    pub(crate) shutdown: Duration,
    /// Responsiveness probe interval; an unanswered ping only warns.
    pub(crate) ping_interval: Duration,
    /// A stage silent this long warns; silence alone never fails the job.
    pub(crate) silence_warning: Duration,
    /// Minimum spacing of persisted progress within one phase.
    pub(crate) progress_interval: Duration,
}
impl SupervisionLimits {
    /// The accepted initial ceilings for the CPU fixture profile (WE-004).
    pub(crate) const CONTRACT: Self = Self {
        launch: Duration::from_secs(10),
        handshake: Duration::from_secs(10),
        load: Duration::from_secs(30),
        cooperative_cancel: Duration::from_secs(2),
        termination: Duration::from_secs(5),
        shutdown: Duration::from_secs(5),
        ping_interval: Duration::from_secs(5),
        silence_warning: Duration::from_secs(60),
        progress_interval: Duration::from_secs(1),
    };
    /// Effective values never exceed the accepted ceilings.
    pub(crate) fn within_contract(&self) -> bool {
        let c = Self::CONTRACT;
        self.launch <= c.launch
            && self.handshake <= c.handshake
            && self.load <= c.load
            && self.cooperative_cancel <= c.cooperative_cancel
            && self.termination <= c.termination
            && self.shutdown <= c.shutdown
    }
}

/// Engine-verified inputs for one attempt's private messages (WE-P05 supplies
/// the scoped handles and exact identities from prepared support).
#[derive(Clone, Debug)]
pub(crate) struct AttemptPlan {
    pub(crate) expectation: super::legality::WorkerExpectation,
    pub(crate) resolution_handle: String,
    pub(crate) inputs: Vec<ExecuteInput>,
    pub(crate) output_staging_handle: String,
    pub(crate) effective_parameters_handle: String,
    /// Allowlisted progress stage identifiers for this adapter.
    pub(crate) stage_policy: super::progress::StagePolicy,
    pub(crate) publication_mode: PublicationLimitsMode,
    pub(crate) limits: SupervisionLimits,
    /// The one accelerator the worker may use, if the attempt holds one.
    pub(crate) device_grant: Option<crate::domain::resources::DeviceGrant>,
    #[cfg(feature = "test-support")]
    pub(crate) evidence: Option<crate::domain::conformance::EvidenceObserver>,
}

pub(crate) use crate::domain::input_policy::PART_SET_ATTEMPT_INPUTS_MAX;
pub(crate) use crate::publication::capture::VerifiedAttemptInput;

const _: () = assert!(PART_SET_ATTEMPT_INPUTS_MAX + 2 == dissect3d_platform::MAX_WORKER_INPUTS);

pub(super) fn attempt_inputs_max(mode: PublicationLimitsMode) -> usize {
    match mode {
        PublicationLimitsMode::Rp01 => 1,
        PublicationLimitsMode::PartSet10 => PART_SET_ATTEMPT_INPUTS_MAX,
    }
}

pub(super) fn valid_attempt_inputs(
    inputs: &[VerifiedAttemptInput],
    worker: &[ExecuteInput],
    mode: PublicationLimitsMode,
) -> bool {
    let limit = attempt_inputs_max(mode);
    (1..=limit).contains(&inputs.len())
        && inputs.len() == worker.len()
        && inputs.iter().zip(worker).all(|(input, sent)| {
            input.role == sent.role
                && input.identity.sha256.as_str() == sent.sha256
                && input.identity.byte_length == sent.byte_length
        })
}

/// Proof that the supervisor never started a process for this attempt.
/// Only the execution module mints it.
#[derive(Debug)]
pub(crate) struct NeverLaunched {
    _private: (),
}
impl NeverLaunched {
    pub(super) fn new() -> Self {
        Self { _private: () }
    }
    /// Store-seam tests only: what the supervisor reports for a launch that
    /// created no process.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::new()
    }
}

/// Established cleanup facts for a finished attempt.
#[derive(Debug)]
pub(crate) enum AttemptCleanup {
    /// Whole-tree termination established by native evidence.
    Confirmed(CleanupEvidence),
    /// No process was ever started; nothing can survive.
    NeverLaunched(NeverLaunched),
    /// Termination or ownership is uncertain: holds stay (safe code).
    Fault(&'static str),
}

/// Why an attempt ended without a publishable candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptEnd {
    DeadlineExceeded,
    ProtocolError,
    LaunchFailed,
    /// Declared load/execution failure, rejection, crash or early exit.
    WorkerFailed,
    /// The worker declared `out_of_memory` on its granted device (CR-WK-02).
    OutOfMemory,
    /// The worker declared `device_lost` on its granted device (CR-WK-02).
    DeviceLost,
    /// A candidate arrived but termination could not be established.
    CleanupUnconfirmed,
    Stopped(StopIntent),
    /// After confirmed cleanup, independent validation refused the candidate
    /// (decision 2026-11-23: `result_validation_failed`).
    ResultValidationFailed,
    /// After confirmed cleanup, engine-side capture, input integrity,
    /// preparation or commit storage failed with no committed result
    /// (decision 2026-11-23: `result_storage_failed`).
    ResultStorageFailed,
    /// The worker used an accelerator CPU fallback its runtime did not declare
    /// (`MI-012`, `CR-JL-02`): `undeclared_cpu_fallback`, never retryable.
    UndeclaredCpuFallback,
    /// The offline guard intercepted a Python outbound connection (`MI-007`,
    /// `CR-JL-04`): `network_denied`, never retryable.
    NetworkDenied,
    /// A local asset, weight or import was missing offline (`MI-007`,
    /// `CR-JL-04`): `offline_dependency_missing`, never retryable.
    OfflineDependencyMissing,
}

impl AttemptEnd {
    /// The end of a declared load or execution failure.
    pub(crate) fn declared(code: crate::worker_protocol::WorkerFailureCode) -> Self {
        use crate::worker_protocol::WorkerFailureCode;
        match code {
            WorkerFailureCode::OutOfMemory => Self::OutOfMemory,
            WorkerFailureCode::DeviceLost => Self::DeviceLost,
            WorkerFailureCode::UndeclaredCpuFallback => Self::UndeclaredCpuFallback,
            WorkerFailureCode::NetworkDenied => Self::NetworkDenied,
            WorkerFailureCode::OfflineDependencyMissing => Self::OfflineDependencyMissing,
            WorkerFailureCode::Other => Self::WorkerFailed,
        }
    }
    /// The unhealthy reason a device takes from this end, if any.
    pub(crate) fn device_fault(self) -> Option<&'static str> {
        match self {
            Self::OutOfMemory => Some("out_of_memory"),
            Self::DeviceLost => Some("device_lost"),
            _ => None,
        }
    }
}

/// The supervisor's only result. No callback or worker message publishes.
#[derive(Debug)]
pub(crate) enum AttemptExit {
    /// Untrusted candidate description after confirmed whole-tree cleanup.
    /// RP-P02 capture turns it into a `ClosedCandidate`; it is never success.
    Candidate {
        report: CandidateReport,
        cleanup: CleanupEvidence,
        diagnostics: DiagnosticSummary,
    },
    Ended {
        end: AttemptEnd,
        cleanup: AttemptCleanup,
        diagnostics: DiagnosticSummary,
    },
}
