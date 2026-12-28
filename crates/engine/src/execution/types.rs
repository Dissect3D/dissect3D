//! Internal execution types owned by the supervisor.
use crate::domain::publication_policy::PublicationLimitsMode;
use crate::store::cleanup::CleanupEvidence;
use crate::store::finalize::AttemptCleanup;
use crate::worker_protocol::{CandidateReport, DiagnosticSummary, ExecuteInput};
use dissect3d_api::AcceleratorKind;
use std::time::Duration;

pub(crate) use crate::domain::attempt_outcome::{AttemptEnd, StopIntent};

/// Separate finite supervision bounds. They are never the attempt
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
    /// The supervision ceilings for the CPU fixture profile.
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
    /// Native Windows CUDA workers can spend longer importing their prepared runtime.
    pub(crate) fn managed(accelerator: Option<AcceleratorKind>) -> Self {
        if cfg!(windows) && accelerator == Some(AcceleratorKind::Cuda) {
            Self {
                load: Duration::from_secs(120),
                ..Self::CONTRACT
            }
        } else {
            Self::CONTRACT
        }
    }

    /// Effective values never exceed the ceilings for the current path.
    pub(crate) fn within(&self, c: Self) -> bool {
        self.launch <= c.launch
            && self.handshake <= c.handshake
            && self.load <= c.load
            && self.cooperative_cancel <= c.cooperative_cancel
            && self.termination <= c.termination
            && self.shutdown <= c.shutdown
    }
}

/// Engine-verified inputs for one attempt's private messages, with scoped
/// handles and exact identities from prepared support.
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
    pub(crate) qualification:
        Option<Box<crate::domain::qualification_observation::QualificationTarget>>,
    #[cfg(feature = "test-support")]
    pub(crate) evidence: Option<crate::domain::conformance::EvidenceObserver>,
}

pub(crate) use crate::domain::input_policy::PART_SET_ATTEMPT_INPUTS_MAX;
pub(crate) use crate::publication::capture::VerifiedAttemptInput;

const _: () = assert!(PART_SET_ATTEMPT_INPUTS_MAX + 2 == dissect3d_platform::MAX_WORKER_INPUTS);

pub(crate) fn attempt_inputs_max(mode: PublicationLimitsMode) -> usize {
    match mode {
        PublicationLimitsMode::Rp01 => 1,
        PublicationLimitsMode::PartSet10 => PART_SET_ATTEMPT_INPUTS_MAX,
    }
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
    /// Capture turns it into a `ClosedCandidate`. Success requires a Store commit.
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
