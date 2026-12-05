//! The native `WorkerLauncher` (WE-P04, WC-001/WC-003): one contained worker
//! process per attempt through `dissect3d_platform::WorkerProcess`, with its
//! inherited private control pipes and separate diagnostics pipe.
//!
//! The launch environment is exactly the verified command's finite list plus
//! the supervisor-created session identity; the platform adds the control
//! endpoint variable. No ambient environment, public credential or database
//! authority reaches the worker. Inactive until WE-P06 composes it.
use super::legality::SessionIdentity;
use super::supervisor::{
    LaunchFailure, Launched, StartGateFailed, SupervisedProcess, WorkerLauncher,
};
use crate::domain::resources::PhysicalDeviceId;
use crate::store::cleanup::CleanupEvidence;
use crate::store::launch_identity::session_nonce;
use dissect3d_platform::{
    CleanupFault, PlatformError, WorkerCommand, WorkerIdentity, WorkerProcess,
};
use std::time::Instant;

/// Carries the supervisor-created session ID for the worker's `hello`. It is
/// an engine-private correlation ID, not a credential.
pub(crate) const WORKER_SESSION_ENV: &str = "DISSECT3D_WORKER_SESSION";

/// Launches one verified `WorkerCommand` (WE-P05 supplies it from prepared
/// support; never a shell or a public parameter).
pub(crate) struct PlatformLauncher {
    command: WorkerCommand,
}
impl PlatformLauncher {
    pub(crate) fn new(command: WorkerCommand) -> Self {
        Self { command }
    }

    /// Hold the worker at its single-use start gate until the supervisor has
    /// durably recorded its launch identity (FEAT-07b T-02). A CUDA grant
    /// passes its physical device privately through the gate, never through
    /// the environment, so neither client nor ambient settings can replace
    /// it and it never reaches diagnostics. CPU and MPS launches stay ungated
    /// unless a fixture needs the barrier.
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(dead_code, reason = "composed with evidence-backed dispatch in T-04")
    )]
    pub(crate) fn with_start_gate(
        mut self,
        expected_device: Option<&PhysicalDeviceId>,
    ) -> Result<Self, LaunchFailure> {
        self.command
            .start_gate(expected_device.map(PhysicalDeviceId::as_str))
            .map_err(|_| LaunchFailure::NotStarted)?;
        Ok(self)
    }
}

/// The contained native tree. Only the platform's `CleanupConfirmed` witness
/// becomes `CleanupEvidence`; dropping this is the platform's kill-on-close or
/// lifeline fallback, never evidence.
pub(crate) struct PlatformProcess(WorkerProcess);
impl SupervisedProcess for PlatformProcess {
    fn identity(&self) -> WorkerIdentity {
        self.0.identity()
    }
    fn terminate_tree(&mut self, deadline: Instant) -> Result<CleanupEvidence, CleanupFault> {
        self.0
            .terminate_tree(deadline)
            .map(CleanupEvidence::from_witness)
    }
    fn open_start_gate(&mut self) -> Result<(), StartGateFailed> {
        self.0.open_start_gate().map_err(|_| StartGateFailed)
    }
    fn abandon_start_gate(&mut self) {
        self.0.abandon_start_gate();
    }
}

impl WorkerLauncher for PlatformLauncher {
    type Process = PlatformProcess;
    type Reader = tokio::fs::File;
    type Writer = tokio::fs::File;
    type Diagnostics = tokio::fs::File;

    fn launch(
        mut self,
        session: &SessionIdentity,
    ) -> Result<
        Launched<PlatformProcess, tokio::fs::File, tokio::fs::File, tokio::fs::File>,
        LaunchFailure,
    > {
        // The platform nonce binds the native identity and witness to this
        // session: the 32 hex digits of `ses_<hex>` as 16 bytes.
        let nonce = session_nonce(&session.session_id).ok_or(LaunchFailure::NotStarted)?;
        if self
            .command
            .environment
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(WORKER_SESSION_ENV))
        {
            return Err(LaunchFailure::NotStarted);
        }
        self.command
            .environment
            .push((WORKER_SESSION_ENV.into(), session.session_id.clone().into()));
        let mut process =
            WorkerProcess::launch(self.command, nonce).map_err(|error| match error {
                // Command validation precedes any native process creation.
                PlatformError::InvalidPath => LaunchFailure::NotStarted,
                // Anything later may have created a process without established
                // ownership; the platform's drop fallback runs, holds stay.
                _ => LaunchFailure::Uncertain,
            })?;
        let channels = process.take_channels().ok_or(LaunchFailure::Uncertain)?;
        Ok(Launched {
            process: PlatformProcess(process),
            control_from_worker: tokio::fs::File::from_std(channels.from_worker),
            control_to_worker: tokio::fs::File::from_std(channels.to_worker),
            diagnostics: tokio::fs::File::from_std(channels.diagnostics),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::session_nonce;

    #[test]
    fn session_nonce_is_the_exact_session_digits() {
        let id = format!("ses_{}", "0123456789abcdef".repeat(2));
        let nonce = session_nonce(&id).unwrap();
        assert_eq!(nonce[0], 0x01);
        assert_eq!(nonce[7], 0xef);
        assert_eq!(nonce[15], 0xef);
        for bad in [
            "ses_0123".to_owned(),
            format!("att_{}", "0".repeat(32)),
            format!("ses_{}", "A".repeat(32)),
            format!("ses_{}", "0".repeat(33)),
        ] {
            assert!(session_nonce(&bad).is_none(), "{bad}");
        }
    }
}
