//! The native `WorkerLauncher` starts one contained worker
//! process per attempt through `dissect3d_platform::WorkerProcess`, with its
//! inherited private control pipes and separate diagnostics pipe.
//!
//! The launch environment is exactly the verified command's finite list plus
//! the supervisor-created session identity; the platform adds the control
//! endpoint variable. No ambient environment, public credential or database
//! authority reaches the worker.
use super::legality::SessionIdentity;
use super::supervisor::{
    LaunchFailure, Launched, StartGateFailed, SupervisedProcess, WorkerLauncher,
};
use crate::domain::resources::PhysicalDeviceId;
use crate::store::cleanup::CleanupEvidence;
use crate::store::launch_identity::session_nonce;
use dissect3d_platform::{
    CleanupFault, PlatformError, WorkerCommand, WorkerDiagnosticPipe, WorkerIdentity, WorkerProcess,
};
use std::future::Future;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, ReadBuf};

/// Carries the supervisor-created session ID for the worker's `hello`. It is
/// an engine-private correlation ID, not a credential.
pub(crate) const WORKER_SESSION_ENV: &str = "DISSECT3D_WORKER_SESSION";

type InstallationCheck = Box<dyn FnOnce(&AtomicBool) -> Result<(), ()> + Send>;

struct CancelRead(Arc<AtomicBool>);

impl Drop for CancelRead {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Launches one verified `WorkerCommand` from prepared support. The command
/// comes from the engine rather than the client.
pub(crate) struct PlatformLauncher {
    command: WorkerCommand,
    prelaunch_check: Option<InstallationCheck>,
    managed_installation: bool,
}
impl PlatformLauncher {
    pub(crate) fn new(command: WorkerCommand) -> Self {
        Self {
            command,
            prelaunch_check: None,
            managed_installation: false,
        }
    }

    pub(super) fn with_prelaunch_check(
        mut self,
        check: impl FnOnce(&AtomicBool) -> Result<(), ()> + Send + 'static,
    ) -> Self {
        self.prelaunch_check = Some(Box::new(check));
        self
    }

    pub(super) fn with_managed_installation_check(
        mut self,
        check: impl FnOnce(&AtomicBool) -> Result<(), ()> + Send + 'static,
    ) -> Self {
        self.managed_installation = true;
        self.with_prelaunch_check(check)
    }

    /// Hold the worker at its single-use start gate until the supervisor has
    /// durably recorded its launch identity. A CUDA grant
    /// passes its physical device privately through the gate, never through
    /// the environment, so neither client nor ambient settings can replace
    /// it and it never reaches diagnostics. CPU and MPS launches stay ungated
    /// unless a fixture needs the barrier.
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
        let proof = self.0.terminate_tree(deadline)?;
        #[cfg(feature = "test-support")]
        if super::boundary_probe::withhold_confirmation() {
            return Err(CleanupFault::OwnershipLost);
        }
        Ok(CleanupEvidence::from_witness(proof))
    }
    fn open_start_gate(&mut self) -> Result<(), StartGateFailed> {
        self.0.open_start_gate().map_err(|_| StartGateFailed)
    }
    fn abandon_start_gate(&mut self) {
        self.0.abandon_start_gate();
    }
}

pub(crate) enum WorkerDiagnostics {
    Merged(tokio::fs::File),
    Split(WorkerDiagnosticPipe, Option<Pin<Box<tokio::time::Sleep>>>),
}

impl WorkerDiagnostics {
    fn split(pipe: std::fs::File) -> Result<Self, LaunchFailure> {
        WorkerDiagnosticPipe::new(pipe)
            .map(|pipe| Self::Split(pipe, None))
            .map_err(|_| LaunchFailure::Uncertain)
    }
}

impl AsyncRead for WorkerDiagnostics {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Merged(file) => Pin::new(file).poll_read(cx, buffer),
            Self::Split(pipe, delay) => loop {
                if let Some(timer) = delay.as_mut() {
                    ready!(timer.as_mut().poll(cx));
                    *delay = None;
                }
                match pipe.read(buffer.initialize_unfilled()) {
                    Ok(count) => {
                        buffer.advance(count);
                        return Poll::Ready(Ok(()));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        *delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(5))));
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            },
        }
    }
}

impl WorkerLauncher for PlatformLauncher {
    type Process = PlatformProcess;
    type Reader = tokio::fs::File;
    type Writer = tokio::fs::File;
    type Diagnostics = WorkerDiagnostics;

    fn installation_check_budget(&self) -> Option<Duration> {
        self.managed_installation
            .then_some(Duration::from_secs(120))
    }

    async fn preflight(mut self) -> Result<Self, ()> {
        if let Some(check) = self.prelaunch_check.take() {
            // A stalled filesystem call must not hold Tokio runtime shutdown
            // open. Count even cancelled readers until the OS returns.
            static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
            let slot = READERS.try_acquire().map_err(|_| ())?;
            let cancel = CancelRead(Arc::default());
            let cancelled = Arc::clone(&cancel.0);
            let (send, receive) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("installation-check".into())
                .spawn(move || {
                    let _slot = slot;
                    if !cancelled.load(Ordering::Acquire) {
                        let _ = send.send(check(&cancelled));
                    }
                })
                .map_err(|_| ())?;
            receive.await.map_err(|_| ())??;
        }
        Ok(self)
    }

    fn launch(
        self,
        session: &SessionIdentity,
    ) -> Result<
        Launched<PlatformProcess, tokio::fs::File, tokio::fs::File, WorkerDiagnostics>,
        LaunchFailure,
    > {
        self.launch_native(session, None)
    }

    fn launch_before(
        self,
        session: &SessionIdentity,
        deadline: Instant,
    ) -> Result<
        Launched<PlatformProcess, tokio::fs::File, tokio::fs::File, WorkerDiagnostics>,
        LaunchFailure,
    > {
        self.launch_native(session, Some(deadline))
    }
}

impl PlatformLauncher {
    fn launch_native(
        mut self,
        session: &SessionIdentity,
        deadline: Option<Instant>,
    ) -> Result<
        Launched<PlatformProcess, tokio::fs::File, tokio::fs::File, WorkerDiagnostics>,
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
        if self.prelaunch_check.is_some()
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LaunchFailure::NotStarted);
        }
        let mut process =
            WorkerProcess::launch(self.command, nonce).map_err(|error| match error {
                // Command validation precedes any native process creation.
                PlatformError::InvalidPath => LaunchFailure::NotStarted,
                // Anything later may have created a process without established
                // ownership; the platform's drop fallback runs, holds stay.
                _ => LaunchFailure::Uncertain,
            })?;
        #[cfg(feature = "test-support")]
        super::boundary_probe::native_launch(&session.session_id);
        let channels = process.take_channels().ok_or(LaunchFailure::Uncertain)?;
        let (diagnostics, stdout) = if let Some(stdout) = channels.stdout {
            (
                WorkerDiagnostics::split(channels.diagnostics)?,
                Some(WorkerDiagnostics::split(stdout)?),
            )
        } else {
            (
                WorkerDiagnostics::Merged(tokio::fs::File::from_std(channels.diagnostics)),
                None,
            )
        };
        Ok(Launched {
            process: PlatformProcess(process),
            control_from_worker: tokio::fs::File::from_std(channels.from_worker),
            control_to_worker: tokio::fs::File::from_std(channels.to_worker),
            diagnostics,
            stdout,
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
