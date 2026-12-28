//! `WorkerSupervisor` owns one worker process,
//! its control channel, diagnostics drain and phase timers for one attempt.
//!
//! The attempt budget is the Store-created `Arc<AttemptTiming>` carried by the
//! `DispatchRecord`; the supervisor never creates, restarts or reconstructs it.
//! Phase bounds, the responsiveness probe, silence warnings and progress
//! coalescing are separate timers. Every exit path requests external
//! whole-tree termination; acknowledgement, EOF or a pong is never cleanup.
//! The worker's native identity is durably recorded through the
//! `LaunchLedger` right after a confirmed spawn and before any command; an
//! unrecorded worker is terminated without receiving one.
//! The result is a typed `AttemptExit`; nothing here commits an outcome.
use super::cleanup_proof::NeverLaunched;
use super::progress::{AttemptPhase, ObservationUpdate, ProgressClass, ProgressCoalescer};
use crate::domain::conformance::OfflineGuard;
#[cfg(feature = "test-support")]
use crate::domain::conformance::{AttemptEvidence, AttemptFact};
use crate::domain::qualification_observation::{
    CollectedObservation, GuardObservation, NativeCleanupObservation,
};
use crate::domain::resources::DeviceSample;
use crate::execution::legality::{Observation, Phase, Session, SessionIdentity};
use crate::execution::shutdown::ShutdownClock;
use crate::execution::types::{
    AttemptEnd, AttemptExit, AttemptPlan, StopIntent, SupervisionLimits,
};
use crate::resources::ResourceMonitor;
#[cfg(feature = "test-support")]
use crate::store::cleanup::conformance_launch_id;
use crate::store::cleanup::{AttemptRef, CleanupEvidence, fault_code};
use crate::store::execution::DispatchRecord;
use crate::store::finalize::AttemptCleanup;
use crate::store::launch_identity::LaunchRecord;
use crate::store::{CoreError, Store};
use crate::worker_protocol::{
    Assignment, CancelReason, CandidateReport, DiagnosticCapture, DiagnosticCategory, FrameDecoder,
    ProtocolViolation, decode_for_attempt,
};
use dissect3d_platform::{CleanupFault, WorkerIdentity};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

#[cfg(test)]
#[path = "qualification_observation_tests.rs"]
mod qualification_observation_tests;

/// External termination of the whole worker tree. Only native closure
/// evidence (`CleanupEvidence`) confirms it.
pub(crate) trait SupervisedProcess: Send + 'static {
    /// The native identity established at spawn (creation evidence, not PID alone).
    fn identity(&self) -> WorkerIdentity;
    fn terminate_tree(&mut self, deadline: Instant) -> Result<CleanupEvidence, CleanupFault>;
    /// Let a gated worker start, once, after its identity is durably
    /// recorded. An ungated process has nothing to open.
    fn open_start_gate(&mut self) -> Result<(), StartGateFailed> {
        Ok(())
    }
    /// Close an unopened gate so the worker exits without starting work.
    fn abandon_start_gate(&mut self) {}
}

/// The start gate could not be opened: the worker is gone or the gate was
/// already spent. The worker never received permission to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StartGateFailed;

/// Launch failures: whether any OS process may exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchFailure {
    /// Rejected before any process creation; nothing can survive.
    NotStarted,
    /// A process may exist without established ownership.
    Uncertain,
}

pub(crate) struct Launched<P, R, W, D> {
    pub(crate) process: P,
    pub(crate) control_from_worker: R,
    pub(crate) control_to_worker: W,
    pub(crate) diagnostics: D,
    pub(crate) stdout: Option<D>,
}

/// Blocking native launch of exactly one worker; runs off the runtime under
/// the launch bound. `launcher::PlatformLauncher` is the native implementation;
/// the in-memory fake exists only for codec/legality/timer tests.
pub(crate) trait WorkerLauncher: Send + 'static {
    type Process: SupervisedProcess;
    type Reader: AsyncRead + Unpin + Send + 'static;
    type Writer: AsyncWrite + Unpin + Send + 'static;
    type Diagnostics: AsyncRead + Unpin + Send + 'static;
    /// A managed installation check has its own bound before native launch.
    fn installation_check_budget(&self) -> Option<Duration> {
        None
    }
    /// Dropping this future must revoke launch. Only a returned launcher
    /// may enter native process creation.
    fn preflight(self) -> impl Future<Output = Result<Self, ()>> + Send
    where
        Self: Sized,
    {
        std::future::ready(Ok(self))
    }
    #[expect(
        clippy::type_complexity,
        reason = "associated launcher types parameterize the returned Launched struct"
    )]
    fn launch(
        self,
        session: &SessionIdentity,
    ) -> Result<Launched<Self::Process, Self::Reader, Self::Writer, Self::Diagnostics>, LaunchFailure>;

    #[expect(
        clippy::type_complexity,
        reason = "associated launcher types parameterize the returned Launched struct"
    )]
    fn launch_before(
        self,
        session: &SessionIdentity,
        _deadline: Instant,
    ) -> Result<Launched<Self::Process, Self::Reader, Self::Writer, Self::Diagnostics>, LaunchFailure>
    where
        Self: Sized,
    {
        self.launch(session)
    }
}

/// Durable record of a launched worker's identity (blocking; Store-backed in
/// production). It must succeed before the worker receives any command, so
/// restart recovery and the release check can bind cleanup to this worker.
pub(crate) trait LaunchLedger: Send + Sync + 'static {
    fn record_launch(&self, record: LaunchRecord) -> Result<(), CoreError>;

    fn stage_qualification(
        &self,
        _launch: LaunchRecord,
        _observation: CollectedObservation,
        _deadline: Instant,
    ) -> Result<(), CoreError> {
        Err(CoreError::Conflict)
    }
}
impl LaunchLedger for Store {
    fn record_launch(&self, record: LaunchRecord) -> Result<(), CoreError> {
        self.record_launch_identity(record)
    }

    fn stage_qualification(
        &self,
        launch: LaunchRecord,
        observation: CollectedObservation,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.stage_qualification_observation(launch, observation, deadline)
    }
}

/// Safe cleanup code when the launch identity could not be durably recorded:
/// the Store would refuse a release, so holds stay until recovery.
const IDENTITY_UNRECORDED: &str = "cleanup_identity_unrecorded";

/// How long the evidence host waits for an ended worker's diagnostics to close.
const EVIDENCE_DRAIN: Duration = Duration::from_millis(500);

async fn drain_diagnostics(
    mut reader: impl AsyncRead + Unpin,
    capture: Option<&Mutex<DiagnosticCapture>>,
) -> bool {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => return true,
            Ok(read) => {
                if let Some(capture) = capture {
                    let Ok(mut capture) = capture.lock() else {
                        return false;
                    };
                    capture.capture(&buffer[..read]);
                }
                tokio::task::consume_budget().await;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

async fn finish_qualification_diagnostics(
    deadline: Instant,
    shutdown: &ShutdownClock,
    stderr: &mut tokio::task::JoinHandle<bool>,
    stdout: &mut tokio::task::JoinHandle<bool>,
    capture: &Mutex<DiagnosticCapture>,
) -> (bool, Option<GuardObservation>) {
    let drained = shutdown
        .within(deadline, async {
            let (stderr, stdout) = tokio::join!(stderr, stdout);
            matches!((stderr, stdout), (Ok(true), Ok(true)))
        })
        .await
        == Some(true);
    let Ok(capture) = capture.lock() else {
        return (false, None);
    };
    if !drained || capture.summary().truncated {
        return (false, None);
    }
    (
        true,
        OfflineGuard::from_diagnostics(capture.retained()).map(Into::into),
    )
}

/// Control-channel reader/writer around the pure frame codec.
struct Control<R, W> {
    reader: R,
    writer: W,
    decoder: FrameDecoder,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
}
enum Inbound {
    Frame(String),
    Eof,
    ReadError,
    Violation(ProtocolViolation),
}
impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Control<R, W> {
    fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            decoder: FrameDecoder::default(),
            pending: Vec::new(),
            offset: 0,
            eof: false,
        }
    }

    /// Cancel-safe: the only await is the read, and its bytes are stored
    /// before the next await.
    async fn next(&mut self) -> Inbound {
        let mut buffer = [0u8; 8192];
        loop {
            if let Some(frame) = self.decoder.next_frame() {
                return Inbound::Frame(frame);
            }
            if self.offset < self.pending.len() {
                match self.decoder.push(&self.pending[self.offset..]) {
                    Ok(used) => self.offset += used,
                    Err(violation) => return Inbound::Violation(violation),
                }
                continue;
            }
            if self.eof {
                return Inbound::Eof;
            }
            match self.reader.read(&mut buffer).await {
                Err(_) => return Inbound::ReadError,
                Ok(0) => {
                    self.eof = true;
                    if let Err(violation) = self.decoder.finish() {
                        return Inbound::Violation(violation);
                    }
                }
                Ok(read) => {
                    self.pending.clear();
                    self.pending.extend_from_slice(&buffer[..read]);
                    self.offset = 0;
                }
            }
        }
    }

    /// Bounded write; a worker that stops reading cannot block supervision.
    async fn send(&mut self, frame: Vec<u8>, bound: Duration) -> bool {
        let write = async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        };
        matches!(tokio::time::timeout(bound, write).await, Ok(Ok(())))
    }
}

enum Verdict {
    Candidate(CandidateReport),
    End(AttemptEnd),
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}
fn remaining(at: Option<Instant>, fallback: Duration) -> Duration {
    at.map_or(fallback, |at| at.saturating_duration_since(Instant::now()))
}

struct Attempt<'a, R, W> {
    dispatch: &'a DispatchRecord,
    plan: &'a AttemptPlan,
    control: Control<R, W>,
    session: Session,
    coalescer: ProgressCoalescer,
    capture: Arc<Mutex<DiagnosticCapture>>,
    stop: watch::Receiver<StopIntent>,
    observations: &'a watch::Sender<Option<ObservationUpdate>>,
    /// Caps every stop phase once engine shutdown began.
    shutdown: &'a ShutdownClock,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Attempt<'_, R, W> {
    fn note(&self, category: DiagnosticCategory) {
        if let Ok(mut capture) = self.capture.lock() {
            capture.note(category);
        }
    }
    /// Enter a phase; a phase change is always offered for persistence.
    fn phase(&mut self, phase: AttemptPhase) {
        let update = self.coalescer.phase(phase, Instant::now());
        self.publish(update);
    }
    fn publish(&self, update: Option<ObservationUpdate>) {
        if let Some(update) = update {
            // Latest-only: a slow consumer sees the newest coalesced snapshot.
            self.observations.send_replace(Some(update));
        }
    }
    fn violation(&self) -> Verdict {
        self.note(DiagnosticCategory::ProtocolViolation);
        Verdict::End(AttemptEnd::ProtocolError)
    }

    async fn send_control(
        &mut self,
        frame: Vec<u8>,
        write_bound: Duration,
    ) -> Result<bool, Verdict> {
        tokio::select! {
            biased;
            () = sleep_until(self.dispatch.timing.deadline()) => {
                self.note(DiagnosticCategory::DeadlineExceeded);
                Err(Verdict::End(AttemptEnd::DeadlineExceeded))
            }
            sent = self.control.send(frame, write_bound) => Ok(sent),
        }
    }

    /// Advance the protocol, returning the attempt's verdict.
    async fn drive(&mut self) -> Verdict {
        let limits = self.plan.limits;
        let timing = Arc::clone(&self.dispatch.timing);
        let mut phase_deadline = Some(Instant::now() + limits.handshake);
        let mut next_ping = Instant::now() + limits.ping_interval;
        let mut silent_since = Instant::now();
        loop {
            // Issue the next command when the session is ready for it.
            let issued = match self.session.phase() {
                Phase::Greeted => Some(self.session.configure(self.plan.resolution_handle.clone())),
                Phase::Configured => {
                    phase_deadline = Some(Instant::now() + limits.load);
                    self.phase(AttemptPhase::Loading);
                    Some(self.session.load(self.plan.resolution_handle.clone()))
                }
                Phase::Loaded => {
                    // The original budget, rechecked before permission.
                    if timing.expired() {
                        self.note(DiagnosticCategory::DeadlineExceeded);
                        return Verdict::End(AttemptEnd::DeadlineExceeded);
                    }
                    phase_deadline = None;
                    silent_since = Instant::now();
                    self.phase(AttemptPhase::Executing);
                    Some(self.session.execute(
                        self.plan.inputs.clone(),
                        self.plan.output_staging_handle.clone(),
                        self.plan.effective_parameters_handle.clone(),
                    ))
                }
                _ => None,
            };
            if let Some(command) = issued {
                let Ok(frame) = command else {
                    return self.violation();
                };
                // A longer model load should not extend the control-pipe write.
                let write_bound = remaining(phase_deadline, limits.handshake)
                    .min(SupervisionLimits::CONTRACT.load);
                match self.send_control(frame, write_bound).await {
                    Ok(true) => {}
                    Ok(false) => {
                        self.note(DiagnosticCategory::ControlUnresponsive);
                        return Verdict::End(AttemptEnd::WorkerFailed);
                    }
                    Err(verdict) => return verdict,
                }
                continue;
            }
            let executing = self.session.phase() == Phase::Executing;
            let silence_at = executing.then(|| silent_since + limits.silence_warning);
            let flush_at = self.coalescer.next_due();
            tokio::select! {
                biased;
                changed = self.stop.changed() => {
                    let intent = match changed {
                        Ok(()) => *self.stop.borrow_and_update(),
                        // The controller is gone: stop as for shutdown.
                        Err(_) => StopIntent::EngineShutdown,
                    };
                    if intent != StopIntent::Continue {
                        return Verdict::End(AttemptEnd::Stopped(intent));
                    }
                }
                () = sleep_until(timing.deadline()) => {
                    self.note(DiagnosticCategory::DeadlineExceeded);
                    return Verdict::End(AttemptEnd::DeadlineExceeded);
                }
                () = sleep_until(phase_deadline) => {
                    self.note(DiagnosticCategory::ControlUnresponsive);
                    return Verdict::End(AttemptEnd::WorkerFailed);
                }
                inbound = self.control.next() => {
                    let frame = match inbound {
                        Inbound::Frame(text) => text,
                        Inbound::Violation(_) => return self.violation(),
                        // Exit or closed control before a final report.
                        Inbound::Eof | Inbound::ReadError => return Verdict::End(AttemptEnd::WorkerFailed),
                    };
                    let observation = match decode_for_attempt(&frame, self.plan.publication_mode.candidate_policy())
                        .and_then(|frame| self.session.accept(frame))
                    {
                        Ok(observation) => observation,
                        Err(_) => return self.violation(),
                    };
                    match observation {
                        Observation::Candidate(report) => {
                            if self.session.requires_release_outcome() {
                                return self.complete_candidate(report).await;
                            }
                            return Verdict::Candidate(report);
                        }
                        Observation::ReleaseFailed => return self.violation(),
                        Observation::LoadFailed(code) | Observation::ExecutionFailed(code) => {
                            self.note(DiagnosticCategory::WorkerDeclaredFailure);
                            return Verdict::End(AttemptEnd::declared(code));
                        }
                        Observation::Rejected => {
                            self.note(DiagnosticCategory::WorkerDeclaredFailure);
                            return Verdict::End(AttemptEnd::WorkerFailed);
                        }
                        Observation::Progress { stage, fraction } => {
                            silent_since = Instant::now();
                            let (class, update) =
                                self.coalescer.report(&stage, fraction, Instant::now());
                            match class {
                                ProgressClass::Known => {}
                                ProgressClass::UnknownFraction => {
                                    self.note(DiagnosticCategory::UnknownProgress)
                                }
                                ProgressClass::UnlistedStage => {
                                    self.note(DiagnosticCategory::UnlistedStage)
                                }
                            }
                            self.publish(update);
                        }
                        // Responsiveness only: no bound, deadline or progress moves.
                        Observation::Pong
                        | Observation::Hello
                        | Observation::Configured
                        | Observation::Loaded
                        | Observation::CancelAcknowledged
                        | Observation::Released
                        | Observation::ShutdownAcknowledged => {}
                    }
                }
                () = sleep_until(Some(next_ping)) => {
                    next_ping = Instant::now() + limits.ping_interval;
                    if self.session.ping_outstanding() {
                        // Unresponsive control warns; it never fails the job.
                        self.note(DiagnosticCategory::ControlUnresponsive);
                    } else if let Ok(Some(ping)) = self.session.ping() {
                        let write_bound = remaining(phase_deadline, limits.handshake).min(limits.handshake);
                        match self.send_control(ping, write_bound).await {
                            Ok(true) => {}
                            Ok(false) => self.note(DiagnosticCategory::ControlUnresponsive),
                            Err(verdict) => return verdict,
                        }
                    }
                }
                () = sleep_until(flush_at) => {
                    let update = self.coalescer.flush(Instant::now());
                    self.publish(update);
                }
                () = sleep_until(silence_at) => {
                    self.note(DiagnosticCategory::SilentStage);
                    silent_since = Instant::now();
                }
            }
        }
    }

    /// The candidate stays private until the assigned worker releases its grant
    /// and acknowledges the same shutdown. Native cleanup follows separately.
    async fn complete_candidate(&mut self, report: CandidateReport) -> Verdict {
        let limit = self.shutdown.cap_cooperative(self.plan.limits.shutdown);
        let deadline = self.dispatch.timing.deadline();
        let Ok(command) = self.session.shutdown("attempt_complete") else {
            return self.violation();
        };
        let complete = async {
            if !self.control.send(command, limit).await {
                return Verdict::End(AttemptEnd::WorkerFailed);
            }
            let mut released = false;
            loop {
                let frame = match self.control.next().await {
                    Inbound::Frame(frame) => frame,
                    Inbound::Violation(_) => return Verdict::End(AttemptEnd::ProtocolError),
                    Inbound::Eof | Inbound::ReadError => {
                        return Verdict::End(AttemptEnd::WorkerFailed);
                    }
                };
                match decode_for_attempt(&frame, self.plan.publication_mode.candidate_policy())
                    .and_then(|frame| self.session.accept(frame))
                {
                    Ok(Observation::Released) if !released => released = true,
                    Ok(Observation::ReleaseFailed) if !released => {
                        return Verdict::End(AttemptEnd::ReleaseNetworkDenied);
                    }
                    Ok(Observation::ShutdownAcknowledged) if released => {
                        return match self.control.next().await {
                            Inbound::Eof => Verdict::Candidate(report),
                            Inbound::ReadError => Verdict::End(AttemptEnd::WorkerFailed),
                            Inbound::Frame(_) | Inbound::Violation(_) => {
                                Verdict::End(AttemptEnd::ProtocolError)
                            }
                        };
                    }
                    Ok(Observation::Pong) => {}
                    _ => return Verdict::End(AttemptEnd::ProtocolError),
                }
            }
        };
        tokio::select! {
            biased;
            changed = self.stop.changed() => {
                let intent = if changed.is_ok() { *self.stop.borrow_and_update() } else { StopIntent::EngineShutdown };
                Verdict::End(AttemptEnd::Stopped(intent))
            }
            () = sleep_until(deadline) => Verdict::End(AttemptEnd::DeadlineExceeded),
            result = tokio::time::timeout(limit, complete) => result.unwrap_or(Verdict::End(AttemptEnd::WorkerFailed)),
        }
    }

    /// Cooperative stop within its own bound; then external termination
    /// always follows. Late reports (including a candidate) are ignored.
    async fn cooperate(&mut self, verdict: &Verdict) -> bool {
        let mut limits = self.plan.limits;
        limits.shutdown = self.shutdown.cap_cooperative(limits.shutdown);
        limits.cooperative_cancel = self.shutdown.cap_cooperative(limits.cooperative_cancel);
        let reason = match verdict {
            Verdict::Candidate(_) if self.session.requires_release_outcome() => return false,
            Verdict::Candidate(_) => {
                if let Ok(frame) = self.session.shutdown("attempt_complete")
                    && self.control.send(frame, limits.shutdown).await
                {
                    self.await_ack(
                        |o| matches!(o, Observation::ShutdownAcknowledged),
                        limits.shutdown,
                    )
                    .await;
                }
                return false;
            }
            Verdict::End(AttemptEnd::DeadlineExceeded) => CancelReason::Deadline,
            Verdict::End(AttemptEnd::Stopped(StopIntent::UserCancel)) => CancelReason::UserCancel,
            Verdict::End(AttemptEnd::Stopped(_)) => CancelReason::EngineShutdown,
            // Protocol errors and failures are contained without cooperation.
            Verdict::End(_) => return false,
        };
        if let Ok(frame) = self.session.cancel(reason)
            && self.control.send(frame, limits.cooperative_cancel).await
        {
            return self
                .await_ack(
                    |o| matches!(o, Observation::CancelAcknowledged),
                    limits.cooperative_cancel,
                )
                .await;
        }
        false
    }

    async fn await_ack(&mut self, wanted: fn(&Observation) -> bool, bound: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        while let Ok(Inbound::Frame(text)) =
            tokio::time::timeout_at(deadline, self.control.next()).await
        {
            // Termination follows regardless; stopping traffic stays bounded.
            if let Ok(observation) =
                decode_for_attempt(&text, self.plan.publication_mode.candidate_policy())
                    .and_then(|f| self.session.accept(f))
                && wanted(&observation)
            {
                return tokio::time::Instant::now() < deadline;
            }
        }
        false
    }
}

async fn terminate<P: SupervisedProcess>(
    mut process: P,
    bound: Duration,
) -> (AttemptCleanup, NativeCleanupObservation) {
    let deadline = Instant::now() + bound;
    let task = tokio::task::spawn_blocking(move || process.terminate_tree(deadline));
    // The blocking call keeps ownership if it outlives this bound; the
    // uncertainty is reported and holds stay. A timeout cannot establish cleanup.
    match tokio::time::timeout(bound, task).await {
        Ok(Ok(Ok(evidence))) => (
            AttemptCleanup::Confirmed(evidence),
            NativeCleanupObservation::LIVE,
        ),
        Ok(Ok(Err(fault))) => (
            AttemptCleanup::Fault(fault_code(fault)),
            NativeCleanupObservation::FAULT,
        ),
        Ok(Err(_)) => (
            AttemptCleanup::Fault(fault_code(CleanupFault::NativeFailure)),
            NativeCleanupObservation::FAULT,
        ),
        Err(_) => (
            AttemptCleanup::Fault(fault_code(CleanupFault::Deadline)),
            NativeCleanupObservation::PENDING,
        ),
    }
}

pub(crate) struct WorkerSupervisor;

pub(crate) struct Supervision<'a> {
    pub(crate) shutdown: &'a ShutdownClock,
    pub(crate) occupied: Option<(&'a Arc<ResourceMonitor>, &'a mut Option<DeviceSample>)>,
}

impl WorkerSupervisor {
    /// Supervise one attempt end to end. `ledger` durably records the launch
    /// identity; `observations` receives coalesced phase/progress snapshots
    /// for the Store (latest only).
    pub(crate) async fn run<L: WorkerLauncher, K: LaunchLedger>(
        dispatch: &DispatchRecord,
        plan: AttemptPlan,
        launcher: L,
        ledger: Arc<K>,
        stop: watch::Receiver<StopIntent>,
        observations: &watch::Sender<Option<ObservationUpdate>>,
    ) -> AttemptExit {
        let clock = ShutdownClock::default();
        Self::run_until(
            dispatch,
            plan,
            launcher,
            ledger,
            stop,
            observations,
            Supervision {
                shutdown: &clock,
                occupied: None,
            },
        )
        .await
    }

    /// `run`, with every stop phase capped by the engine's shared shutdown
    /// deadline once `shutdown` has one.
    pub(crate) async fn run_until<L: WorkerLauncher, K: LaunchLedger>(
        dispatch: &DispatchRecord,
        plan: AttemptPlan,
        launcher: L,
        ledger: Arc<K>,
        stop: watch::Receiver<StopIntent>,
        observations: &watch::Sender<Option<ObservationUpdate>>,
        supervision: Supervision<'_>,
    ) -> AttemptExit {
        let Supervision { shutdown, occupied } = supervision;
        let capture = Arc::new(Mutex::new(DiagnosticCapture::default()));
        let summary = |capture: &Arc<Mutex<DiagnosticCapture>>| {
            capture
                .lock()
                .map(|c| c.summary())
                .unwrap_or_else(|_| DiagnosticCapture::default().summary())
        };
        let ended = |end, cleanup, capture: &Arc<Mutex<DiagnosticCapture>>| AttemptExit::Ended {
            end,
            cleanup,
            diagnostics: summary(capture),
        };
        let note = |category| {
            if let Ok(mut c) = capture.lock() {
                c.note(category);
            }
        };
        let intent = *stop.borrow();
        if intent != StopIntent::Continue {
            return ended(
                AttemptEnd::Stopped(intent),
                AttemptCleanup::NeverLaunched(NeverLaunched::new(&dispatch.attempt_id)),
                &capture,
            );
        }
        // The Store's original budget; a late start gets no new one.
        if dispatch.timing.expired() {
            note(DiagnosticCategory::DeadlineExceeded);
            return ended(
                AttemptEnd::DeadlineExceeded,
                AttemptCleanup::NeverLaunched(NeverLaunched::new(&dispatch.attempt_id)),
                &capture,
            );
        }
        let limits = plan.limits;
        let installation_budget = launcher.installation_check_budget();
        let ceiling = if installation_budget.is_some() {
            SupervisionLimits::managed(
                plan.device_grant
                    .as_ref()
                    .map(|grant| grant.accelerator_kind),
            )
        } else {
            SupervisionLimits::CONTRACT
        };
        if !limits.within(ceiling) {
            note(DiagnosticCategory::LaunchFailed);
            return ended(
                AttemptEnd::LaunchFailed,
                AttemptCleanup::NeverLaunched(NeverLaunched::new(&dispatch.attempt_id)),
                &capture,
            );
        }
        let identity = SessionIdentity {
            session_id: dispatch.session_id.clone(),
            grant_id: dispatch.grant_id.clone(),
            assignment: Assignment {
                job_id: dispatch.job_id.as_str().to_owned(),
                attempt_id: dispatch.attempt_id.clone(),
            },
        };
        let launch_identity = identity.clone();
        let start = tokio::time::Instant::now();
        let preflight_deadline = start + installation_budget.unwrap_or(limits.launch);
        // Until preflight completes we alone own the launcher. Revoking it
        // establishes non-start even if an in-flight file read finishes late.
        let mut interrupt = stop.clone();
        let checked = tokio::select! {
            biased;
            _ = interrupt.wait_for(|intent| *intent != StopIntent::Continue) => Err(()),
            _ = shutdown.started() => Err(()),
            () = sleep_until(dispatch.timing.deadline()) => Err(()),
            () = tokio::time::sleep_until(preflight_deadline) => Err(()),
            result = launcher.preflight() => result,
        };
        let intent = *stop.borrow();
        let interrupted = if intent != StopIntent::Continue {
            Some(AttemptEnd::Stopped(intent))
        } else if shutdown.deadline().is_some() || stop.has_changed().is_err() {
            Some(AttemptEnd::Stopped(StopIntent::EngineShutdown))
        } else if dispatch.timing.expired() {
            note(DiagnosticCategory::DeadlineExceeded);
            Some(AttemptEnd::DeadlineExceeded)
        } else {
            None
        };
        let Some(launcher) = checked
            .ok()
            .filter(|_| interrupted.is_none() && tokio::time::Instant::now() < preflight_deadline)
        else {
            return ended(
                interrupted.unwrap_or_else(|| {
                    note(DiagnosticCategory::LaunchFailed);
                    AttemptEnd::LaunchFailed
                }),
                AttemptCleanup::NeverLaunched(NeverLaunched::new(&dispatch.attempt_id)),
                &capture,
            );
        };
        let launch_start = if installation_budget.is_some() {
            tokio::time::Instant::now()
        } else {
            start
        };
        let launch_deadline = launch_start + limits.launch;
        let launch_deadline = dispatch
            .timing
            .deadline()
            .map_or(launch_deadline, |deadline| {
                launch_deadline.min(tokio::time::Instant::from_std(deadline))
            });
        let launch = tokio::task::spawn_blocking(move || {
            launcher.launch_before(&launch_identity, launch_deadline.into_std())
        });
        let launched = match tokio::time::timeout_at(launch_deadline, launch).await {
            Ok(Ok(Ok(launched))) => launched,
            Ok(Ok(Err(LaunchFailure::NotStarted))) => {
                note(DiagnosticCategory::LaunchFailed);
                return ended(
                    AttemptEnd::LaunchFailed,
                    AttemptCleanup::NeverLaunched(NeverLaunched::new(&dispatch.attempt_id)),
                    &capture,
                );
            }
            // Uncertain, panicked or still running past the launch bound.
            _ => {
                note(DiagnosticCategory::LaunchFailed);
                note(DiagnosticCategory::CleanupFault);
                return ended(
                    AttemptEnd::LaunchFailed,
                    AttemptCleanup::Fault("cleanup_launch_unverified"),
                    &capture,
                );
            }
        };
        // Record the native identity within the launch bound, before any
        // command. Failure, rejection or timeout (the write may still land)
        // leaves ownership undurable: no command is sent, the tree is
        // terminated, and holds stay because the Store would refuse release.
        let record = LaunchRecord {
            attempt: AttemptRef::from(dispatch),
            identity: launched.process.identity(),
        };
        #[cfg(feature = "test-support")]
        let observed_identity = plan.evidence.as_ref().map(|_| record.identity.clone());
        let qualified_launch = plan.qualification.as_ref().map(|_| record.clone());
        let launch_ledger = Arc::clone(&ledger);
        let write = tokio::task::spawn_blocking(move || launch_ledger.record_launch(record));
        if !matches!(
            tokio::time::timeout_at(launch_deadline, write).await,
            Ok(Ok(Ok(())))
        ) {
            note(DiagnosticCategory::LaunchFailed);
            note(DiagnosticCategory::CleanupFault);
            let Launched { mut process, .. } = launched;
            // The worker never starts work; it exits at end-of-file.
            process.abandon_start_gate();
            let cleanup = match terminate(process, shutdown.cap(limits.termination)).await.0 {
                AttemptCleanup::Confirmed(_) => AttemptCleanup::Fault(IDENTITY_UNRECORDED),
                other => other,
            };
            return ended(AttemptEnd::LaunchFailed, cleanup, &capture);
        }
        // Only a durably recorded identity lets a gated worker start. A
        // failed write means it never started; the recorded identity lets
        // confirmed termination release normally.
        let mut launched = launched;
        let stopped = *stop.borrow();
        let before_gate = if stopped != StopIntent::Continue {
            Some(AttemptEnd::Stopped(stopped))
        } else if shutdown.deadline().is_some() {
            Some(AttemptEnd::Stopped(StopIntent::EngineShutdown))
        } else if dispatch.timing.expired() {
            Some(AttemptEnd::DeadlineExceeded)
        } else {
            None
        };
        if let Some(end) = before_gate {
            launched.process.abandon_start_gate();
            let (cleanup, _) = terminate(launched.process, shutdown.cap(limits.termination)).await;
            return ended(end, cleanup, &capture);
        }
        if launched.process.open_start_gate().is_err() {
            note(DiagnosticCategory::LaunchFailed);
            let Launched { process, .. } = launched;
            let (cleanup, _) = terminate(process, shutdown.cap(limits.termination)).await;
            if !matches!(cleanup, AttemptCleanup::Confirmed(_)) {
                note(DiagnosticCategory::CleanupFault);
            }
            return ended(AttemptEnd::LaunchFailed, cleanup, &capture);
        }
        let Launched {
            process,
            control_from_worker,
            control_to_worker,
            diagnostics,
            stdout,
        } = launched;
        let reclamation_window = occupied.as_ref().map_or(Duration::ZERO, |(resources, _)| {
            Duration::from_millis(resources.policy().reclamation_timeout_ms)
        });
        let occupied = occupied.and_then(|(resources, anchor)| {
            let grant = dispatch.allocation.as_ref()?;
            grant.physical_id.as_ref()?;
            let root = dissect3d_platform::ProcessWatcher::new(&process.identity().process).ok()?;
            Some((resources, grant, root, anchor))
        });
        let mut stop_observation = stop.clone();
        // Drain diagnostics separately so a full pipe cannot block the worker;
        // bytes past the cap are counted and discarded. Aborted after cleanup:
        // a surviving descendant may keep the pipe open.
        let drain_capture = Arc::clone(&capture);
        let mut drain =
            tokio::spawn(async move { drain_diagnostics(diagnostics, Some(&drain_capture)).await });
        let mut stdout = stdout.map(|pipe| tokio::spawn(drain_diagnostics(pipe, None)));
        let mut attempt = Attempt {
            dispatch,
            plan: &plan,
            control: Control::new(control_from_worker, control_to_worker),
            session: Session::new(identity, plan.expectation.clone())
                .with_publication_mode(plan.publication_mode)
                .with_device_grant(plan.device_grant.clone()),
            coalescer: ProgressCoalescer::new(
                AttemptPhase::Handshake,
                limits.progress_interval,
                plan.stage_policy,
            ),
            capture: Arc::clone(&capture),
            stop,
            observations,
            shutdown,
        };
        let initial = attempt.coalescer.flush(Instant::now());
        attempt.publish(initial);
        let verdict = if let Some((resources, grant, root, anchor)) = occupied {
            let mut boundary = None;
            let verdict = {
                let drive = attempt.drive();
                tokio::pin!(drive);
                tokio::select! {
                    biased;
                    verdict = &mut drive => verdict,
                    () = async {
                        tokio::select! {
                            biased;
                            _ = shutdown.started() => boundary = Some(Instant::now()),
                            _ = stop_observation.wait_for(|intent| *intent != StopIntent::Continue) => {
                                boundary = Some(Instant::now());
                            }
                            exit_observed = crate::execution::reclamation::observe_occupied(
                                resources, grant, root, observations.subscribe(), anchor,
                            ) => boundary = exit_observed,
                        }
                    } => drive.await,
                }
            };
            let boundary = boundary.unwrap_or_else(Instant::now);
            let window = Duration::from_millis(resources.policy().reclamation_timeout_ms);
            crate::execution::reclamation::freeze_occupied(anchor, boundary, window);
            verdict
        } else {
            attempt.drive().await
        };
        let verified_hello = attempt.session.phase() != Phase::AwaitHello;
        attempt.phase(AttemptPhase::Stopping);
        let cancel_acknowledged = attempt.cooperate(&verdict).await;
        drop(attempt);
        #[cfg(feature = "test-support")]
        let emit = |fact| {
            if let (Some(observer), Some(identity)) = (&plan.evidence, &observed_identity) {
                observer.observe(AttemptEvidence {
                    job_id: dispatch.job_id.clone(),
                    attempt_id: dispatch.attempt_id.clone(),
                    launch_id: conformance_launch_id(identity),
                    fact,
                });
            }
        };
        #[cfg(feature = "test-support")]
        if cancel_acknowledged {
            emit(AttemptFact::CancelAcknowledged);
        }
        let (cleanup, native_cleanup) = terminate(process, shutdown.cap(limits.termination)).await;
        if let (Some(launch), Some(target), Some(stdout)) = (
            qualified_launch,
            plan.qualification.as_deref(),
            stdout.as_mut(),
        ) && verified_hello
        {
            let drain_end = Instant::now() + EVIDENCE_DRAIN;
            let drain_end = dispatch
                .timing
                .deadline()
                .map_or(drain_end, |end| drain_end.min(end));
            let (complete, offline_guard) =
                finish_qualification_diagnostics(drain_end, shutdown, &mut drain, stdout, &capture)
                    .await;
            let native_cleanup = if matches!(&cleanup, AttemptCleanup::Confirmed(evidence) if evidence.identity() != &launch.identity)
            {
                NativeCleanupObservation::FAULT
            } else {
                native_cleanup
            };
            let evidence = CollectedObservation {
                target: target.clone(),
                offline_guard,
                cancel_acknowledged,
                native_cleanup,
                complete,
                reclamation_window,
            };
            // Recording is bounded independently from draining. An expired
            // drain can still leave an explicitly incomplete observation.
            let deadline = shutdown.cap_deadline(Instant::now() + EVIDENCE_DRAIN);
            let _ = tokio::task::spawn_blocking(move || {
                ledger.stage_qualification(launch, evidence, deadline)
            })
            .await;
        }
        #[cfg(feature = "test-support")]
        emit(AttemptFact::NativeCleanup {
            confirmed: matches!(&cleanup, AttemptCleanup::Confirmed(evidence)
                if Some(evidence.identity()) == observed_identity.as_ref()),
        });
        // The worker's last diagnostics may still be in the pipe. A surviving
        // descendant can hold it open, so the wait is bounded.
        #[cfg(feature = "test-support")]
        if plan.evidence.is_some() {
            let _ = tokio::time::timeout(EVIDENCE_DRAIN, &mut drain).await;
            if let Some(guard) = capture
                .lock()
                .ok()
                .and_then(|capture| OfflineGuard::from_diagnostics(capture.retained()))
            {
                emit(AttemptFact::OfflineGuard(guard));
            }
        }
        #[cfg(feature = "test-support")]
        if !matches!(
            (&verdict, &cleanup),
            (Verdict::Candidate(_), AttemptCleanup::Confirmed(_))
        ) {
            emit(AttemptFact::End);
        }
        drain.abort();
        if let Some(stdout) = stdout {
            stdout.abort();
        }
        if matches!(cleanup, AttemptCleanup::Fault(_)) {
            note(DiagnosticCategory::CleanupFault);
        }
        match (verdict, cleanup) {
            (Verdict::Candidate(report), AttemptCleanup::Confirmed(evidence)) => {
                AttemptExit::Candidate {
                    report,
                    cleanup: evidence,
                    diagnostics: summary(&capture),
                }
            }
            (Verdict::Candidate(_), cleanup) => {
                ended(AttemptEnd::CleanupUnconfirmed, cleanup, &capture)
            }
            (Verdict::End(end), cleanup) => ended(end, cleanup, &capture),
        }
    }
}
