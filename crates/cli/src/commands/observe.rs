//! Polling observation loop and monotonic `--observe-timeout-ms` bounds for
//! `jobs watch`, `jobs wait`, and foreground `run`.

use crate::commands::execution::{
    ExecutionMode, detect_mode, execution_client_error, operation_unavailable,
    require_execution_ops, usage_error,
};
use crate::commands::foreground::{ForegroundControls, ForegroundEvent};
use crate::commands::{CommandError, data_root, read_unconfigured};
use crate::config::ConfigFile;
use crate::connection::Profile;
use dissect3d_api::{
    Client, ClientError, ClientLimits, ExecutionCapability, ExecutionJobSnapshot,
    ExecutionJobState, JobId,
};
use reconnect::{
    MAX_RECONNECT_ATTEMPTS, PollErrorClass, ReconnectContext, ReconnectFailure, TrustPin,
    backoff_delay, classify_poll_error, reconnect_once,
};
use renderer::{ControlAnnouncement, ObservationEvent, ObservationRenderer};
use signals::{CtrlCListener, TerminationSignals};
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;

pub(crate) mod operation;
pub(crate) mod reconnect;
pub(crate) mod renderer;
pub(crate) mod signals;

pub(crate) const MIN_OBSERVE_TIMEOUT_MS: u64 = 1_000;
pub(crate) const MAX_OBSERVE_TIMEOUT_MS: u64 = 86_400_000;
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(2_000);

/// Validated finite observation deadline (`1,000..=86,400,000` ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObserveTimeout(Duration);

impl ObserveTimeout {
    pub(crate) fn from_ms(ms: u64) -> Result<Self, CommandError> {
        if !(MIN_OBSERVE_TIMEOUT_MS..=MAX_OBSERVE_TIMEOUT_MS).contains(&ms) {
            return Err(usage_error(
                "--observe-timeout-ms must be an integer between 1000 and 86400000",
            ));
        }
        Ok(Self(Duration::from_millis(ms)))
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, CommandError> {
        let ms = raw.parse::<u64>().map_err(|_| {
            usage_error("--observe-timeout-ms must be an integer between 1000 and 86400000")
        })?;
        Self::from_ms(ms)
    }

    pub(crate) fn duration(self) -> Duration {
        self.0
    }
}

/// Terminal or non-terminal end of a bounded observation loop.
pub(crate) enum ObserveEnd {
    Terminal {
        snapshot: Box<ExecutionJobSnapshot>,
        reconnect_attempts: u32,
    },
    EscDetached {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    CancelWaitDetached {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    TimedOut {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    Interrupted {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    ReconnectExhausted {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    Unauthorized {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    Incompatible {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    NotFound {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        reconnect_attempts: u32,
    },
    ObservationFailed {
        job_id: JobId,
        last: Option<Box<ExecutionJobSnapshot>>,
        error: CommandError,
        reconnect_attempts: u32,
    },
}

pub(crate) struct PollSessionResult {
    pub(crate) end: ObserveEnd,
    pub(crate) client: Client,
}

pub(crate) fn is_terminal(state: ExecutionJobState) -> bool {
    matches!(
        state,
        ExecutionJobState::Succeeded
            | ExecutionJobState::Partial
            | ExecutionJobState::Failed
            | ExecutionJobState::Canceled
            | ExecutionJobState::Interrupted
    )
}

pub(crate) fn run_observe(
    job_id: String,
    observe_timeout_ms: Option<String>,
    config: &ConfigFile,
    path: &Path,
    limits: ClientLimits,
) -> Result<ObserveEnd, CommandError> {
    let id = JobId::parse(job_id).map_err(|_| usage_error("Job ID is invalid"))?;
    let timeout = observe_timeout_ms
        .as_deref()
        .map(ObserveTimeout::parse)
        .transpose()?;
    let data_root = data_root(config, path).ok_or_else(read_unconfigured("unavailable"))?;
    let profile = Profile::open(path).map_err(CommandError::connection)?;
    let engine = profile
        .connection(&data_root, limits.connect_timeout, limits)
        .map_err(CommandError::connection)?;
    let credential = profile
        .credential_snapshot(config, &engine)
        .map_err(CommandError::connection)?;
    let pin = TrustPin::from_initial(&engine, &credential).map_err(CommandError::connection)?;
    let client = engine
        .client(credential)
        .map_err(CommandError::connection)?;
    let reconnect = ReconnectContext {
        data_root,
        config_path: path.to_owned(),
        config: config.clone(),
        limits,
        pin,
    };

    let runtime = super::tokio_runtime();
    let outcome = runtime.block_on(async {
        let ExecutionMode::Negotiated {
            capability,
            granted_operations,
        } = detect_mode(&client).await?
        else {
            return Err(operation_unavailable(
                "Job observation requires an execution-capable engine",
            ));
        };
        require_execution_ops(&capability, &granted_operations, &["jobs.show"])?;
        let _ = dissect3d_platform::enable_console_ctrl_c();
        let mut ctrl_c = CtrlCListener::install()?;
        let mut signals = TerminationSignals::install()?;
        let deadline = timeout.map(|timeout| Instant::now() + timeout.duration());
        let session = PollSession {
            client,
            capability,
            job_id: id,
            last: None,
            reconnect_attempts: 0,
        };
        let mut controls = PollControls::ObserveOnly {
            ctrl_c: &mut ctrl_c,
            signals: &mut signals,
        };
        Ok(session.run(&reconnect, deadline, &mut controls).await.end)
    });
    runtime.shutdown_timeout(Duration::from_millis(250));
    outcome
}

pub(crate) async fn poll_foreground_observation(
    client: Client,
    capability: ExecutionCapability,
    job_id: JobId,
    reconnect: &ReconnectContext,
    deadline: Option<Instant>,
    controls: &mut ForegroundControls,
) -> PollSessionResult {
    PollSession {
        client,
        capability,
        job_id,
        last: None,
        reconnect_attempts: 0,
    }
    .run(reconnect, deadline, &mut PollControls::Foreground(controls))
    .await
}

struct PollSession {
    client: Client,
    capability: ExecutionCapability,
    job_id: JobId,
    last: Option<Box<ExecutionJobSnapshot>>,
    reconnect_attempts: u32,
}

pub(crate) enum PollStop {
    EscDetached,
    CancelWaitDetached,
    TimedOut,
    Interrupted,
    ReconnectExhausted,
    Unauthorized,
    Incompatible,
    NotFound,
    ObservationFailed(CommandError),
}

impl PollSession {
    async fn run(
        mut self,
        reconnect: &ReconnectContext,
        deadline: Option<Instant>,
        controls: &mut PollControls<'_>,
    ) -> PollSessionResult {
        let result = self.poll(reconnect, deadline, controls).await;
        let Self {
            client,
            capability: _,
            job_id,
            last,
            reconnect_attempts,
        } = self;
        let end = match result {
            Ok(snapshot) => ObserveEnd::Terminal {
                snapshot,
                reconnect_attempts,
            },
            Err(PollStop::EscDetached) => ObserveEnd::EscDetached {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::CancelWaitDetached) => ObserveEnd::CancelWaitDetached {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::TimedOut) => ObserveEnd::TimedOut {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::Interrupted) => ObserveEnd::Interrupted {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::ReconnectExhausted) => ObserveEnd::ReconnectExhausted {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::Unauthorized) => ObserveEnd::Unauthorized {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::Incompatible) => ObserveEnd::Incompatible {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::NotFound) => ObserveEnd::NotFound {
                job_id,
                last,
                reconnect_attempts,
            },
            Err(PollStop::ObservationFailed(error)) => ObserveEnd::ObservationFailed {
                job_id,
                last,
                error,
                reconnect_attempts,
            },
        };
        PollSessionResult { end, client }
    }

    async fn poll(
        &mut self,
        reconnect: &ReconnectContext,
        deadline: Option<Instant>,
        controls: &mut PollControls<'_>,
    ) -> Result<Box<ExecutionJobSnapshot>, PollStop> {
        let mut renderer = ObservationRenderer::new(controls.announcement());
        let mut interval = INITIAL_POLL_INTERVAL;
        let mut consecutive = 0;
        loop {
            let connected = (consecutive == 0).then_some((&self.client, &self.capability));
            let polled = controls
                .wait_for(
                    self.client
                        .execution_job_with(&self.capability, &self.job_id),
                    deadline,
                    &self.job_id,
                    connected,
                )
                .await?;
            let snapshot = match polled {
                Ok(snapshot) => snapshot,
                Err(error) => match classify_poll_error(error) {
                    PollErrorClass::Retryable => {
                        loop {
                            let delay =
                                backoff_delay(consecutive).ok_or(PollStop::ReconnectExhausted)?;
                            renderer.emit(ObservationEvent::Reconnecting {
                                job_id: &self.job_id,
                                attempt: consecutive + 1,
                                max_attempts: MAX_RECONNECT_ATTEMPTS,
                            });
                            controls
                                .wait_for(tokio::time::sleep(delay), deadline, &self.job_id, None)
                                .await?;
                            let remaining = remaining_until(deadline);
                            if remaining == Some(Duration::ZERO) {
                                return Err(PollStop::TimedOut);
                            }
                            let discovery = async {
                                consecutive += 1;
                                self.reconnect_attempts += 1;
                                reconnect_once(reconnect, remaining).await
                            };
                            match controls
                                .wait_for(discovery, deadline, &self.job_id, None)
                                .await?
                            {
                                Ok((client, capability)) => {
                                    self.client = client;
                                    self.capability = capability;
                                    break;
                                }
                                Err(ReconnectFailure::Retryable) => {}
                                Err(ReconnectFailure::Unauthorized) => {
                                    return Err(PollStop::Unauthorized);
                                }
                                Err(ReconnectFailure::Incompatible) => {
                                    return Err(PollStop::Incompatible);
                                }
                                Err(ReconnectFailure::ObservationFailed(error)) => {
                                    return Err(PollStop::ObservationFailed(error));
                                }
                            }
                        }
                        continue;
                    }
                    PollErrorClass::Unauthorized => return Err(PollStop::Unauthorized),
                    PollErrorClass::Incompatible => return Err(PollStop::Incompatible),
                    PollErrorClass::NotFound => return Err(PollStop::NotFound),
                    PollErrorClass::ObservationFailed(error) => {
                        return Err(PollStop::ObservationFailed(execution_client_error(error)));
                    }
                },
            };
            let changed = validate_snapshot(&self.job_id, self.last.as_deref(), &snapshot)
                .map_err(|()| {
                    PollStop::ObservationFailed(execution_client_error(
                        ClientError::InvalidResponse,
                    ))
                })?;
            if self.last.is_none() {
                // Signals and terminal closure can change the available controls
                // while the first read is pending.
                renderer = ObservationRenderer::new(controls.announcement());
                #[cfg(feature = "native-test-hooks")]
                if let PollControls::Foreground(foreground) = controls {
                    foreground.witness_observation_read(&self.job_id);
                }
            }
            if consecutive != 0 {
                consecutive = 0;
                renderer.emit(ObservationEvent::Reconnected {
                    job_id: &self.job_id,
                });
            }
            renderer.emit(ObservationEvent::Snapshot(&snapshot));
            if is_terminal(snapshot.summary.state) {
                return Ok(Box::new(snapshot));
            }
            interval = if changed {
                INITIAL_POLL_INTERVAL
            } else {
                (interval * 2).min(MAX_POLL_INTERVAL)
            };
            self.last = Some(Box::new(snapshot));
            controls
                .wait_for(
                    tokio::time::sleep(interval),
                    deadline,
                    &self.job_id,
                    Some((&self.client, &self.capability)),
                )
                .await?;
        }
    }
}

enum PollControls<'a> {
    ObserveOnly {
        ctrl_c: &'a mut CtrlCListener,
        signals: &'a mut TerminationSignals,
    },
    Foreground(&'a mut ForegroundControls),
}

impl PollControls<'_> {
    fn announcement(&self) -> ControlAnnouncement {
        match self {
            Self::ObserveOnly { .. } => ControlAnnouncement::ObservationOnly,
            Self::Foreground(controls) => controls.announcement(),
        }
    }

    async fn event(&mut self) -> ForegroundEvent {
        match self {
            Self::ObserveOnly { ctrl_c, signals } => tokio::select! {
                _ = ctrl_c.recv() => ForegroundEvent::CtrlC,
                _ = signals.recv() => ForegroundEvent::Terminate,
            },
            Self::Foreground(controls) => controls.event().await,
        }
    }

    async fn wait_for<T>(
        &mut self,
        future: impl Future<Output = T>,
        deadline: Option<Instant>,
        job_id: &JobId,
        connected: Option<(&Client, &ExecutionCapability)>,
    ) -> Result<T, PollStop> {
        let timeout = sleep_until_optional(deadline);
        tokio::pin!(future, timeout);
        loop {
            let event = tokio::select! {
                biased;
                _ = &mut timeout => return Err(PollStop::TimedOut),
                event = self.event() => event,
                output = &mut future => return Ok(output),
            };
            match (&mut *self, event) {
                (_, ForegroundEvent::Terminate)
                | (Self::ObserveOnly { .. }, ForegroundEvent::CtrlC) => {
                    return Err(PollStop::Interrupted);
                }
                (Self::Foreground(controls), ForegroundEvent::CtrlC) => {
                    controls.interrupt(job_id, connected, deadline).await?
                }
                (Self::Foreground(controls), ForegroundEvent::Esc(observed_at))
                    if controls.can_esc_detach(observed_at) =>
                {
                    return Err(PollStop::EscDetached);
                }
                (_, ForegroundEvent::Esc(_)) => {}
            }
        }
    }
}

pub(crate) fn remaining_until(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()))
}

pub(crate) fn validate_snapshot(
    job_id: &JobId,
    prev: Option<&ExecutionJobSnapshot>,
    next: &ExecutionJobSnapshot,
) -> Result<bool, ()> {
    if &next.summary.job_id != job_id {
        return Err(());
    }
    match prev {
        None => Ok(true),
        Some(prev) if next.summary.snapshot_revision > prev.summary.snapshot_revision => Ok(true),
        Some(prev) if prev == next => Ok(false),
        Some(prev) if is_queued_blocker_update(prev, next) => Ok(true),
        Some(_) => Err(()),
    }
}

/// At an equal revision only a queued job's `summary.blockers` may
/// change. The whole typed snapshot is compared after taking the previous
/// blockers, so every other field, including any added later, stays covered
/// by the derived equality.
fn is_queued_blocker_update(prev: &ExecutionJobSnapshot, next: &ExecutionJobSnapshot) -> bool {
    if prev.summary.state != ExecutionJobState::Queued
        || next.summary.state != ExecutionJobState::Queued
    {
        return false;
    }
    let mut normalized = next.clone();
    normalized
        .summary
        .blockers
        .clone_from(&prev.summary.blockers);
    &normalized == prev
}

pub(crate) async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
#[path = "observe_tests.rs"]
mod tests;
