//! Foreground `run` with polling observation.
//!
//! Submits through the negotiated `we-0.1` boundary, observes authoritative
//! snapshots with a bounded poll cadence and optional monotonic
//! `--observe-timeout-ms`, uses `download_result` for `--output DIR`, and
//! handles Esc and two-stage Ctrl+C.

pub(crate) mod interrupt;

#[cfg(test)]
#[path = "foreground/esc_regressions.rs"]
mod esc_regressions;

use crate::args::RunArgs;
use crate::commands::execution::request::ExecutionRequest;
use crate::commands::execution::submit::{
    parse_or_generate_key, persist_fresh_execution_record, random_hex,
    save_execution_receipt_or_cr_cs_01,
};
use crate::commands::execution::{
    ExecutionMode, detect_mode, execution_client_error, execution_send_error,
    operation_unavailable, require_execution_ops, usage_error,
};
use crate::commands::foreground::interrupt::{InterruptAction, InterruptStateMachine};
use crate::commands::job_outcome::{Promise, exit_code, render_outcome};
use crate::commands::observe::reconnect::{ReconnectContext, TrustPin};
use crate::commands::observe::renderer::ControlAnnouncement;
use crate::commands::observe::signals::{CtrlCListener, ObservationSignals, TerminationSignals};
use crate::commands::observe::{
    ObserveEnd, ObserveTimeout, PollStop, poll_foreground_observation, sleep_until_optional,
};
use crate::commands::preparation::handoff::{preparation_failure, prepare_for_run};
use crate::commands::results::{DownloadError, DownloadReport, download_result};
use crate::commands::{CommandError, CommandErrorContext, data_root, tokio_runtime};
use crate::config::ConfigFile;
use crate::connection::Profile;
use crate::output::{
    CommandOutcome, ErrorInfo, ObservationEndReason, ObservationMetadata, ObservationTransport,
    write_stderr_line,
};
use crate::submissions::execution::PendingExecutionRecord;
use dissect3d_api::{
    Client, ClientError, ClientLimits, ExecutionCapability, ExecutionJobSnapshot,
    ExecutionJobState, InputRef, InventoryDetail, JOB_CONTRACT, JobId, ModelDetail, ModelLookup,
    ObservationScope, PageQuery, SubmissionClientError, SubmissionId, SubmittedTask, TaskKey,
    TaskListQuery,
};
use dissect3d_platform::{EscAvailability, InteractiveEscGuard, TerminalKey};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;

pub(crate) struct ForegroundOutcome {
    pub(crate) exit_code: i32,
    pub(crate) outcome: CommandOutcome,
}

pub(crate) fn run_foreground(
    args: RunArgs,
    non_interactive: bool,
    config: &ConfigFile,
    config_path: &Path,
    limits: ClientLimits,
) -> Result<ForegroundOutcome, CommandError> {
    let observe_timeout = args
        .observe_timeout_ms
        .as_deref()
        .map(ObserveTimeout::parse)
        .transpose()?;
    if let Some(dir) = &args.output
        && dir.as_os_str().is_empty()
    {
        return Err(usage_error("Output directory path is required"));
    }
    let cwd = std::env::current_dir()
        .map_err(|_| usage_error("Current working directory is unavailable"))?;
    let (mut definition, policy) = ExecutionRequest::from_args(&args.definition, &cwd)?;
    definition.validate_execution_features()?;
    let key = parse_or_generate_key(args.definition.idempotency_key.as_deref())?;

    let root = data_root(config, config_path).ok_or_else(|| CommandError {
        category: "engine_unavailable",
        message: "Configure an engine connection before running a job",
        exit_code: 3,
        context: Some(Box::new(CommandErrorContext {
            accepted: Some(serde_json::Value::Bool(false)),
            ..Default::default()
        })),
    })?;
    let profile = Profile::open(config_path).map_err(CommandError::connection)?;
    let engine = profile
        .connection(&root, limits.connect_timeout, limits)
        .map_err(CommandError::connection)?;
    let credential = profile
        .credential_snapshot(config, &engine)
        .map_err(CommandError::connection)?;
    let installation_id = credential.installation_id.clone();
    let client_id = credential.client_id.clone();
    let pin = TrustPin::from_initial(&engine, &credential).map_err(CommandError::connection)?;
    let mut client = engine
        .client(credential)
        .map_err(CommandError::connection)?;
    let reconnect = ReconnectContext {
        data_root: root,
        config_path: config_path.to_owned(),
        config: config.clone(),
        limits,
        pin,
    };

    let runtime = tokio_runtime();
    let (operation, mut preparation_signals) = if args.prepare {
        let (operation, signals) = match runtime.block_on(prepare_for_run(
            &mut client,
            &reconnect,
            &mut definition,
            args.allow_network_prepare,
            observe_timeout,
        )) {
            Ok(operation) => operation,
            Err(error) => {
                runtime.shutdown_timeout(Duration::from_millis(250));
                return Err(preparation_failure(error));
            }
        };
        write_stderr_line(&format!(
            "Phase 2: preparation operation {} succeeded. Checking job acceptance.",
            operation.as_str()
        ));
        (Some(operation), Some(signals))
    } else {
        (None, None)
    };
    let job_error = |mut error: CommandError| {
        if let Some(operation) = &operation {
            error
                .context
                .get_or_insert_with(Default::default)
                .operation_id = Some(operation.as_str().to_owned());
        }
        error
    };
    let mode = if let Some(signals) = preparation_signals.as_mut() {
        let mode = runtime
            .block_on(async {
                tokio::select! {
                    biased;
                    () = signals.interrupted() => Ok(None),
                    mode = detect_mode(&client) => mode.map(Some),
                }
            })
            .map_err(job_error)?;
        let Some(mode) = mode else {
            runtime.shutdown_timeout(Duration::from_millis(250));
            let mut result = before_send_interrupted();
            if let Some(operation) = &operation {
                result.outcome = result.outcome.with_operation_id(operation.as_str());
            }
            return Ok(result);
        };
        mode
    } else {
        runtime.block_on(detect_mode(&client)).map_err(job_error)?
    };
    let ExecutionMode::Negotiated {
        capability,
        granted_operations,
    } = mode
    else {
        return Err(job_error(operation_unavailable(
            "Foreground run requires an engine advertising job_execution",
        )));
    };
    require_execution_ops(
        &capability,
        &granted_operations,
        &["inputs.create", "jobs.submit", "jobs.show"],
    )
    .map_err(job_error)?;
    let mut controls = {
        let _entered = runtime.enter();
        ForegroundControls::install(non_interactive, preparation_signals).map_err(job_error)?
    };

    let result = runtime.block_on(async {
        // Phase: BeforeSend — resolve selection, capture inputs, persist record.
        let (task, references, identities) = {
            let prepared = resolve_and_capture(&client, &capability, &definition);
            tokio::pin!(prepared);
            loop {
                tokio::select! {
                    biased;
                    event = controls.event() => match event {
                        ForegroundEvent::CtrlC | ForegroundEvent::Terminate => {
                            return Ok(before_send_interrupted());
                        }
                        ForegroundEvent::Esc(_) => {}
                    },
                    result = &mut prepared => break result?,
                }
            }
        };

        let body = definition.to_execution_body(task, references, policy)?;
        let body_utf8 = String::from_utf8(body.as_bytes().to_vec())
            .map_err(|_| usage_error("Execution request body must be valid UTF-8"))?;
        let sub_id = SubmissionId::parse(format!("sub_{}", random_hex()?))
            .map_err(|_| usage_error("Could not generate submission ID"))?;
        let record = PendingExecutionRecord {
            record_version: "1.1".into(),
            sub_id,
            installation_id,
            client_id,
            operation: "jobs.submit".into(),
            key,
            job_contract: JOB_CONTRACT.into(),
            request_body_utf8: Some(body_utf8),
            source_job_id: None,
            input_identities: identities,
            receipt: None,
        };
        let record_lease = persist_fresh_execution_record(&profile, &record)?;

        // Phase: InFlight — send once, racing against first/second Ctrl+C.
        controls.state.enter_in_flight();
        let receipt = {
            let send_fut = client.submit_execution_job_with(&capability, &record.key, &body);
            tokio::pin!(send_fut);
            loop {
                tokio::select! {
                    biased;
                    event = controls.event() => match event {
                        ForegroundEvent::CtrlC => match controls.state.on_interrupt() {
                            InterruptAction::AckAndKeepWaiting => {
                                write_stderr_line(
                                    "Interrupt received before acceptance receipt; waiting for engine reply (press Ctrl+C again to stop waiting with uncertain status)",
                                );
                            }
                            InterruptAction::ExitUncertain => {
                                return Ok(pre_receipt_uncertain(&record));
                            }
                            _ => {}
                        },
                        ForegroundEvent::Terminate => {
                            return Ok(pre_receipt_uncertain(&record));
                        }
                        ForegroundEvent::Esc(_) => {}
                    },
                    result = &mut send_fut => {
                        break result.map_err(|error| {
                            execution_send_error(error, &record.sub_id, &record.key, false)
                        })?;
                    }
                }
            }
        };

        save_execution_receipt_or_cr_cs_01(&record, &receipt, |rec, acc| {
            record_lease.save_receipt(rec, acc)
        })?;
        drop(record_lease);
        witness_mark(WITNESS_RECEIPT, receipt.job_id.as_str());

        let job_id = receipt.job_id;
        let deadline = observe_timeout.map(|timeout| Instant::now() + timeout.duration());
        if let Some(InterruptAction::SendCancel(id)) = controls.on_accepted(job_id.clone())
            && let Err(stop) = controls.request_cancel_once(&client, &capability, &id, deadline).await
        {
            return Ok(render_foreground_end(&cancel_wait_end(job_id, stop)));
        }
        // Retire Esc input queued before the receipt so it cannot detach this run.
        if let Err(stop) = controls.arm(&client, &capability, &job_id, deadline).await {
            return Ok(render_foreground_end(&cancel_wait_end(job_id, stop)));
        }

        witness_mark(
            WITNESS_OBSERVATION_STARTED,
            if controls.armed_at.is_some() { job_id.as_str() } else { "" },
        );
        let session = poll_foreground_observation(
            client,
            capability,
            job_id,
            &reconnect,
            deadline,
            &mut controls,
        )
        .await;
        if let Some(guard) = controls.esc_guard.take() {
            let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
        }
        match session.end {
            ObserveEnd::Terminal { snapshot, reconnect_attempts } =>
                finish_terminal(&session.client, snapshot, args.output, reconnect_attempts).await,
            ObserveEnd::EscDetached { ref job_id, .. } => {
                let job_id = job_id.as_str();
                write_stderr_line(&format!(
                    "Detached foreground observation for job {job_id}; job continues under engine ownership. Inspect with `dissect3d jobs show {job_id}` or reattach with `dissect3d jobs watch {job_id}` / `dissect3d jobs wait {job_id}`."
                ));
                Ok(render_foreground_end(&session.end))
            }
            end => Ok(render_foreground_end(&end)),
        }
    });
    drop(controls);
    runtime.shutdown_timeout(Duration::from_millis(250));
    result.map_err(job_error).map(|mut result| {
        if let Some(operation) = &operation {
            result.outcome = result.outcome.with_operation_id(operation.as_str());
        }
        result
    })
}

#[cfg(feature = "native-test-hooks")]
use dissect3d_platform::native_witness::{
    OBSERVATION_STARTED as WITNESS_OBSERVATION_STARTED, RECEIPT as WITNESS_RECEIPT,
};
#[cfg(not(feature = "native-test-hooks"))]
const WITNESS_RECEIPT: &str = "";
#[cfg(not(feature = "native-test-hooks"))]
const WITNESS_OBSERVATION_STARTED: &str = "";

/// Publish a foreground polling test marker when `native-test-hooks` is enabled.
fn witness_mark(name: &str, body: &str) {
    #[cfg(feature = "native-test-hooks")]
    if let Some(witness) = dissect3d_platform::native_witness::NativeWitness::from_env() {
        witness.mark(name, body);
    }
    #[cfg(not(feature = "native-test-hooks"))]
    let _ = (name, body);
}

async fn resolve_and_capture(
    client: &Client,
    capability: &ExecutionCapability,
    definition: &ExecutionRequest,
) -> Result<
    (
        SubmittedTask,
        BTreeMap<String, Vec<InputRef>>,
        Vec<dissect3d_api::InputIdentity>,
    ),
    CommandError,
> {
    let (task, _) = resolve_job_selection(client, definition).await?;
    let inputs = definition.open_inputs()?;
    let mut references: BTreeMap<String, Vec<InputRef>> = BTreeMap::new();
    let mut identities = Vec::new();
    for input in inputs {
        let receipt = client
            .create_execution_input_with(
                capability,
                tokio::fs::File::from_std(input.file),
                input.length,
                input.media_type,
            )
            .await
            .map_err(execution_client_error)?;
        references.entry(input.role).or_default().push(InputRef {
            input_id: receipt.identity.input_id.clone(),
        });
        identities.push(receipt.identity);
    }
    Ok((task, references, identities))
}
pub(super) async fn resolve_job_selection(
    client: &Client,
    definition: &ExecutionRequest,
) -> Result<(SubmittedTask, InventoryDetail<ModelDetail>), CommandError> {
    let mut model_selector = definition.model.clone();
    let declared = if definition.task.is_none() {
        let model = client
            .model(ModelLookup {
                selector: definition.model.clone(),
                ..Default::default()
            })
            .await
            .map_err(execution_client_error)?;
        model_selector = model.item.summary.support_ref;
        let tasks = client
            .tasks(TaskListQuery {
                page: PageQuery {
                    limit: Some(2),
                    cursor: None,
                },
                support_ref: Some(model_selector.clone()),
            })
            .await
            .map_err(execution_client_error)?;
        if tasks.next_cursor.is_some() {
            return Err(usage_error("Specify --task and --task-version"));
        }
        tasks
            .items
            .into_iter()
            .map(|task| SubmittedTask {
                id: task.task.id().to_owned(),
                version: task.task.version().to_owned(),
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let task = definition.select_task(&declared)?;
    definition.validate_selected_task(task.clone())?;
    let selected = client
        .model(ModelLookup {
            selector: model_selector.clone(),
            task: Some(
                TaskKey::new(&task.id, &task.version)
                    .map_err(|_| usage_error("Task ID or version is invalid"))?,
            ),
            runtime_ref: definition.runtime.clone(),
            variant: definition.variant.clone(),
        })
        .await
        .map_err(execution_client_error)?;
    let summary = &selected.item.summary;
    let [observation] = summary.observations.as_slice() else {
        return Err(execution_client_error(ClientError::InvalidResponse));
    };
    let selection = &observation.selection;
    if observation.scope != ObservationScope::Selection
        || (definition.task.is_none() && summary.support_ref != model_selector)
        || selection["support_ref"] != summary.support_ref
        || selection["task"] != serde_json::json!(task)
        || selection["runtime_ref"].as_str().is_none_or(str::is_empty)
        || selection["variant"].as_str().is_none_or(str::is_empty)
        || definition
            .variant
            .as_ref()
            .is_some_and(|variant| selection["variant"] != *variant)
    {
        return Err(execution_client_error(ClientError::InvalidResponse));
    }

    Ok((task, selected))
}

/// Bound on the reader's arming acknowledgment after acceptance; it is also
/// clamped to the observation budget.
const ARM_ACK_WAIT: Duration = Duration::from_secs(5);

/// Foreground input is scoped to the CLI process, while the engine owns the job.
pub(crate) struct ForegroundControls {
    state: InterruptStateMachine,
    /// Set after the reader acknowledges arming. Earlier Esc input is ignored.
    armed_at: Option<std::time::Instant>,
    ctrl_c: CtrlCListener,
    terminate: TerminationSignals,
    esc: mpsc::Receiver<TerminalKey>,
    esc_guard: Option<InteractiveEscGuard>,
}

pub(crate) enum ForegroundEvent {
    CtrlC,
    Terminate,
    Esc(std::time::Instant),
}

impl ForegroundControls {
    fn install(
        non_interactive: bool,
        signals: Option<ObservationSignals>,
    ) -> Result<Self, CommandError> {
        let ObservationSignals { ctrl_c, terminate } = match signals {
            Some(signals) => signals,
            None => ObservationSignals::install()?,
        };
        let (sender, esc) = mpsc::channel(8);
        let esc_guard = if non_interactive {
            None
        } else {
            match InteractiveEscGuard::activate(move |event| {
                let _ = sender.try_send(event);
            }) {
                EscAvailability::Active(guard) => Some(guard),
                EscAvailability::Unavailable(_) => None,
            }
        };
        Ok(Self {
            state: InterruptStateMachine::new(),
            armed_at: None,
            ctrl_c,
            terminate,
            esc,
            esc_guard,
        })
    }

    #[cfg(feature = "native-test-hooks")]
    pub(crate) fn witness_observation_read(&self, job_id: &JobId) {
        if self.armed_at.is_some()
            && self.state.can_esc_detach()
            && let Some(witness) = dissect3d_platform::native_witness::NativeWitness::from_env()
            && witness.read(WITNESS_OBSERVATION_STARTED).as_deref() == Some(job_id.as_str())
        {
            witness.mark(
                dissect3d_platform::native_witness::OBSERVATION_READ,
                job_id.as_str(),
            );
        }
    }

    pub(crate) fn announcement(&self) -> ControlAnnouncement {
        if self.state.waiting_for_cancellation() {
            ControlAnnouncement::ForegroundCancelWait
        } else if self.esc_guard.is_some()
            && !self.esc.is_closed()
            && self.armed_at.is_some()
            && self.state.can_esc_detach()
        {
            ControlAnnouncement::ForegroundEscActive
        } else {
            ControlAnnouncement::ForegroundEscUnavailable
        }
    }

    pub(crate) fn can_esc_detach(&self, observed_at: std::time::Instant) -> bool {
        self.state.can_esc_detach() && self.armed_at.is_some_and(|armed_at| observed_at > armed_at)
    }

    /// After acceptance, ask the reader once to retire input still queued
    /// from before the receipt and arm `Esc`. Ctrl+C and termination stay
    /// live: Ctrl+C enters the accepted/cancel-wait state machine and a late
    /// acknowledgment is then ignored. Without a reader, or when arming fails
    /// or misses its bound, `Esc` stays unavailable. `Err` ends observation.
    async fn arm(
        &mut self,
        client: &Client,
        capability: &ExecutionCapability,
        job_id: &JobId,
        deadline: Option<Instant>,
    ) -> Result<(), PollStop> {
        if !self.state.can_esc_detach() {
            return Ok(());
        }
        let Some(guard) = &self.esc_guard else {
            return Ok(());
        };
        let (sender, ack) = tokio::sync::oneshot::channel();
        let requested = guard.request_arm(move |result| {
            let _ = sender.send(result);
        });
        if requested.is_err() {
            return Ok(());
        }
        let limit = Instant::now() + ARM_ACK_WAIT;
        match self
            .finish_arming(ack, deadline.map_or(limit, |end| end.min(limit)))
            .await
        {
            Ok(()) => Ok(()),
            Err(ForegroundEvent::CtrlC) => {
                self.interrupt(job_id, Some((client, capability)), deadline)
                    .await
            }
            Err(ForegroundEvent::Terminate) => Err(PollStop::Interrupted),
            Err(ForegroundEvent::Esc(_)) => unreachable!("arming only reports process signals"),
        }
    }

    async fn finish_arming(
        &mut self,
        mut acknowledgment: tokio::sync::oneshot::Receiver<
            Result<std::time::Instant, dissect3d_platform::EscUnavailableReason>,
        >,
        deadline: Instant,
    ) -> Result<(), ForegroundEvent> {
        // The reader acknowledges before sending keys. Leave the key channel
        // untouched so a freshly queued Esc reaches the observation loop.
        tokio::select! {
            biased;
            _ = self.ctrl_c.recv() => Err(ForegroundEvent::CtrlC),
            _ = self.terminate.recv() => Err(ForegroundEvent::Terminate),
            () = tokio::time::sleep_until(deadline) => Ok(()),
            result = &mut acknowledgment => {
                if let Ok(Ok(boundary)) = result && Instant::now() < deadline {
                    self.armed_at = Some(boundary);
                }
                Ok(())
            }
        }
    }

    fn on_accepted(&mut self, job_id: JobId) -> Option<InterruptAction> {
        for _ in 0..self.esc.len() {
            let _ = self.esc.try_recv();
        }
        self.state.on_accepted(job_id)
    }

    pub(crate) async fn event(&mut self) -> ForegroundEvent {
        loop {
            tokio::select! {
                biased;
                _ = self.ctrl_c.recv() => return ForegroundEvent::CtrlC,
                _ = self.terminate.recv() => return ForegroundEvent::Terminate,
                key = self.esc.recv(), if self.esc_guard.is_some() && (!self.esc.is_closed() || !self.esc.is_empty()) => {
                    if let Some(TerminalKey::Esc { observed_at }) = key {
                        return ForegroundEvent::Esc(observed_at);
                    }
                }
            }
        }
    }

    pub(crate) async fn interrupt(
        &mut self,
        job_id: &JobId,
        connected: Option<(&Client, &ExecutionCapability)>,
        deadline: Option<Instant>,
    ) -> Result<(), PollStop> {
        match self.state.on_interrupt() {
            InterruptAction::SendCancel(id) => {
                if let Some((client, capability)) = connected {
                    self.request_cancel_once(client, capability, &id, deadline)
                        .await
                } else {
                    let job_id = job_id.as_str();
                    write_stderr_line(&format!(
                        "warning: cancel request for job {job_id} could not be sent while the engine is unavailable. Once reachable, run `dissect3d jobs cancel {job_id}` to request cancellation, or press Ctrl+C again to stop waiting."
                    ));
                    Ok(())
                }
            }
            InterruptAction::ExitDetached => Err(PollStop::CancelWaitDetached),
            other => unreachable!("unexpected observation interrupt: {other:?}"),
        }
    }

    async fn request_cancel_once(
        &mut self,
        client: &Client,
        capability: &ExecutionCapability,
        job_id: &JobId,
        deadline: Option<Instant>,
    ) -> Result<(), PollStop> {
        let cancel = client.cancel_execution_job_with(capability, job_id);
        let timeout = sleep_until_optional(deadline);
        tokio::pin!(cancel, timeout);
        let result = loop {
            tokio::select! {
                biased;
                _ = &mut timeout => return Err(PollStop::TimedOut),
                event = self.event() => match event {
                    ForegroundEvent::CtrlC => return Err(PollStop::CancelWaitDetached),
                    ForegroundEvent::Terminate => return Err(PollStop::Interrupted),
                    ForegroundEvent::Esc(_) => {}
                },
                result = &mut cancel => break result,
            }
        };
        let job_id = job_id.as_str();
        match result {
            Ok(_) => {}
            Err(
                SubmissionClientError::BeforeSend(_) | SubmissionClientError::CancelledBeforeSend,
            ) => {
                write_stderr_line(&format!(
                    "warning: cancel request for job {job_id} was not sent. Run `dissect3d jobs cancel {job_id}` to request cancellation."
                ));
            }
            Err(SubmissionClientError::Uncertain { .. } | SubmissionClientError::Rejected(_)) => {
                write_stderr_line(&format!(
                    "warning: cancel request for job {job_id} could not be confirmed; continuing to observe (press Ctrl+C again to stop waiting)"
                ));
            }
        }
        Ok(())
    }
}

fn cancel_wait_end(job_id: JobId, stop: PollStop) -> ObserveEnd {
    match stop {
        PollStop::CancelWaitDetached => ObserveEnd::CancelWaitDetached {
            job_id,
            last: None,
            reconnect_attempts: 0,
        },
        PollStop::TimedOut => ObserveEnd::TimedOut {
            job_id,
            last: None,
            reconnect_attempts: 0,
        },
        PollStop::Interrupted => ObserveEnd::Interrupted {
            job_id,
            last: None,
            reconnect_attempts: 0,
        },
        _ => unreachable!("cancel request cannot end in a polling failure"),
    }
}

fn render_foreground_end(end: &ObserveEnd) -> ForegroundOutcome {
    ForegroundOutcome {
        exit_code: exit_code(Promise::Run, end),
        outcome: render_outcome("run", Promise::Run, end),
    }
}

async fn finish_terminal(
    client: &Client,
    snapshot: Box<ExecutionJobSnapshot>,
    output_dir: Option<PathBuf>,
    reconnect_attempts: u32,
) -> Result<ForegroundOutcome, CommandError> {
    if snapshot.summary.state == ExecutionJobState::Succeeded
        && let Some(dir) = output_dir
    {
        if snapshot.summary.result_ids.is_empty() {
            return Ok(download_failed_with_succeeded_job(
                &snapshot,
                "artifact_unavailable",
                "Job succeeded, but no published result ID was reported for download",
                None,
                reconnect_attempts,
            ));
        }
        let mut reports: Vec<DownloadReport> = Vec::new();
        for result_id in &snapshot.summary.result_ids {
            match download_result(client, result_id, &dir).await {
                Ok(report) => reports.push(report),
                Err(error) => {
                    return Ok(download_failed_with_succeeded_job(
                        &snapshot,
                        error.category,
                        error.message,
                        Some(&error),
                        reconnect_attempts,
                    ));
                }
            }
        }
        return Ok(download_succeeded(&snapshot, &reports, reconnect_attempts));
    }

    let end = ObserveEnd::Terminal {
        snapshot,
        reconnect_attempts,
    };
    Ok(render_foreground_end(&end))
}

fn terminal_observation(reconnect_attempts: u32) -> ObservationMetadata {
    ObservationMetadata {
        transport: ObservationTransport::Polling,
        stale: false,
        end_reason: ObservationEndReason::Terminal,
        reconnect_attempts,
    }
}

fn download_succeeded(
    snapshot: &ExecutionJobSnapshot,
    reports: &[DownloadReport],
    reconnect_attempts: u32,
) -> ForegroundOutcome {
    let mut value = serde_json::to_value(snapshot)
        .unwrap_or_else(|_| serde_json::json!({ "job_id": snapshot.summary.job_id }));
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "downloads".to_owned(),
            serde_json::to_value(reports).unwrap_or_else(|_| serde_json::Value::Array(vec![])),
        );
    }
    ForegroundOutcome {
        exit_code: 0,
        outcome: CommandOutcome::success("run", value)
            .with_accepted(serde_json::Value::Bool(true))
            .with_job_id(snapshot.summary.job_id.as_str())
            .with_observation(terminal_observation(reconnect_attempts)),
    }
}

fn download_failed_with_succeeded_job(
    snapshot: &ExecutionJobSnapshot,
    category: &'static str,
    message: &'static str,
    download_error: Option<&DownloadError>,
    reconnect_attempts: u32,
) -> ForegroundOutcome {
    let mut value = serde_json::to_value(snapshot)
        .unwrap_or_else(|_| serde_json::json!({ "job_id": snapshot.summary.job_id }));
    if let (Some(obj), Some(err)) = (value.as_object_mut(), download_error) {
        obj.insert(
            "download".to_owned(),
            serde_json::json!({
                "result_id": err.result_id,
                "complete": false,
                "completed_files": err.completed_files,
            }),
        );
    }
    ForegroundOutcome {
        exit_code: 16,
        outcome: CommandOutcome::failure_with_context(
            "run",
            ErrorInfo::new(category, message),
            Some(serde_json::Value::Bool(true)),
            None,
            Some(value),
        )
        .with_job_id(snapshot.summary.job_id.as_str())
        .with_observation(terminal_observation(reconnect_attempts)),
    }
}

fn before_send_interrupted() -> ForegroundOutcome {
    ForegroundOutcome {
        exit_code: 18,
        outcome: CommandOutcome::failure_with_context(
            "run",
            ErrorInfo::new("interrupted", "Interrupted before the submission was sent"),
            Some(serde_json::Value::Bool(false)),
            None,
            None,
        ),
    }
}

fn pre_receipt_uncertain(record: &PendingExecutionRecord) -> ForegroundOutcome {
    let sub_id = record.sub_id.as_str();
    let message = format!(
        "Interrupted before acceptance receipt; if accepted, the job continues running uncancelled. Run `dissect3d jobs recover {sub_id}` to reconcile, then `dissect3d jobs cancel` if needed."
    );
    ForegroundOutcome {
        exit_code: 15,
        outcome: CommandOutcome::failure_with_context(
            "run",
            ErrorInfo::new("submission_uncertain", message),
            Some(serde_json::Value::Null),
            None,
            Some(serde_json::json!({
                "sub_id": record.sub_id,
                "idempotency_key": record.key,
            })),
        ),
    }
}
