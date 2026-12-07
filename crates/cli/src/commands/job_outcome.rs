//! Command-promise exit code and envelope mapping for job observation outcomes.

use crate::commands::observe::ObserveEnd;
use crate::output::{
    CommandOutcome, ErrorInfo, ObservationEndReason, ObservationMetadata, ObservationTransport,
};
use dissect3d_api::{ExecutionJobSnapshot, ExecutionJobState, JobId};

/// The command promise determines how terminal job states map to exit codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Promise {
    Watch,
    Wait,
    Run,
}

pub(crate) fn exit_code(promise: Promise, end: &ObserveEnd) -> i32 {
    match end {
        ObserveEnd::Terminal { snapshot, .. } => match promise {
            Promise::Watch => 0,
            Promise::Wait | Promise::Run => match snapshot.summary.state {
                ExecutionJobState::Succeeded => 0,
                ExecutionJobState::Failed => 10,
                ExecutionJobState::Partial => 11,
                ExecutionJobState::Canceled => 12,
                ExecutionJobState::Interrupted => 13,
                _ => 19,
            },
        },
        ObserveEnd::EscDetached { .. } | ObserveEnd::CancelWaitDetached { .. } => 17,
        ObserveEnd::TimedOut { .. } => 14,
        ObserveEnd::Interrupted { .. } => 18,
        ObserveEnd::ReconnectExhausted { .. } => 3,
        ObserveEnd::Unauthorized { .. } => 4,
        ObserveEnd::Incompatible { .. } => 5,
        ObserveEnd::NotFound { .. } => 19,
        ObserveEnd::ObservationFailed { error, .. } => error.exit_code,
    }
}

pub(crate) fn render_outcome(command: &str, promise: Promise, end: &ObserveEnd) -> CommandOutcome {
    let accepted = matches!(promise, Promise::Run).then_some(serde_json::Value::Bool(true));
    if let ObserveEnd::Terminal {
        snapshot,
        reconnect_attempts,
    } = end
    {
        let outcome = if exit_code(promise, end) == 0 {
            let mut outcome = snapshot_success(command, snapshot);
            if let Some(accepted) = accepted {
                outcome = outcome.with_accepted(accepted);
            }
            outcome
        } else {
            let (category, message) = match snapshot.summary.state {
                ExecutionJobState::Failed => ("job_failed", "Job ended in failed state"),
                ExecutionJobState::Partial => {
                    ("job_partial", "Job ended with a declared partial outcome")
                }
                ExecutionJobState::Canceled => ("job_canceled", "Job was canceled"),
                ExecutionJobState::Interrupted => ("job_interrupted", "Job was interrupted"),
                _ => ("job_failed", "Job ended in an unexpected state"),
            };
            failure_with_snapshot(
                command,
                ErrorInfo::new(category, message),
                accepted,
                &snapshot.summary.job_id,
                Some(snapshot),
                Vec::new(),
            )
        };
        return outcome
            .with_job_id(snapshot.summary.job_id.as_str())
            .with_observation(ObservationMetadata {
                transport: ObservationTransport::Polling,
                stale: false,
                end_reason: ObservationEndReason::Terminal,
                reconnect_attempts: *reconnect_attempts,
            });
    }
    use ObservationEndReason as Reason;
    let (job_id, last, reconnect_attempts, end_reason, category, message) = match end {
        ObserveEnd::Terminal { .. } => unreachable!("terminal observation already handled"),
        ObserveEnd::EscDetached {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::EscDetached,
            "foreground_detached",
            "Foreground observation detached; reattach with jobs watch or jobs wait",
        ),
        ObserveEnd::CancelWaitDetached {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::CancelWaitDetached,
            "foreground_detached",
            "Stopped waiting for cancellation; inspect the job with jobs show",
        ),
        ObserveEnd::TimedOut {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::ObservationTimeout,
            "observation_timeout",
            "Observation timed out; job state remains engine-owned",
        ),
        ObserveEnd::Interrupted {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::Interrupted,
            "interrupted",
            "Observation interrupted; job state remains engine-owned",
        ),
        ObserveEnd::ReconnectExhausted {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::ReconnectExhausted,
            "engine_unavailable",
            "Engine became unavailable while observing job; last known state may be stale",
        ),
        ObserveEnd::Unauthorized {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::Unauthorized,
            "unauthorized",
            "The engine denied authorization to observe the job",
        ),
        ObserveEnd::Incompatible {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::Incompatible,
            "operation_unavailable",
            "The engine or credential is incompatible with this observation",
        ),
        ObserveEnd::NotFound {
            job_id,
            last,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::NotFound,
            "not_found",
            "The requested job was not found",
        ),
        ObserveEnd::ObservationFailed {
            job_id,
            last,
            error,
            reconnect_attempts,
        } => (
            job_id,
            last,
            reconnect_attempts,
            Reason::ObservationFailed,
            error.category,
            error.message,
        ),
    };
    failure_with_snapshot(
        command,
        ErrorInfo::new(category, message),
        accepted,
        job_id,
        last.as_deref(),
        stale_warnings(last.is_some() || end_reason == Reason::EscDetached),
    )
    .with_job_id(job_id.as_str())
    .with_observation(ObservationMetadata {
        transport: ObservationTransport::Polling,
        stale: true,
        end_reason,
        reconnect_attempts: *reconnect_attempts,
    })
}

fn stale_warnings(include_warning: bool) -> Vec<String> {
    if include_warning {
        vec!["last_known_state_may_be_stale".to_owned()]
    } else {
        Vec::new()
    }
}

fn snapshot_success(command: &str, snapshot: &ExecutionJobSnapshot) -> CommandOutcome {
    match serde_json::value::to_raw_value(snapshot) {
        Ok(raw) => CommandOutcome::success_raw(command, raw),
        Err(_) => CommandOutcome::success(
            command,
            serde_json::json!({ "job_id": snapshot.summary.job_id }),
        ),
    }
}

fn failure_with_snapshot(
    command: &str,
    error: ErrorInfo,
    accepted: Option<serde_json::Value>,
    job_id: &JobId,
    snapshot: Option<&ExecutionJobSnapshot>,
    warnings: Vec<String>,
) -> CommandOutcome {
    if let Some(snapshot) = snapshot
        && let Ok(raw) = serde_json::value::to_raw_value(snapshot)
    {
        return CommandOutcome::failure_with_context(command, error, accepted, None, None)
            .with_raw_data(Some(raw))
            .with_warnings(warnings);
    }
    CommandOutcome::failure_with_context(
        command,
        error,
        accepted,
        None,
        Some(serde_json::json!({ "job_id": job_id })),
    )
    .with_warnings(warnings)
}

#[cfg(test)]
#[path = "job_outcome_tests.rs"]
mod tests;
