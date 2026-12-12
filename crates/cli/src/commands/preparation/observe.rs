//! Read-only preparation observation, including bounded pinned reconnect.

use super::{failure, preparation_error, snapshot_value, terminal_failure, with_operation};
use crate::commands::CommandError;
use crate::commands::observe::reconnect::{
    PollErrorClass, ReconnectContext, ReconnectFailure, backoff_delay, classify_poll_error,
    reconnect_client,
};
use crate::commands::observe::signals::ObservationSignals;
use crate::commands::observe::{ObserveTimeout, remaining_until, sleep_until_optional};
use crate::output::{
    ObservationEndReason as End, ObservationMetadata, ObservationTransport, write_stderr_line,
};
use dissect3d_api::{
    Client, ClientError, OperationId, OperationState, PreparationOperationSnapshot,
};
use std::time::Duration;
use tokio::time::Instant;

pub(super) async fn observe(
    client: &mut Client,
    reconnect: &ReconnectContext,
    operation_id: &OperationId,
    timeout: Option<ObserveTimeout>,
    signals: &mut ObservationSignals,
) -> Result<PreparationOperationSnapshot, CommandError> {
    let deadline = timeout.map(|bound| Instant::now() + bound.duration());
    let watch = format!("dissect3d operations watch {}", operation_id.as_str());
    write_stderr_line(&format!(
        "Observing preparation operation {}; Ctrl+C detaches. Reconnect with `{watch}`.",
        operation_id.as_str()
    ));
    let mut last = None;
    let mut reconnect_attempts = 0;
    let result = {
        let poll = async {
            let mut consecutive = 0;
            let mut reconnecting = false;
            loop {
                if reconnecting {
                    let Some(backoff) = backoff_delay(consecutive) else {
                        return Err((
                            failure("engine_unavailable", "Reconnection attempts exhausted", 3),
                            End::ReconnectExhausted,
                        ));
                    };
                    tokio::time::sleep(backoff).await;
                    consecutive += 1;
                    reconnect_attempts += 1;
                    match prepare_client(reconnect, deadline).await {
                        Ok(new_client) => *client = new_client,
                        Err(ReconnectFailure::Retryable) => continue,
                        Err(ReconnectFailure::Unauthorized) => {
                            return Err(read_failure(ClientError::Rejected(
                                dissect3d_api::ErrorCode::Forbidden,
                            )));
                        }
                        Err(ReconnectFailure::Incompatible) => {
                            return Err(read_failure(ClientError::Incompatible));
                        }
                        Err(ReconnectFailure::ObservationFailed(error)) => {
                            return Err((error, End::ObservationFailed));
                        }
                    }
                }
                match client
                    .show_preparation_operation(operation_id.clone())
                    .await
                {
                    Ok(snapshot) => {
                        match snapshot.state {
                            OperationState::Succeeded => return Ok(snapshot),
                            OperationState::Failed | OperationState::Interrupted => {
                                return Err((terminal_failure(&snapshot), End::Terminal));
                            }
                            OperationState::Queued | OperationState::Running => {
                                last = Some(snapshot)
                            }
                        }
                        consecutive = 0;
                        reconnecting = false;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Err(error) if classify_poll_error(error) == PollErrorClass::Retryable => {
                        reconnecting = true
                    }
                    Err(error) => return Err(read_failure(error)),
                }
            }
        };
        tokio::pin!(poll);
        tokio::select! {
            biased;
            () = signals.interrupted() => Err((interrupted_error(), End::Interrupted)),
            () = sleep_until_optional(deadline) => Err((failure("observation_timeout", "Preparation observation timed out. The engine still owns the operation", 14), End::ObservationTimeout)),
            result = &mut poll => result,
        }
    };
    result.map_err(|(error, reason)| {
        let mut error = with_operation(error, operation_id);
        let context = error.context.get_or_insert_with(Default::default);
        context.observation = Some(ObservationMetadata {
            transport: ObservationTransport::Polling,
            stale: reason != End::Terminal,
            end_reason: reason,
            reconnect_attempts,
        });
        if reason != End::Terminal {
            if let Some(snapshot) = &last {
                context.data = snapshot_value(snapshot).ok();
                context
                    .warnings
                    .push("last_known_state_may_be_stale".into());
            }
            let data = context.data.get_or_insert_with(|| serde_json::json!({}));
            data["watch_command"] = serde_json::Value::String(watch);
        }
        error
    })
}

pub(super) fn interrupted_error() -> CommandError {
    failure(
        "observation_interrupted",
        "Detached from preparation observation. The engine still owns the operation",
        18,
    )
}

fn read_failure(error: ClientError) -> (CommandError, End) {
    let reason = match classify_poll_error(error) {
        PollErrorClass::Unauthorized => End::Unauthorized,
        PollErrorClass::Incompatible => End::Incompatible,
        PollErrorClass::NotFound => End::NotFound,
        _ => End::ObservationFailed,
    };
    (preparation_error(error), reason)
}

async fn prepare_client(
    reconnect: &ReconnectContext,
    deadline: Option<Instant>,
) -> Result<Client, ReconnectFailure> {
    let client = reconnect_client(reconnect, remaining_until(deadline)).await?;
    let info = client
        .info()
        .await
        .map_err(|error| match classify_poll_error(error) {
            PollErrorClass::Retryable => ReconnectFailure::Retryable,
            PollErrorClass::Unauthorized => ReconnectFailure::Unauthorized,
            PollErrorClass::Incompatible => ReconnectFailure::Incompatible,
            _ => ReconnectFailure::ObservationFailed(preparation_error(error)),
        })?;
    if !info
        .preparation
        .as_ref()
        .is_some_and(|p| p.contract_version == dissect3d_api::PREPARATION_CONTRACT_VERSION)
    {
        return Err(ReconnectFailure::Incompatible);
    }
    if !info
        .granted_operations
        .iter()
        .any(|g| g == "operation.show_own")
    {
        return Err(ReconnectFailure::Unauthorized);
    }
    Ok(client)
}
