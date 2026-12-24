//! Shared read-only observation for durable maintenance operations.
//!
//! The caller supplies the operation's snapshot reader, reconnect checks and
//! error mapping. Leaving observation never cancels or retries the accepted
//! operation; the engine retains ownership until its durable receipt settles.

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
use dissect3d_api::{Client, ClientError, ErrorCode, OperationId, OperationState};
use serde::Serialize;
use std::marker::PhantomData;
use std::time::Duration;
use tokio::time::Instant;

/// One operation family handled by the shared observation loop.
pub(crate) trait OperationFamily {
    type Snapshot: Serialize;
    const DESCRIPTION: &'static str;

    fn state(snapshot: &Self::Snapshot) -> OperationState;
    async fn fetch(
        client: &Client,
        operation_id: &OperationId,
    ) -> Result<Self::Snapshot, ClientError>;
    async fn reconnect_ready(
        client: &Client,
        last: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure>;
    fn map_read_error(error: ClientError) -> CommandError;
    fn terminal_failure(snapshot: &Self::Snapshot) -> CommandError;
    fn interrupted_error() -> CommandError;
    fn timeout_error() -> CommandError;
    fn watch_command(operation_id: &OperationId) -> Option<String>;
}

/// A source of durable operation snapshots, including reconnect behaviour.
///
/// Keeping this transport-neutral allows the bounded loop to be exercised
/// without a live engine while production uses [`ClientOperation`].
pub(crate) trait OperationSource {
    type Snapshot: Serialize;

    fn description(&self) -> &'static str;
    fn state(&self, snapshot: &Self::Snapshot) -> OperationState;
    async fn fetch(&mut self, operation_id: &OperationId) -> Result<Self::Snapshot, ClientError>;
    async fn reconnect(
        &mut self,
        remaining: Option<Duration>,
        last: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure>;
    fn map_read_error(&self, error: ClientError) -> CommandError;
    fn terminal_failure(&self, snapshot: &Self::Snapshot) -> CommandError;
    fn interrupted_error(&self) -> CommandError;
    fn timeout_error(&self) -> CommandError;
    fn watch_command(&self, operation_id: &OperationId) -> Option<String>;

    fn announcement(&self, operation_id: &OperationId) -> String {
        match self.watch_command(operation_id) {
            Some(watch) => format!(
                "Observing {} {}; Ctrl+C detaches. Reconnect with `{watch}`.",
                self.description(),
                operation_id.as_str()
            ),
            None => format!(
                "Observing {} {}; Ctrl+C detaches. The engine still owns the operation.",
                self.description(),
                operation_id.as_str()
            ),
        }
    }
}

/// Production source over the pinned HTTPS client and reconnect context.
pub(crate) struct ClientOperation<'a, F: OperationFamily> {
    client: &'a mut Client,
    reconnect: &'a ReconnectContext,
    marker: PhantomData<F>,
}

impl<'a, F: OperationFamily> ClientOperation<'a, F> {
    pub(crate) fn new(client: &'a mut Client, reconnect: &'a ReconnectContext) -> Self {
        Self {
            client,
            reconnect,
            marker: PhantomData,
        }
    }
}

impl<F: OperationFamily> OperationSource for ClientOperation<'_, F> {
    type Snapshot = F::Snapshot;

    fn description(&self) -> &'static str {
        F::DESCRIPTION
    }

    fn state(&self, snapshot: &Self::Snapshot) -> OperationState {
        F::state(snapshot)
    }

    async fn fetch(&mut self, operation_id: &OperationId) -> Result<Self::Snapshot, ClientError> {
        F::fetch(self.client, operation_id).await
    }

    async fn reconnect(
        &mut self,
        remaining: Option<Duration>,
        last: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure> {
        let client = reconnect_client(self.reconnect, remaining).await?;
        F::reconnect_ready(&client, last).await?;
        *self.client = client;
        Ok(())
    }

    fn map_read_error(&self, error: ClientError) -> CommandError {
        F::map_read_error(error)
    }

    fn terminal_failure(&self, snapshot: &Self::Snapshot) -> CommandError {
        F::terminal_failure(snapshot)
    }

    fn interrupted_error(&self) -> CommandError {
        F::interrupted_error()
    }

    fn timeout_error(&self) -> CommandError {
        F::timeout_error()
    }

    fn watch_command(&self, operation_id: &OperationId) -> Option<String> {
        F::watch_command(operation_id)
    }
}

/// Observe one accepted operation until it settles, observes a deadline, or
/// the user interrupts observation. Every failure carries its operation id.
pub(crate) async fn observe_operation<S: OperationSource>(
    source: &mut S,
    operation_id: &OperationId,
    timeout: Option<ObserveTimeout>,
    signals: &mut ObservationSignals,
) -> Result<S::Snapshot, CommandError> {
    let deadline = timeout.map(|bound| Instant::now() + bound.duration());
    let watch_command = source.watch_command(operation_id);
    write_stderr_line(&source.announcement(operation_id));
    let interrupted = source.interrupted_error();
    let timed_out = source.timeout_error();
    let mut last = None;
    let mut reconnect_attempts = 0_u32;

    let result = {
        let poll = async {
            let mut consecutive = 0_u32;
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
                    match source
                        .reconnect(remaining_until(deadline), last.as_ref())
                        .await
                    {
                        Ok(()) => {}
                        Err(ReconnectFailure::Retryable) => continue,
                        Err(ReconnectFailure::Unauthorized) => {
                            return Err((
                                source.map_read_error(ClientError::Rejected(ErrorCode::Forbidden)),
                                End::Unauthorized,
                            ));
                        }
                        Err(ReconnectFailure::Incompatible) => {
                            return Err((
                                source.map_read_error(ClientError::Incompatible),
                                End::Incompatible,
                            ));
                        }
                        Err(ReconnectFailure::ObservationFailed(error)) => {
                            return Err((error, End::ObservationFailed));
                        }
                    }
                }
                match source.fetch(operation_id).await {
                    Ok(snapshot) => {
                        match source.state(&snapshot) {
                            OperationState::Succeeded => return Ok(snapshot),
                            OperationState::Failed | OperationState::Interrupted => {
                                return Err((source.terminal_failure(&snapshot), End::Terminal));
                            }
                            OperationState::Queued | OperationState::Running => {
                                last = Some(snapshot);
                            }
                        }
                        consecutive = 0;
                        reconnecting = false;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    Err(error) if classify_poll_error(error) == PollErrorClass::Retryable => {
                        reconnecting = true;
                    }
                    Err(error) => {
                        let reason = match classify_poll_error(error) {
                            PollErrorClass::Unauthorized => End::Unauthorized,
                            PollErrorClass::Incompatible => End::Incompatible,
                            PollErrorClass::NotFound => End::NotFound,
                            _ => End::ObservationFailed,
                        };
                        return Err((source.map_read_error(error), reason));
                    }
                }
            }
        };
        tokio::pin!(poll);
        tokio::select! {
            biased;
            () = signals.interrupted() => Err((interrupted, End::Interrupted)),
            () = sleep_until_optional(deadline) => Err((timed_out, End::ObservationTimeout)),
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
                context.data = serde_json::to_value(snapshot).ok();
                context
                    .warnings
                    .push("last_known_state_may_be_stale".into());
            }
            if let Some(watch) = watch_command {
                let data = context.data.get_or_insert_with(|| serde_json::json!({}));
                data["watch_command"] = serde_json::Value::String(watch);
            }
        }
        error
    })
}

fn with_operation(mut error: CommandError, operation_id: &OperationId) -> CommandError {
    let context = error.context.get_or_insert_with(Default::default);
    context.operation_id = Some(operation_id.as_str().to_owned());
    error
}

fn failure(category: &'static str, message: &'static str, exit_code: i32) -> CommandError {
    CommandError {
        category,
        message,
        exit_code,
        context: None,
    }
}
