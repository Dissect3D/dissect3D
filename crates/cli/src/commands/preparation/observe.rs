//! Read-only observation for preparation and explicit operation watches.

use super::{failure, preparation_error, terminal_failure as preparation_terminal_failure};
use crate::commands::CommandError;
use crate::commands::observe::ObserveTimeout;
use crate::commands::observe::operation::{ClientOperation, OperationFamily, observe_operation};
use crate::commands::observe::reconnect::{
    PollErrorClass, ReconnectContext, ReconnectFailure, classify_poll_error,
};
use crate::commands::observe::signals::ObservationSignals;
use crate::commands::storage_delete::terminal_delete_failure;
use dissect3d_api::{
    Client, ClientError, EngineInfo, OperationId, OperationListItem, OperationState,
    PREPARATION_CONTRACT_VERSION, PreparationOperationSnapshot, STORAGE_LIFECYCLE_CONTRACT,
    StorageDeleteOperationSnapshot,
};
use serde::Serialize;

pub(super) async fn observe(
    client: &mut Client,
    reconnect: &ReconnectContext,
    operation_id: &OperationId,
    timeout: Option<ObserveTimeout>,
    signals: &mut ObservationSignals,
) -> Result<PreparationOperationSnapshot, CommandError> {
    let mut source = ClientOperation::<PreparationFamily>::new(client, reconnect);
    observe_operation(&mut source, operation_id, timeout, signals).await
}

pub(super) async fn watch(
    client: &mut Client,
    reconnect: &ReconnectContext,
    operation_id: &OperationId,
    timeout: Option<ObserveTimeout>,
    signals: &mut ObservationSignals,
) -> Result<serde_json::Value, CommandError> {
    let mut source = ClientOperation::<WatchFamily>::new(client, reconnect);
    let snapshot = observe_operation(&mut source, operation_id, timeout, signals).await?;
    serde_json::to_value(snapshot).map_err(|_| super::invalid_error())
}

struct PreparationFamily;

impl OperationFamily for PreparationFamily {
    type Snapshot = PreparationOperationSnapshot;
    const DESCRIPTION: &'static str = "preparation operation";

    fn state(snapshot: &Self::Snapshot) -> OperationState {
        snapshot.state
    }

    async fn fetch(
        client: &Client,
        operation_id: &OperationId,
    ) -> Result<Self::Snapshot, ClientError> {
        client
            .show_preparation_operation(operation_id.clone())
            .await
    }

    async fn reconnect_ready(
        client: &Client,
        _: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure> {
        let info = operation_info(client).await?;
        check_reconnect(&info, supports_preparation(&info))
    }

    fn map_read_error(error: ClientError) -> CommandError {
        preparation_error(error)
    }

    fn terminal_failure(snapshot: &Self::Snapshot) -> CommandError {
        preparation_terminal_failure(snapshot)
    }

    fn interrupted_error() -> CommandError {
        detached_error()
    }

    fn timeout_error() -> CommandError {
        failure(
            "observation_timeout",
            "Preparation observation timed out. The engine still owns the operation",
            14,
        )
    }

    fn watch_command(operation_id: &OperationId) -> Option<String> {
        Some(format!(
            "dissect3d operations watch {}",
            operation_id.as_str()
        ))
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum WatchedOperation {
    Preparation(PreparationOperationSnapshot),
    StorageDelete(StorageDeleteOperationSnapshot),
}

struct WatchFamily;

impl OperationFamily for WatchFamily {
    type Snapshot = WatchedOperation;
    const DESCRIPTION: &'static str = "operation";

    fn state(snapshot: &Self::Snapshot) -> OperationState {
        match snapshot {
            WatchedOperation::Preparation(item) => item.state,
            WatchedOperation::StorageDelete(item) => item.state,
        }
    }

    async fn fetch(
        client: &Client,
        operation_id: &OperationId,
    ) -> Result<Self::Snapshot, ClientError> {
        match client.show_operation(operation_id.clone()).await? {
            OperationListItem::Preparation(item) => Ok(WatchedOperation::Preparation(item)),
            OperationListItem::StorageDelete(item) => Ok(WatchedOperation::StorageDelete(item)),
            OperationListItem::Shutdown(_) | OperationListItem::Unload(_) => {
                Err(ClientError::InvalidResponse)
            }
        }
    }

    async fn reconnect_ready(
        client: &Client,
        last: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure> {
        let info = operation_info(client).await?;
        let storage = info
            .storage_lifecycle
            .as_ref()
            .is_some_and(|cap| cap.contract_version == STORAGE_LIFECYCLE_CONTRACT);
        let supported = match last {
            Some(WatchedOperation::Preparation(_)) => supports_preparation(&info),
            Some(WatchedOperation::StorageDelete(_)) => storage,
            None => storage || supports_preparation(&info),
        };
        check_reconnect(&info, supported)
    }

    fn map_read_error(error: ClientError) -> CommandError {
        preparation_error(error)
    }

    fn terminal_failure(snapshot: &Self::Snapshot) -> CommandError {
        match snapshot {
            WatchedOperation::Preparation(item) => preparation_terminal_failure(item),
            WatchedOperation::StorageDelete(item) => terminal_delete_failure(item),
        }
    }

    fn interrupted_error() -> CommandError {
        failure(
            "observation_interrupted",
            "Detached from operation observation",
            18,
        )
    }

    fn timeout_error() -> CommandError {
        failure("observation_timeout", "Operation observation timed out", 14)
    }

    fn watch_command(operation_id: &OperationId) -> Option<String> {
        PreparationFamily::watch_command(operation_id)
    }
}

async fn operation_info(client: &Client) -> Result<EngineInfo, ReconnectFailure> {
    client
        .info()
        .await
        .map_err(|error| match classify_poll_error(error) {
            PollErrorClass::Retryable => ReconnectFailure::Retryable,
            PollErrorClass::Unauthorized => ReconnectFailure::Unauthorized,
            PollErrorClass::Incompatible => ReconnectFailure::Incompatible,
            _ => ReconnectFailure::ObservationFailed(preparation_error(error)),
        })
}

fn supports_preparation(info: &EngineInfo) -> bool {
    info.preparation
        .as_ref()
        .is_some_and(|cap| cap.contract_version == PREPARATION_CONTRACT_VERSION)
}

fn check_reconnect(info: &EngineInfo, supported: bool) -> Result<(), ReconnectFailure> {
    if !supported {
        return Err(ReconnectFailure::Incompatible);
    }
    if !info
        .granted_operations
        .iter()
        .any(|g| g == "operation.show_own")
    {
        return Err(ReconnectFailure::Unauthorized);
    }
    Ok(())
}

fn detached_error() -> CommandError {
    failure(
        "observation_interrupted",
        "Detached from preparation observation. The engine still owns the operation",
        18,
    )
}

pub(super) fn interrupted_error() -> CommandError {
    detached_error()
}
