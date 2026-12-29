//! Explicit deletion of published results and captured inputs.
//!
//! Confirmation is a local precondition: no engine contact occurs for a
//! declined interactive prompt or a noninteractive invocation without
//! `--yes`. Once accepted, the operation belongs to the engine. Leaving
//! observation (Ctrl+C, timeout or transport loss) never cancels it.

use super::observe::ObserveTimeout;
use super::observe::operation::{ClientOperation, OperationFamily, observe_operation};
use super::observe::reconnect::{PollErrorClass, ReconnectFailure, classify_poll_error};
use super::observe::signals::ObservationSignals;
use super::preparation::connect_observer;
use super::*;
use crate::args::{InputDeleteArgs, ResultDeleteArgs};
use crate::config::ConfigFile;
use crate::connection::ControlLease;
use crate::connection::preparation::ScopeAuthorizationFailure;
use crate::output::write_stderr_line;
use dissect3d_api::{
    Client, ClientError, ErrorCode, IdempotencyKey, OperationId, OperationState,
    RESULTS_DELETE_KIND, STORAGE_DELETE_SCOPE, STORAGE_INPUTS_DELETE_KIND,
    STORAGE_LIFECYCLE_CONTRACT, StorageDeleteOperationReceipt, StorageDeleteOperationSnapshot,
};
use std::io::{BufRead, IsTerminal, Read};
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteKind {
    Result,
    Input,
}

impl DeleteKind {
    const fn operation_kind(self) -> &'static str {
        match self {
            Self::Result => RESULTS_DELETE_KIND,
            Self::Input => STORAGE_INPUTS_DELETE_KIND,
        }
    }

    const fn id_prefix(self) -> &'static str {
        match self {
            Self::Result => "res_",
            Self::Input => "inp_",
        }
    }

    const fn noun(self) -> &'static str {
        match self {
            Self::Result => "published result",
            Self::Input => "captured input",
        }
    }

    const fn invalid_id_message(self) -> &'static str {
        match self {
            Self::Result => "Result ID is invalid",
            Self::Input => "Input ID is invalid",
        }
    }
}

struct PreparedDelete {
    kind: DeleteKind,
    target_id: String,
    timeout: Option<ObserveTimeout>,
}

#[derive(Clone, Copy, Debug)]
struct Terminals {
    stdin: bool,
    stderr: bool,
}

impl Terminals {
    fn current() -> Self {
        Self {
            stdin: std::io::stdin().is_terminal(),
            stderr: std::io::stderr().is_terminal(),
        }
    }
}

pub(crate) fn delete_result(
    args: ResultDeleteArgs,
    non_interactive: bool,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    run_request(
        DeleteKind::Result,
        args.result_id,
        args.yes,
        args.observe_timeout_ms,
        non_interactive,
        Terminals::current(),
        read_confirmation,
        config,
        config_path,
        client_limits,
    )
}

pub(crate) fn delete_input(
    args: InputDeleteArgs,
    non_interactive: bool,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    run_request(
        DeleteKind::Input,
        args.input_id,
        args.yes,
        args.observe_timeout_ms,
        non_interactive,
        Terminals::current(),
        read_confirmation,
        config,
        config_path,
        client_limits,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "The CLI command flow keeps its injected terminal and connection inputs explicit."
)]
fn run_request<R>(
    kind: DeleteKind,
    target_id: String,
    yes: bool,
    observe_timeout_ms: Option<String>,
    non_interactive: bool,
    terminals: Terminals,
    read_answer: R,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError>
where
    R: FnOnce(&str) -> std::io::Result<String>,
{
    let prepared = prepare(kind, target_id, observe_timeout_ms.as_deref())?;
    confirm(&prepared, yes, non_interactive, terminals, read_answer)?;
    execute(prepared, config, config_path, client_limits)
}

fn prepare(
    kind: DeleteKind,
    target_id: String,
    observe_timeout_ms: Option<&str>,
) -> Result<PreparedDelete, CommandError> {
    if !valid_target_id(kind, &target_id) {
        return Err(usage_failure(kind.invalid_id_message()));
    }
    let timeout = observe_timeout_ms
        .map(ObserveTimeout::parse)
        .transpose()
        .map_err(|error| usage_failure(error.message))?;
    Ok(PreparedDelete {
        kind,
        target_id,
        timeout,
    })
}

fn valid_target_id(kind: DeleteKind, value: &str) -> bool {
    value.strip_prefix(kind.id_prefix()).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn confirm<R>(
    request: &PreparedDelete,
    yes: bool,
    non_interactive: bool,
    terminals: Terminals,
    read_answer: R,
) -> Result<(), CommandError>
where
    R: FnOnce(&str) -> std::io::Result<String>,
{
    if yes {
        return Ok(());
    }
    if non_interactive || !terminals.stdin || !terminals.stderr {
        return Err(usage_failure(
            "Pass --yes to confirm deletion in noninteractive mode",
        ));
    }
    let prompt = format!(
        "Delete {} {} (operation {}, scope {})? [y/N]",
        request.kind.noun(),
        request.target_id,
        request.kind.operation_kind(),
        STORAGE_DELETE_SCOPE
    );
    let answer =
        read_answer(&prompt).map_err(|_| usage_failure("Could not read deletion confirmation"))?;
    let response = answer.trim();
    if answer.len() < 16
        && (response.eq_ignore_ascii_case("y") || response.eq_ignore_ascii_case("yes"))
    {
        Ok(())
    } else {
        Err(usage_failure(
            "Deletion was not confirmed; nothing was sent",
        ))
    }
}

fn read_confirmation(prompt: &str) -> std::io::Result<String> {
    write_stderr_line(prompt);
    let mut answer = String::new();
    std::io::stdin().lock().take(16).read_line(&mut answer)?;
    Ok(answer)
}

fn execute(
    prepared: PreparedDelete,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let (mut client, reconnect) = connect_observer(config, config_path, client_limits)?;
    let runtime = tokio_runtime();
    let result = runtime.block_on(async {
        let mut signals = ObservationSignals::install()?;
        let key = new_key()?;
        let receipt = submit(&client, &prepared, key)
            .await
            .map_err(pre_accept_error)?;
        let operation_id = receipt.operation_id;
        let observed = {
            let mut source = ClientOperation::<StorageDeleteFamily>::new(&mut client, &reconnect);
            observe_operation(&mut source, &operation_id, prepared.timeout, &mut signals).await
        };
        let snapshot = observed.map_err(after_acceptance)?;
        finished(&snapshot)
    });
    runtime.shutdown_timeout(Duration::from_millis(250));
    result
}

async fn submit(
    client: &Client,
    prepared: &PreparedDelete,
    key: IdempotencyKey,
) -> Result<StorageDeleteOperationReceipt, ClientError> {
    match prepared.kind {
        DeleteKind::Result => client.delete_result(prepared.target_id.clone(), key).await,
        DeleteKind::Input => client.delete_input(prepared.target_id.clone(), key).await,
    }
}

fn finished(snapshot: &StorageDeleteOperationSnapshot) -> Result<serde_json::Value, CommandError> {
    let mut value = serde_json::to_value(snapshot).map_err(|_| invalid_error())?;
    let Some(object) = value.as_object_mut() else {
        return Err(invalid_error());
    };
    let already_deleted = snapshot.phase == "already_deleted";
    let message = match (snapshot.kind.as_str(), already_deleted) {
        (RESULTS_DELETE_KIND, true) => "The result was already deleted",
        (RESULTS_DELETE_KIND, false) => "The published result and its files were deleted",
        (STORAGE_INPUTS_DELETE_KIND, true) => "The captured input was already deleted",
        _ => "The captured input file was deleted",
    };
    object.insert("accepted".into(), serde_json::Value::Bool(true));
    object.insert("message".into(), serde_json::Value::String(message.into()));
    Ok(value)
}

struct StorageDeleteFamily;

impl OperationFamily for StorageDeleteFamily {
    type Snapshot = StorageDeleteOperationSnapshot;
    const DESCRIPTION: &'static str = "storage deletion operation";

    fn state(snapshot: &Self::Snapshot) -> OperationState {
        snapshot.state
    }

    async fn fetch(
        client: &Client,
        operation_id: &OperationId,
    ) -> Result<Self::Snapshot, ClientError> {
        client.storage_delete_operation(operation_id.clone()).await
    }

    async fn reconnect_ready(
        client: &Client,
        _: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure> {
        let info = client
            .info()
            .await
            .map_err(|error| match classify_poll_error(error) {
                PollErrorClass::Retryable => ReconnectFailure::Retryable,
                PollErrorClass::Unauthorized => ReconnectFailure::Unauthorized,
                PollErrorClass::Incompatible => ReconnectFailure::Incompatible,
                _ => ReconnectFailure::ObservationFailed(storage_delete_error(error)),
            })?;
        if !info
            .storage_lifecycle
            .as_ref()
            .is_some_and(|capability| capability.contract_version == STORAGE_LIFECYCLE_CONTRACT)
        {
            return Err(ReconnectFailure::Incompatible);
        }
        if !info
            .granted_operations
            .iter()
            .any(|grant| grant == "operation.show_own")
        {
            return Err(ReconnectFailure::Unauthorized);
        }
        Ok(())
    }

    fn map_read_error(error: ClientError) -> CommandError {
        storage_delete_error(error)
    }

    fn terminal_failure(snapshot: &Self::Snapshot) -> CommandError {
        terminal_delete_failure(snapshot)
    }

    fn interrupted_error() -> CommandError {
        observation_interrupted()
    }

    fn timeout_error() -> CommandError {
        observation_timeout()
    }

    fn watch_command(operation_id: &OperationId) -> Option<String> {
        Some(format!(
            "dissect3d operations watch {}",
            operation_id.as_str()
        ))
    }
}

pub(super) fn terminal_delete_failure(snapshot: &StorageDeleteOperationSnapshot) -> CommandError {
    let (category, message) = match snapshot.state {
        OperationState::Interrupted => (
            "operation_interrupted",
            "The storage deletion was interrupted; the engine retains ownership of the target state",
        ),
        _ => (
            "delete_failed",
            "The storage deletion failed; inspect the operation's recorded state",
        ),
    };
    let mut error = failure(category, message, 19);
    let context = error.context.get_or_insert_with(Default::default);
    context.accepted = Some(serde_json::Value::Bool(true));
    context.operation_id = Some(snapshot.operation_id.as_str().to_owned());
    context.data = serde_json::to_value(snapshot).ok();
    error
}

fn observation_interrupted() -> CommandError {
    failure(
        "observation_interrupted",
        "Detached from storage deletion observation. The engine still owns the operation",
        18,
    )
}

fn observation_timeout() -> CommandError {
    failure(
        "observation_timeout",
        "Storage deletion observation timed out. The engine still owns the operation",
        14,
    )
}

fn pre_accept_error(error: ClientError) -> CommandError {
    let explicitly_rejected = matches!(error, ClientError::Rejected(_));
    let mut mapped = storage_delete_error(error);
    if explicitly_rejected {
        set_accepted(&mut mapped, false);
    }
    mapped
}

fn after_acceptance(mut error: CommandError) -> CommandError {
    set_accepted(&mut error, true);
    error
}

fn set_accepted(error: &mut CommandError, accepted: bool) {
    let context = error.context.get_or_insert_with(Default::default);
    context.accepted = Some(serde_json::Value::Bool(accepted));
}

fn new_key() -> Result<IdempotencyKey, CommandError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| {
        failure(
            "entropy_unavailable",
            "Secure randomness is unavailable; nothing was sent",
            6,
        )
    })?;
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    IdempotencyKey::parse(format!("delete-{hex}")).map_err(|_| invalid_error())
}

fn usage_failure(message: &'static str) -> CommandError {
    let mut error = failure("usage_error", message, 2);
    set_accepted(&mut error, false);
    error
}

/// Map every engine rejection a storage-deletion command can see to the
/// command's exit set (`0`, `2`, `3`, `4`, `5`, `14`, `18`, `19`).
fn storage_delete_error(error: ClientError) -> CommandError {
    use ErrorCode as C;
    let code = match error {
        ClientError::Rejected(code) => code,
        ClientError::Transport => return transport_error(),
        ClientError::Incompatible => return api_error(error),
        ClientError::InvalidMaterial
        | ClientError::InvalidResponse
        | ClientError::TransferLimit => return invalid_error(),
    };
    match code {
        C::Unauthorized => unauthorized(),
        C::Forbidden => failure(
            "forbidden",
            "This profile lacks storage deletion access; run `dissect3d auth authorize --storage-delete-access`",
            4,
        ),
        C::OriginDenied | C::HostDenied => failure(
            "access_denied",
            "The engine refused the request's host or origin",
            4,
        ),
        C::OperationUnavailable => failure(
            "operation_unavailable",
            "The selected engine does not offer explicit storage deletion",
            5,
        ),
        C::IncompatibleContract
        | C::IncompatibleProfile
        | C::StoreIncompatible
        | C::RequiredFeatureUnsupported => failure(
            "incompatible",
            "The selected engine does not match this profile or CLI",
            5,
        ),
        C::InvalidRequest
        | C::LengthRequired
        | C::UnsupportedMediaType
        | C::PayloadTooLarge
        | C::TransferLimit
        | C::InvalidInput
        | C::UnsupportedParameter => failure(
            "invalid_request",
            "The engine rejected the storage deletion request as invalid",
            2,
        ),
        C::NotFound => failure(
            "not_found",
            "No matching result or captured input was found",
            19,
        ),
        C::ReferenceProtected => failure(
            "reference_protected",
            "The target is still referenced by active work, unresolved cleanup or a deletion in progress",
            19,
        ),
        C::IdempotencyConflict => failure(
            "idempotency_conflict",
            "The engine holds a different storage deletion under this request key",
            19,
        ),
        C::DataDeleted => failure(
            "data_deleted",
            "The target or its stored data is already deleted",
            19,
        ),
        C::EngineRecovering | C::EngineStopping => failure(
            "engine_unavailable",
            "The engine is not accepting storage deletion requests now; retry once it is ready",
            3,
        ),
        C::Busy | C::CapacityExceeded => failure(
            "engine_busy",
            "The engine could not accept the storage deletion now; retry shortly",
            19,
        ),
        C::PersistenceUnavailable
        | C::StoreUnavailable
        | C::StorageUnavailable
        | C::StorageIntegrityFault => failure(
            "storage_unavailable",
            "The engine could not record the storage deletion; retry after its storage recovers",
            19,
        ),
        C::InputUnavailable => failure(
            "not_found",
            "No matching result or captured input was found",
            19,
        ),
        C::AmbiguousSelection
        | C::InventoryCursorExpired
        | C::NotPrepared
        | C::JobCursorExpired
        | C::ExecutionDeadlineExceeded
        | C::WorkerProtocolError
        | C::WorkerLaunchFailed
        | C::WorkerFailed
        | C::CleanupUnconfirmed
        | C::JobNotTerminal
        | C::RetryPrerequisiteUnavailable
        | C::ArtifactUnavailable
        | C::ActiveExecutionProtected
        | C::OperationCursorExpired
        | C::EvaluationConsentRequired
        | C::LicenseAcceptanceRequired
        | C::AcquisitionPrerequisiteMissing
        | C::AlreadyPrepared
        | C::IntegrityCheckFailed => failure(
            "operation_failed",
            "The engine could not complete the storage deletion",
            19,
        ),
    }
}

pub(crate) fn authorize_storage_delete(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &crate::connection::DiscoveredEngine,
) -> Result<serde_json::Value, CommandError> {
    let scopes = [STORAGE_DELETE_SCOPE.to_owned()];
    let receipt = profile
        .with_scope_authorization(lease, engine, &scopes)
        .map_err(map_storage_scope_failure)?;
    serde_json::to_value(receipt).map_err(|_| invalid_error())
}

fn map_storage_scope_failure(scope_failure: ScopeAuthorizationFailure) -> CommandError {
    match scope_failure {
        ScopeAuthorizationFailure::BeforeSend(error) => {
            if error == ConnectionError::Incompatible {
                failure(
                    "operation_unavailable",
                    "Storage deletion authorization is unavailable on the selected engine",
                    5,
                )
            } else {
                CommandError::connection(error)
            }
        }
        ScopeAuthorizationFailure::RecordRewrite {
            client_id,
            authorization_id,
        } => CommandError::recovery_save_failure(
            RequestAcceptance::Unknown,
            "An earlier storage deletion authorization may have committed, but its pending record could not be saved",
            serde_json::json!({"client_id": client_id, "authorization_id": authorization_id}),
        ),
        ScopeAuthorizationFailure::AfterWrite {
            error:
                error @ (ConnectionError::Unauthorized
                | ConnectionError::Capacity
                | ConnectionError::Conflict
                | ConnectionError::EnrollmentRejected),
            ..
        } => CommandError::connection(error),
        ScopeAuthorizationFailure::AfterWrite {
            client_id,
            authorization_id,
            ..
        } => CommandError {
            category: "setup_uncertain",
            message: "Storage deletion authorization may have committed; repeat `dissect3d auth authorize --storage-delete-access` with this profile to recover it",
            exit_code: 19,
            context: Some(Box::new(CommandErrorContext {
                data: Some(serde_json::json!({
                    "client_id": client_id,
                    "authorization_id": authorization_id,
                })),
                ..Default::default()
            })),
        },
        ScopeAuthorizationFailure::ReceiptUnsaved(receipt) => CommandError::recovery_save_failure(
            RequestAcceptance::Accepted { operation_id: None },
            "Storage deletion authorization was accepted, but the local recovery record could not be saved",
            serde_json::json!({
                "authorization_id": receipt.authorization_id,
                "scopes": receipt.scopes,
            }),
        ),
    }
}

fn failure(category: &'static str, message: &'static str, exit_code: i32) -> CommandError {
    CommandError {
        category,
        message,
        exit_code,
        context: Some(Box::new(CommandErrorContext::default())),
    }
}

#[cfg(test)]
#[path = "storage_delete_tests.rs"]
mod tests;
