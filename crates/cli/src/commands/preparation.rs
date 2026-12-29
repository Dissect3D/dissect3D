//! Prepare and verify models and runtimes, authorize preparation and watch operations.
//!
//! The engine continues accepted operations when the CLI detaches, times out
//! or closes. The CLI reads acquisition credentials from an owner-private file
//! or one line of standard input and keeps them out of arguments and output.

use super::discovery::connected;
use super::observe::ObserveTimeout;
use super::observe::reconnect::{ReconnectContext, TrustPin};
use super::observe::signals::ObservationSignals;
use super::*;
use crate::args::{AcquisitionCredentialArgs, PreparationRunArgs};
use crate::connection::ControlLease;
use crate::connection::preparation::{
    PREPARATION_SCOPE, QUALIFICATION_SCOPE, ScopeAuthorizationFailure,
};
use dissect3d_api::{
    API_VERSION, Client, ClientError, ErrorCode, ModelLookup, OperationId, OperationListQuery,
    OperationState, PreparationOperationKind, PreparationOperationReceipt,
    PreparationOperationRequest, PreparationOperationSnapshot, PreparationOptions,
    PreparationTarget, RedactedString, RuntimeLookup,
};
use dissect3d_platform::secret_file::{
    SecretBytes, SecretFileError, read_owner_private_secret, read_secret_line_from_stdin,
};

pub(super) mod handoff;
pub(super) mod observe;

pub(crate) use handoff::require_network_consent;

/// One preparation or verification request as parsed from the command line.
pub(crate) struct PreparationRequest {
    pub(crate) kind: PreparationOperationKind,
    pub(crate) target: PreparationTarget,
    pub(crate) run: PreparationRunArgs,
    pub(crate) credentials: Option<AcquisitionCredentialArgs>,
    pub(crate) license: LicenseChoice,
}

/// Model and runtime updates and repairs are unavailable.
pub(crate) fn deferred_lifecycle() -> CommandError {
    failure(
        "operation_unavailable",
        "This lifecycle command is not available yet; it is planned for a later release",
        5,
    )
}

// ---------------------------------------------------------------------------
// Acquisition credentials
// ---------------------------------------------------------------------------

/// Read the acquisition secret before any engine contact. Every refusal is a
/// local prerequisite failure (exit 6) or malformed input (exit 2), and none
/// carries the path or any byte of the file.
pub(crate) fn read_acquisition_secret(
    args: &AcquisitionCredentialArgs,
) -> Result<Option<RedactedString>, CommandError> {
    let bytes = match (
        &args.acquisition_credentials_file,
        args.acquisition_credentials_stdin,
    ) {
        (Some(path), false) => read_owner_private_secret(path).map_err(secret_file_error)?,
        (None, true) => read_secret_line_from_stdin().map_err(secret_file_error)?,
        (None, false) => return Ok(None),
        (Some(_), true) => {
            return Err(failure(
                "usage_error",
                "Pass only one of --acquisition-credentials-file or --acquisition-credentials-stdin",
                2,
            ));
        }
    };
    parse_secret(&bytes).map(Some)
}

fn parse_secret(bytes: &SecretBytes) -> Result<RedactedString, CommandError> {
    let invalid = || {
        failure(
            "invalid_input",
            "The acquisition credential must be one non-empty line of text",
            2,
        )
    };
    let text = std::str::from_utf8(bytes.expose()).map_err(|_| invalid())?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.is_empty() || line.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(RedactedString::from(line))
}

fn secret_file_error(error: SecretFileError) -> CommandError {
    let (category, message) = match error {
        SecretFileError::Missing => (
            "acquisition_credentials_unavailable",
            "The acquisition credential file does not exist",
        ),
        SecretFileError::NotRegular => (
            "acquisition_credentials_unsafe",
            "The acquisition credential path is not a regular file; links are never followed",
        ),
        SecretFileError::NotOwnerPrivate => (
            "acquisition_credentials_unsafe",
            "The acquisition credential file must be owned by you and private (for example mode 0600)",
        ),
        SecretFileError::TooLarge => (
            "acquisition_credentials_unsafe",
            "The acquisition credential exceeds 4,096 bytes",
        ),
        SecretFileError::Unavailable => (
            "acquisition_credentials_unavailable",
            "The acquisition credential could not be read",
        ),
    };
    failure(category, message, 6)
}

/// Read distinct token providers from the target's declared assets so the CLI
/// can scope credentials to the declaration. Each token-gated asset carries
/// `provider_id` alongside `access_prerequisite: "token_required"`.
pub(crate) fn declared_token_providers(declaration: &serde_json::Value) -> Vec<String> {
    fn walk(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if map
                    .get("access_prerequisite")
                    .and_then(serde_json::Value::as_str)
                    == Some("token_required")
                    && let Some(provider) =
                        map.get("provider_id").and_then(serde_json::Value::as_str)
                    && !found.iter().any(|known| known == provider)
                {
                    found.push(provider.to_owned());
                }
                for nested in map.values() {
                    walk(nested, found);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(declaration, &mut found);
    found
}

fn single_provider(providers: Vec<String>) -> Result<String, CommandError> {
    match <[String; 1]>::try_from(providers) {
        Ok([provider]) => Ok(provider),
        Err(providers) if providers.is_empty() => Err(failure(
            "usage_error",
            "This target declares no acquisition prerequisite; omit the acquisition credential",
            2,
        )),
        Err(_) => Err(failure(
            "usage_error",
            "This target declares more than one acquisition provider, which this release does not support",
            2,
        )),
    }
}

pub(crate) enum LicenseChoice {
    Accept,
    Prompt,
    Decline,
}

impl LicenseChoice {
    pub(crate) fn new(accept: bool, interactive: bool) -> Self {
        use std::io::IsTerminal;
        if accept {
            Self::Accept
        } else if interactive && std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
            Self::Prompt
        } else {
            Self::Decline
        }
    }
}

async fn declaration(
    client: &Client,
    target: &PreparationTarget,
) -> Result<dissect3d_api::DeclarationValue, CommandError> {
    Ok(match target {
        PreparationTarget::Model { selector, .. } => {
            client
                .model(ModelLookup {
                    selector: selector.clone(),
                    ..Default::default()
                })
                .await
                .map_err(preparation_error)?
                .item
                .declaration
        }
        PreparationTarget::Runtime { selector } => {
            client
                .runtime(RuntimeLookup {
                    selector: selector.clone(),
                })
                .await
                .map_err(preparation_error)?
                .item
                .declaration
        }
    })
}

async fn resolve_provider(
    client: &Client,
    target: &PreparationTarget,
) -> Result<String, CommandError> {
    let declaration = declaration(client, target).await?;
    let value = serde_json::to_value(&declaration).map_err(|_| invalid_error())?;
    single_provider(declared_token_providers(&value))
}

// ---------------------------------------------------------------------------
// Prepare / verify
// ---------------------------------------------------------------------------

pub(crate) fn run_preparation(
    request: PreparationRequest,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let observe_timeout = request
        .run
        .observe_timeout_ms
        .as_deref()
        .map(ObserveTimeout::parse)
        .transpose()?;
    // Local prerequisites first: nothing is sent when the credential is unusable.
    let secret = match &request.credentials {
        Some(args) => read_acquisition_secret(args)?,
        None => None,
    };
    let (mut client, reconnect) = connect_observer(config, config_path, client_limits)?;
    let runtime = tokio_runtime();
    let result = runtime.block_on(async {
        let mut signals = if request.run.detach {
            None
        } else {
            Some(ObservationSignals::install()?)
        };
        let receipt = create_operation(
            &client,
            request.kind,
            request.target,
            request.run.allow_evaluation,
            request.license,
            secret,
            signals.as_mut(),
        )
        .await?;
        let operation_id = receipt.operation_id;
        if let Some(signals) = &mut signals {
            let snapshot = observe::observe(
                &mut client,
                &reconnect,
                &operation_id,
                observe_timeout,
                signals,
            )
            .await?;
            return snapshot_value(&snapshot);
        }
        Ok(serde_json::json!({
            "accepted": true,
            "replayed": receipt.replayed,
            "operation_id": operation_id.as_str(),
            "state": receipt.state,
            "message": format!(
                "The engine owns this operation; follow it with `dissect3d operations watch {}`",
                operation_id.as_str()
            ),
        }))
    });
    runtime.shutdown_timeout(Duration::from_millis(250));
    result
}

async fn create_operation(
    client: &Client,
    kind: PreparationOperationKind,
    target: PreparationTarget,
    allow_evaluation: bool,
    license: LicenseChoice,
    secret: Option<RedactedString>,
    signals: Option<&mut ObservationSignals>,
) -> Result<PreparationOperationReceipt, CommandError> {
    preflight(client, kind).await?;
    let provider = match &secret {
        Some(_) => Some(resolve_provider(client, &target).await?),
        None => None,
    };
    let mut body = PreparationOperationRequest {
        api_version: API_VERSION.into(),
        kind,
        target,
        options: PreparationOptions {
            evaluation_consent: allow_evaluation.then_some(true),
            license_acceptance: None,
        },
        required_features: Vec::new(),
    };
    let key = new_key()?;
    let auth = provider.as_deref().zip(secret.as_ref());
    match client
        .create_preparation_operation(&body, key.clone(), auth)
        .await
    {
        Err(ClientError::Rejected(ErrorCode::LicenseAcceptanceRequired))
            if !matches!(license, LicenseChoice::Decline) => {}
        result => return result.map_err(preparation_error),
    }

    // Retry the same operation with the exact notice. Only the terminal copy
    // is filtered, so control characters cannot change how the prompt appears.
    let declared = declaration(client, &body.target).await?;
    let notice = dissect3d_api::license_notice(&declared).ok_or_else(invalid_error)?;
    if matches!(license, LicenseChoice::Prompt) {
        let display: String = notice.chars().filter(|c| !c.is_control()).collect();
        crate::output::write_stderr_line(&display);
        handoff::confirm_license(signals).await?;
    }
    body.options.license_acceptance = Some(notice.to_owned());
    client
        .create_preparation_operation(&body, key, auth)
        .await
        .map_err(preparation_error)
}

pub(super) fn connect_observer(
    config: &ConfigFile,
    config_path: &Path,
    limits: ClientLimits,
) -> Result<(Client, ReconnectContext), CommandError> {
    let data_root = data_root(config, config_path).ok_or_else(read_unconfigured("unavailable"))?;
    let profile = Profile::open(config_path).map_err(CommandError::connection)?;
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
        config_path: config_path.to_owned(),
        config: config.clone(),
        limits,
        pin,
    };
    Ok((client, reconnect))
}

async fn preflight(client: &Client, kind: PreparationOperationKind) -> Result<(), CommandError> {
    let info = client.info().await.map_err(preparation_error)?;
    let Some(capability) = info.preparation.as_ref() else {
        return Err(unavailable());
    };
    if capability.contract_version != dissect3d_api::PREPARATION_CONTRACT_VERSION {
        return Err(api_error(ClientError::Incompatible));
    }
    if !capability
        .supported_kinds
        .iter()
        .any(|k| k == kind.as_str())
    {
        return Err(unavailable());
    }
    if !info.granted_operations.iter().any(|g| g == kind.as_str()) {
        return Err(forbidden());
    }
    Ok(())
}

fn snapshot_value(
    snapshot: &PreparationOperationSnapshot,
) -> Result<serde_json::Value, CommandError> {
    serde_json::to_value(snapshot).map_err(|_| invalid_error())
}

fn terminal_failure(snapshot: &PreparationOperationSnapshot) -> CommandError {
    let (category, message) = match snapshot.state {
        OperationState::Interrupted => (
            "operation_interrupted",
            "The operation was interrupted; the previous installation, if any, is unchanged",
        ),
        _ => (
            "operation_failed",
            "The operation failed; the previous installation, if any, is unchanged",
        ),
    };
    let mut error = with_operation(failure(category, message, 19), &snapshot.operation_id);
    if let Some(context) = error.context.as_mut() {
        context.data = snapshot_value(snapshot).ok();
    }
    error
}

// ---------------------------------------------------------------------------
// operations list / show / watch
// ---------------------------------------------------------------------------

pub(crate) fn operations_list(
    kind: Option<String>,
    state: Option<String>,
    limit: Option<u16>,
    cursor: Option<String>,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let state = state
        .as_deref()
        .map(|state| match state {
            "queued" => Ok(OperationState::Queued),
            "running" => Ok(OperationState::Running),
            "succeeded" => Ok(OperationState::Succeeded),
            "failed" => Ok(OperationState::Failed),
            "interrupted" => Ok(OperationState::Interrupted),
            _ => Err(failure("usage_error", "Unknown operation state", 2)),
        })
        .transpose()?;
    if limit.is_some_and(|limit| !(1..=100).contains(&limit)) {
        return Err(failure(
            "usage_error",
            "--limit must be between 1 and 100",
            2,
        ));
    }
    connected(config, config_path, client_limits, |client| {
        let page = tokio_runtime()
            .block_on(client.list_operations(&OperationListQuery {
                kind,
                state,
                limit,
                cursor,
            }))
            .map_err(preparation_error)?;
        serde_json::to_value(page).map_err(|_| invalid_error())
    })
}

fn parse_operation_id(raw: &str) -> Result<OperationId, CommandError> {
    OperationId::parse(raw.to_owned())
        .map_err(|_| failure("usage_error", "Operation ID is invalid", 2))
}

pub(crate) fn operations_show(
    operation_id: &str,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let operation_id = parse_operation_id(operation_id)?;
    connected(config, config_path, client_limits, |client| {
        let snapshot = tokio_runtime()
            .block_on(client.show_operation(operation_id))
            .map_err(preparation_error)?;
        serde_json::to_value(snapshot).map_err(|_| invalid_error())
    })
}

pub(crate) fn operations_watch(
    operation_id: &str,
    observe_timeout_ms: Option<&str>,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let operation_id = parse_operation_id(operation_id)?;
    let timeout = observe_timeout_ms.map(ObserveTimeout::parse).transpose()?;
    let (mut client, reconnect) = connect_observer(config, config_path, client_limits)?;
    let runtime = tokio_runtime();
    let result = runtime.block_on(async {
        let mut signals = ObservationSignals::install()?;
        observe::watch(
            &mut client,
            &reconnect,
            &operation_id,
            timeout,
            &mut signals,
        )
        .await
    });
    runtime.shutdown_timeout(Duration::from_millis(250));
    result
}

// ---------------------------------------------------------------------------
// auth authorize --preparation-access [--qualification-access]
// ---------------------------------------------------------------------------

pub(super) fn authorize_preparation(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &crate::connection::DiscoveredEngine,
    qualification: bool,
) -> Result<serde_json::Value, CommandError> {
    let mut scopes = vec![PREPARATION_SCOPE.to_owned()];
    if qualification {
        scopes.push(QUALIFICATION_SCOPE.to_owned());
    }
    let receipt = profile
        .with_scope_authorization(lease, engine, &scopes)
        .map_err(map_scope_failure)?;
    serde_json::to_value(receipt).map_err(|_| invalid_error())
}

fn map_scope_before_send(error: ConnectionError) -> CommandError {
    if error == ConnectionError::Incompatible {
        return failure(
            "operation_unavailable",
            "Preparation authorization is unavailable on the selected engine",
            5,
        );
    }
    CommandError::connection(error)
}

pub(crate) fn map_scope_failure(failure: ScopeAuthorizationFailure) -> CommandError {
    match failure {
        ScopeAuthorizationFailure::BeforeSend(error) => map_scope_before_send(error),
        ScopeAuthorizationFailure::RecordRewrite {
            client_id,
            authorization_id,
        } => CommandError::recovery_save_failure(
            RequestAcceptance::Unknown,
            "An earlier preparation authorization may have committed, but its pending record could not be saved",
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
            message: "Preparation authorization may have committed; repeat `dissect3d auth authorize --preparation-access` with this profile to recover it",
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
            "Preparation authorization was accepted, but the local recovery record could not be saved",
            serde_json::json!({
                "authorization_id": receipt.authorization_id,
                "scopes": receipt.scopes,
            }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Preparation command error mapping
// ---------------------------------------------------------------------------

/// Every engine rejection a preparation or operations command can see, mapped
/// to its command-promise exit code.
pub(crate) fn preparation_error(error: ClientError) -> CommandError {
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
        C::Forbidden => forbidden(),
        C::OriginDenied | C::HostDenied => failure(
            "access_denied",
            "The engine refused the request's host or origin",
            4,
        ),
        C::LicenseAcceptanceRequired => failure(
            "license_acceptance_required",
            "Review terms with models show or runtimes show, then use models prepare or runtimes prepare with --accept-license if your use is permitted",
            6,
        ),
        C::EvaluationConsentRequired => failure(
            "evaluation_consent_required",
            "This profile has no tested support; repeat with --allow-evaluation to consent to qualification",
            6,
        ),
        C::NotPrepared => failure(
            "not_prepared",
            "The selected model or runtime is not prepared",
            6,
        ),
        C::AcquisitionPrerequisiteMissing => failure(
            "acquisition_prerequisite_missing",
            "This target needs an upstream acquisition credential; pass --acquisition-credentials-file or --acquisition-credentials-stdin",
            6,
        ),
        C::IncompatibleProfile => failure(
            "incompatible_profile",
            "This host or profile is not supported for preparation",
            5,
        ),
        C::OperationUnavailable => unavailable(),
        C::IncompatibleContract | C::StoreIncompatible | C::RequiredFeatureUnsupported => {
            api_error(ClientError::Incompatible)
        }
        C::CapacityExceeded => failure(
            "capacity_exceeded",
            "The engine has no capacity or storage for this operation now",
            7,
        ),
        C::AlreadyPrepared => failure(
            "already_prepared",
            "This installation is already prepared",
            19,
        ),
        C::IdempotencyConflict => failure(
            "idempotency_conflict",
            "The engine holds a different operation under this request key",
            19,
        ),
        C::OperationCursorExpired | C::InventoryCursorExpired | C::JobCursorExpired => failure(
            "cursor_expired",
            "The listing cursor expired; list again from the start",
            19,
        ),
        C::NotFound => failure("not_found", "No matching model, runtime or operation", 19),
        C::AmbiguousSelection => failure(
            "ambiguous_selection",
            "The selector matches more than one item; use an exact reference",
            19,
        ),
        C::InvalidRequest
        | C::LengthRequired
        | C::UnsupportedMediaType
        | C::PayloadTooLarge
        | C::TransferLimit
        | C::InvalidInput
        | C::UnsupportedParameter => failure(
            "invalid_request",
            "The engine rejected the request as invalid",
            2,
        ),
        C::EngineRecovering | C::EngineStopping => failure(
            "engine_unavailable",
            "The engine is not accepting requests now; retry once it is ready",
            3,
        ),
        C::Busy
        | C::PersistenceUnavailable
        | C::StoreUnavailable
        | C::StorageUnavailable
        | C::StorageIntegrityFault => failure(
            "engine_busy",
            "The engine could not record the operation now; retry shortly",
            19,
        ),
        C::IntegrityCheckFailed => failure(
            "integrity_check_failed",
            "Downloaded or installed content failed verification",
            19,
        ),
        C::ReferenceProtected => failure(
            "reference_protected",
            "The target is still referenced by active work or a deletion in progress",
            19,
        ),
        // Codes no preparation or operations route returns.
        C::InputUnavailable
        | C::DataDeleted
        | C::ExecutionDeadlineExceeded
        | C::WorkerProtocolError
        | C::WorkerLaunchFailed
        | C::WorkerFailed
        | C::JobNotTerminal
        | C::RetryPrerequisiteUnavailable
        | C::ArtifactUnavailable
        | C::ActiveExecutionProtected
        | C::CleanupUnconfirmed => failure(
            "operation_failed",
            "The engine could not complete the request",
            19,
        ),
    }
}

fn forbidden() -> CommandError {
    failure(
        "forbidden",
        "This profile lacks preparation access; run `dissect3d auth authorize --preparation-access`",
        4,
    )
}

fn unavailable() -> CommandError {
    failure(
        "operation_unavailable",
        "The selected engine does not offer this preparation operation",
        5,
    )
}

fn with_operation(mut error: CommandError, operation_id: &OperationId) -> CommandError {
    let context = error.context.get_or_insert_with(Default::default);
    context.operation_id = Some(operation_id.as_str().to_owned());
    error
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
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    IdempotencyKey::parse(format!("prep-{hex}")).map_err(|_| invalid_error())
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
#[path = "preparation_tests.rs"]
mod tests;
