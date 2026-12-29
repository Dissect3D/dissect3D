//! `dissect3d models unload` and `auth authorize --resource-access`.
//! The engine owns worker shutdown and retains installed files during unload.

use super::discovery::connected_mapping;
use super::*;
use crate::connection::ControlLease;
use crate::connection::resources::ResourceAuthorizationFailure;
use dissect3d_api::{
    ClientError, ErrorCode, IdempotencyKey, MaintenanceOperationSnapshot,
    MaintenanceOperationTarget, OperationState, RESOURCE_MANAGEMENT_CAPABILITY_VERSION,
    RESOURCE_MANAGEMENT_GRANT, ResourceManagementCapability,
};
use std::time::{Duration, Instant};

/// How long the CLI follows an accepted unload before handing it back.
const OBSERVE_FOR: Duration = Duration::from_secs(120);
const POLL_EVERY: Duration = Duration::from_millis(100);

pub(super) fn authorize_resources(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &crate::connection::DiscoveredEngine,
) -> Result<serde_json::Value, CommandError> {
    engine.supports_resource_access().map_err(map_before_send)?;
    let receipt = profile
        .with_resource_authorization(lease, engine)
        .map_err(map_failure)?;
    serde_json::to_value(receipt).map_err(|_| invalid_error())
}

fn map_before_send(error: ConnectionError) -> CommandError {
    if error == ConnectionError::Incompatible {
        return failure(
            "operation_unavailable",
            "Resource-management authorization is unavailable on the selected engine",
            5,
        );
    }
    CommandError::connection(error)
}

fn map_failure(failure: ResourceAuthorizationFailure) -> CommandError {
    match failure {
        ResourceAuthorizationFailure::BeforeSend(error) => map_before_send(error),
        ResourceAuthorizationFailure::RecordRewrite {
            client_id,
            authorization_id,
        } => CommandError::recovery_save_failure(
            RequestAcceptance::Unknown,
            "An earlier resource authorization may have committed, but its pending record could not be saved",
            serde_json::json!({"client_id": client_id, "authorization_id": authorization_id}),
        ),
        ResourceAuthorizationFailure::AfterWrite {
            error:
                error @ (ConnectionError::Unauthorized
                | ConnectionError::Capacity
                | ConnectionError::Conflict
                | ConnectionError::EnrollmentRejected),
            ..
        } => CommandError::connection(error),
        ResourceAuthorizationFailure::AfterWrite {
            client_id,
            authorization_id,
            ..
        } => CommandError {
            category: "setup_uncertain",
            message: "Resource authorization may have committed; repeat `dissect3d auth authorize --resource-access` with this profile to recover it",
            exit_code: 19,
            context: Some(Box::new(CommandErrorContext {
                data: Some(serde_json::json!({
                    "client_id": client_id,
                    "authorization_id": authorization_id,
                })),
                ..Default::default()
            })),
        },
        ResourceAuthorizationFailure::ReceiptUnsaved(receipt) => {
            CommandError::recovery_save_failure(
                RequestAcceptance::Accepted { operation_id: None },
                "Resource authorization was accepted, but the local recovery record could not be saved",
                serde_json::json!({
                    "client_id": receipt.client_id,
                    "authorization_id": receipt.authorization_id,
                    "grant_policy": receipt.grant_policy,
                }),
            )
        }
    }
}

/// Preflight `GET /v1/info`, submit one keyed unload, follow it to a
/// terminal state within [`OBSERVE_FOR`].
pub(crate) fn unload_models(
    selector: Option<String>,
    all: bool,
    config: &ConfigFile,
    config_path: &Path,
    client_limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    // clap enforces exactly one; checked again before any connection.
    let target = match (selector, all) {
        (Some(selector), false) => MaintenanceOperationTarget::Model { selector },
        (None, true) => MaintenanceOperationTarget::AllLoaded {},
        _ => {
            return Err(failure(
                "usage_error",
                "Pass exactly one of <selector> or --all",
                2,
            ));
        }
    };
    connected_mapping(
        config,
        config_path,
        client_limits,
        unload_connection_error,
        |client| {
            tokio_runtime().block_on(async {
            let info = client.info().await.map_err(unload_error)?;
            if !supports_unload(info.resource_management.as_ref(), &info.supported_operations) {
                return Err(failure(
                    "operation_unavailable",
                    "The selected engine does not offer models.unload",
                    5,
                ));
            }
            if !info
                .granted_operations
                .iter()
                .any(|op| op == RESOURCE_MANAGEMENT_GRANT)
            {
                return Err(failure(
                    "forbidden",
                    "This profile lacks models.unload; run `dissect3d auth authorize --resource-access`",
                    4,
                ));
            }
            let receipt = client
                .unload_models(target, new_key()?)
                .await
                .map_err(unload_error)?;
            let operation_id = receipt.operation_id;
            let deadline = Instant::now() + OBSERVE_FOR;
            loop {
                let snapshot = client
                    .maintenance_operation(operation_id.clone())
                    .await
                    .map_err(|error| with_operation(unload_error(error), &operation_id))?;
                match snapshot.state {
                    OperationState::Succeeded => return finished(snapshot),
                    OperationState::Failed | OperationState::Interrupted => {
                        return Err(terminal_failure(snapshot));
                    }
                    _ if Instant::now() >= deadline => {
                        return Err(with_operation(
                            failure(
                                "observation_timeout",
                                "Observation timed out; the unload remains engine-owned",
                                19,
                            ),
                            &operation_id,
                        ));
                    }
                    _ => tokio::time::sleep(POLL_EVERY).await,
                }
            }
        })
        },
    )
}

fn supports_unload(
    capability: Option<&ResourceManagementCapability>,
    supported: &[String],
) -> bool {
    capability.is_some_and(|capability| {
        capability.contract_version == RESOURCE_MANAGEMENT_CAPABILITY_VERSION
            && capability
                .operations
                .iter()
                .any(|op| op == RESOURCE_MANAGEMENT_GRANT)
            && supported.iter().any(|op| op == RESOURCE_MANAGEMENT_GRANT)
    })
}

fn finished(snapshot: MaintenanceOperationSnapshot) -> Result<serde_json::Value, CommandError> {
    let message = if snapshot.phase == "already_unloaded" {
        "Nothing matching was loaded; installed files were preserved"
    } else {
        "Model memory was released; installed files were preserved"
    };
    let mut data = serde_json::to_value(&snapshot).map_err(|_| invalid_error())?;
    if let Some(object) = data.as_object_mut() {
        object.insert("message".into(), message.into());
    }
    Ok(data)
}

fn terminal_failure(snapshot: MaintenanceOperationSnapshot) -> CommandError {
    let (category, message) = match snapshot.error.as_deref() {
        Some("cleanup_unconfirmed" | "reclamation_timeout" | "reclamation_probe_failed") => (
            "cleanup_unconfirmed",
            "Memory release could not be confirmed; the device stays reserved until it recovers",
        ),
        _ if snapshot.state == OperationState::Interrupted => (
            "interrupted",
            "The engine stopped before the unload finished; run the command again",
        ),
        _ => ("unload_failed", "The engine could not unload the model"),
    };
    let mut error = failure(category, message, 19);
    if let Some(context) = error.context.as_mut() {
        context.operation_id = Some(snapshot.operation_id.as_str().to_owned());
        context.data = serde_json::to_value(&snapshot).ok();
    }
    error
}

/// Map failures to the `models unload` exit set (0, 2, 3, 4, 5, 19).
/// Errors normally assigned exit 6 or 7 retain their category and exit 19.
/// Match every engine error code so new codes need an explicit mapping.
fn unload_error(error: ClientError) -> CommandError {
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
            "This profile lacks models.unload; run `dissect3d auth authorize --resource-access`",
            4,
        ),
        C::OriginDenied | C::HostDenied => failure(
            "access_denied",
            "The engine refused the request's host or origin",
            4,
        ),
        C::InvalidRequest
        | C::LengthRequired
        | C::UnsupportedMediaType
        | C::PayloadTooLarge
        | C::TransferLimit
        | C::InvalidInput
        | C::UnsupportedParameter => failure(
            "invalid_request",
            "The engine rejected the unload request as invalid",
            2,
        ),
        C::EngineRecovering | C::EngineStopping => failure(
            "engine_unavailable",
            "The engine is not accepting requests now; retry once it is ready",
            3,
        ),
        C::IncompatibleContract
        | C::IncompatibleProfile
        | C::StoreIncompatible
        | C::RequiredFeatureUnsupported => api_error(ClientError::Incompatible),
        C::OperationUnavailable => failure(
            "operation_unavailable",
            "The selected engine does not offer models.unload",
            5,
        ),
        C::NotFound => failure("not_found", "No installed model matches that selector", 19),
        C::AmbiguousSelection => failure(
            "ambiguous_selection",
            "The selector matches more than one model; use an exact model id",
            19,
        ),
        C::ActiveExecutionProtected => failure(
            "active_execution_protected",
            "A matching job is running; wait for it or cancel it, then unload",
            19,
        ),
        C::CleanupUnconfirmed => failure(
            "cleanup_unconfirmed",
            "Earlier cleanup is unconfirmed on this device; retry after it recovers",
            19,
        ),
        C::ReferenceProtected => failure(
            "reference_protected",
            "The target is still referenced by active work or a deletion in progress",
            19,
        ),
        C::IdempotencyConflict => failure(
            "idempotency_conflict",
            "The engine holds a different unload under this request key",
            19,
        ),
        C::Busy | C::CapacityExceeded => failure(
            "busy",
            "The engine could not accept the unload now; retry shortly",
            19,
        ),
        C::PersistenceUnavailable
        | C::StoreUnavailable
        | C::StorageUnavailable
        | C::StorageIntegrityFault => failure(
            "storage_unavailable",
            "The engine could not record the unload; retry after its storage recovers",
            19,
        ),
        // Codes no unload route returns.
        C::InventoryCursorExpired
        | C::JobCursorExpired
        | C::InputUnavailable
        | C::NotPrepared
        | C::DataDeleted
        | C::ExecutionDeadlineExceeded
        | C::WorkerProtocolError
        | C::WorkerLaunchFailed
        | C::WorkerFailed
        | C::JobNotTerminal
        | C::RetryPrerequisiteUnavailable
        | C::ArtifactUnavailable
        | C::OperationCursorExpired
        | C::EvaluationConsentRequired
        | C::LicenseAcceptanceRequired
        | C::AcquisitionPrerequisiteMissing
        | C::AlreadyPrepared
        | C::IntegrityCheckFailed => {
            failure("unload_failed", "The engine could not unload the model", 19)
        }
    }
}

/// The shared connection mapping narrowed to the `models unload` exit set:
/// local profile storage, a busy profile and enrollment capacity (6 and 7
/// elsewhere) exit 19 with their category kept.
fn unload_connection_error(error: ConnectionError) -> CommandError {
    match error {
        ConnectionError::Storage | ConnectionError::ProfileBusy | ConnectionError::Capacity => {
            CommandError {
                exit_code: 19,
                ..CommandError::connection(error)
            }
        }
        ConnectionError::Unavailable
        | ConnectionError::Unauthorized
        | ConnectionError::TrustConfirmationRequired
        | ConnectionError::Incompatible
        | ConnectionError::Conflict
        | ConnectionError::EnrollmentRejected
        | ConnectionError::Invalid => CommandError::connection(error),
    }
}

fn with_operation(
    mut error: CommandError,
    operation_id: &dissect3d_api::OperationId,
) -> CommandError {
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
            19,
        )
    })?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    IdempotencyKey::parse(format!("unload-{hex}")).map_err(|_| invalid_error())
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
#[path = "resource_capability_regressions.rs"]
mod resource_capability_regressions;

#[cfg(test)]
mod tests {
    use super::*;
    use dissect3d_api::{OperationId, TimestampMs};

    fn snapshot(
        state: OperationState,
        phase: &str,
        error: Option<&str>,
    ) -> MaintenanceOperationSnapshot {
        MaintenanceOperationSnapshot {
            api_version: "1.0".into(),
            operation_id: OperationId::parse("op_00112233445566778899aabbccddeeff").unwrap(),
            kind: "models.unload".into(),
            target: MaintenanceOperationTarget::AllLoaded {},
            state,
            phase: phase.into(),
            created_at_ms: TimestampMs::new(1).unwrap(),
            updated_at_ms: TimestampMs::new(2).unwrap(),
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn success_data_carries_the_operation_id_and_says_files_were_kept() {
        for phase in ["unload_committed", "already_unloaded"] {
            let Ok(data) = finished(snapshot(OperationState::Succeeded, phase, None)) else {
                panic!("success maps to data");
            };
            assert_eq!(data["operation_id"], "op_00112233445566778899aabbccddeeff");
            assert!(
                data["message"]
                    .as_str()
                    .unwrap()
                    .contains("installed files were preserved")
            );
        }
    }

    #[test]
    fn terminal_failures_map_to_safe_categories_and_exit_19() {
        let error = terminal_failure(snapshot(
            OperationState::Failed,
            "failed",
            Some("reclamation_timeout"),
        ));
        assert_eq!(
            (error.category, error.exit_code),
            ("cleanup_unconfirmed", 19)
        );
        assert_eq!(
            error.context.unwrap().operation_id.as_deref(),
            Some("op_00112233445566778899aabbccddeeff")
        );
        let interrupted =
            terminal_failure(snapshot(OperationState::Interrupted, "interrupted", None));
        assert_eq!(
            (interrupted.category, interrupted.exit_code),
            ("interrupted", 19)
        );
    }

    /// Check each engine rejection against the unload exit codes. Errors map
    /// to 2 for invalid usage or requests, 3 for an unavailable engine, 4 for
    /// authorization, and 5 for unavailable or incompatible operations.
    /// Other engine, control, lookup, and storage errors map to 19.
    #[test]
    fn every_engine_rejection_maps_to_an_unload_exit_code() {
        use ErrorCode as C;
        let table = [
            (C::Unauthorized, "unauthorized", 4),
            (C::Forbidden, "forbidden", 4),
            (C::OriginDenied, "access_denied", 4),
            (C::HostDenied, "access_denied", 4),
            (C::InvalidRequest, "invalid_request", 2),
            (C::LengthRequired, "invalid_request", 2),
            (C::UnsupportedMediaType, "invalid_request", 2),
            (C::PayloadTooLarge, "invalid_request", 2),
            (C::TransferLimit, "invalid_request", 2),
            (C::InvalidInput, "invalid_request", 2),
            (C::UnsupportedParameter, "invalid_request", 2),
            (C::EngineRecovering, "engine_unavailable", 3),
            (C::EngineStopping, "engine_unavailable", 3),
            (C::IncompatibleContract, "incompatible", 5),
            (C::IncompatibleProfile, "incompatible", 5),
            (C::StoreIncompatible, "incompatible", 5),
            (C::RequiredFeatureUnsupported, "incompatible", 5),
            (C::OperationUnavailable, "operation_unavailable", 5),
            (C::NotFound, "not_found", 19),
            (C::AmbiguousSelection, "ambiguous_selection", 19),
            (
                C::ActiveExecutionProtected,
                "active_execution_protected",
                19,
            ),
            (C::ReferenceProtected, "reference_protected", 19),
            (C::CleanupUnconfirmed, "cleanup_unconfirmed", 19),
            (C::IdempotencyConflict, "idempotency_conflict", 19),
            (C::Busy, "busy", 19),
            (C::CapacityExceeded, "busy", 19),
            (C::PersistenceUnavailable, "storage_unavailable", 19),
            (C::StoreUnavailable, "storage_unavailable", 19),
            (C::StorageUnavailable, "storage_unavailable", 19),
            (C::StorageIntegrityFault, "storage_unavailable", 19),
            (C::InventoryCursorExpired, "unload_failed", 19),
            (C::JobCursorExpired, "unload_failed", 19),
            (C::InputUnavailable, "unload_failed", 19),
            (C::NotPrepared, "unload_failed", 19),
            (C::DataDeleted, "unload_failed", 19),
            (C::ExecutionDeadlineExceeded, "unload_failed", 19),
            (C::WorkerProtocolError, "unload_failed", 19),
            (C::WorkerLaunchFailed, "unload_failed", 19),
            (C::WorkerFailed, "unload_failed", 19),
            (C::JobNotTerminal, "unload_failed", 19),
            (C::RetryPrerequisiteUnavailable, "unload_failed", 19),
            (C::ArtifactUnavailable, "unload_failed", 19),
        ];
        for (code, category, exit) in table {
            let error = unload_error(ClientError::Rejected(code));
            assert_eq!(
                (error.category, error.exit_code),
                (category, exit),
                "{code:?}"
            );
        }
        for (error, category, exit) in [
            (ClientError::Transport, "engine_unavailable", 3),
            (ClientError::Incompatible, "incompatible", 5),
            (ClientError::InvalidMaterial, "invalid_response", 5),
            (ClientError::InvalidResponse, "invalid_response", 5),
            (ClientError::TransferLimit, "invalid_response", 5),
        ] {
            let mapped = unload_error(error);
            assert_eq!(
                (mapped.category, mapped.exit_code),
                (category, exit),
                "{error:?}"
            );
        }
    }

    /// Local connection failures keep their category. `models unload` maps
    /// the shared exit codes 6 and 7 to 19.
    #[test]
    fn every_connection_failure_maps_to_an_unload_exit_code() {
        for (error, category, exit) in [
            (ConnectionError::Unavailable, "engine_unavailable", 3),
            (ConnectionError::Unauthorized, "unauthorized", 4),
            (ConnectionError::Incompatible, "incompatible", 5),
            (ConnectionError::Invalid, "invalid_response", 5),
            (ConnectionError::EnrollmentRejected, "usage_error", 2),
            (ConnectionError::Conflict, "enrollment_conflict", 19),
            (ConnectionError::Storage, "storage_error", 19),
            (ConnectionError::ProfileBusy, "profile_busy", 19),
            (ConnectionError::Capacity, "capacity_rejected", 19),
        ] {
            let mapped = unload_connection_error(error);
            assert_eq!(
                (mapped.category, mapped.exit_code),
                (category, exit),
                "{error:?}"
            );
        }
    }

    #[test]
    fn generated_keys_are_valid_and_distinct() {
        let (Ok(a), Ok(b)) = (new_key(), new_key()) else {
            panic!("keys generate");
        };
        assert_ne!(a.as_str(), b.as_str());
    }
}
