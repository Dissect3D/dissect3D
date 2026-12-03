//! `dissect3d models unload` and `auth authorize --resource-access`
//! (FEAT-07a C-06). The CLI only asks the engine: it never stops workers or
//! touches installed files itself.

use super::discovery::connected;
use super::*;
use crate::connection::ControlLease;
use crate::connection::resources::ResourceAuthorizationFailure;
use dissect3d_api::{
    ClientError, ErrorCode, IdempotencyKey, MaintenanceOperationSnapshot,
    MaintenanceOperationTarget, OperationState, RESOURCE_MANAGEMENT_GRANT,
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
    connected(config, config_path, client_limits, |client| {
        tokio_runtime().block_on(async {
            let info = client.info().await.map_err(unload_error)?;
            if info.resource_management.is_none()
                || !info
                    .supported_operations
                    .iter()
                    .any(|op| op == RESOURCE_MANAGEMENT_GRANT)
            {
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
                                // CR-CS-06 allows only 0, 2, 3, 4, 5 and 19.
                                19,
                            ),
                            &operation_id,
                        ));
                    }
                    _ => tokio::time::sleep(POLL_EVERY).await,
                }
            }
        })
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

fn unload_error(error: ClientError) -> CommandError {
    match error {
        ClientError::Rejected(ErrorCode::ActiveExecutionProtected) => failure(
            "active_execution_protected",
            "A matching job is running; wait for it or cancel it, then unload",
            19,
        ),
        ClientError::Rejected(ErrorCode::CleanupUnconfirmed) => failure(
            "cleanup_unconfirmed",
            "Earlier cleanup is unconfirmed on this device; retry after it recovers",
            19,
        ),
        ClientError::Rejected(ErrorCode::NotFound) => {
            failure("not_found", "No installed model matches that selector", 19)
        }
        ClientError::Rejected(ErrorCode::Forbidden) => failure(
            "forbidden",
            "This profile lacks models.unload; run `dissect3d auth authorize --resource-access`",
            4,
        ),
        ClientError::Rejected(ErrorCode::OperationUnavailable) => failure(
            "operation_unavailable",
            "The selected engine does not offer models.unload",
            5,
        ),
        other => api_error(other),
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
    getrandom::fill(&mut random).map_err(|_| invalid_error())?;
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
    fn terminal_and_rejected_outcomes_map_to_safe_categories_and_exit_codes() {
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
        for (code, category, exit) in [
            (
                ErrorCode::ActiveExecutionProtected,
                "active_execution_protected",
                19,
            ),
            (ErrorCode::CleanupUnconfirmed, "cleanup_unconfirmed", 19),
            (ErrorCode::NotFound, "not_found", 19),
            (ErrorCode::Forbidden, "forbidden", 4),
            (ErrorCode::OperationUnavailable, "operation_unavailable", 5),
        ] {
            let error = unload_error(ClientError::Rejected(code));
            assert_eq!((error.category, error.exit_code), (category, exit));
        }
        assert_eq!(unload_error(ClientError::Transport).exit_code, 3);
    }

    #[test]
    fn generated_keys_are_valid_and_distinct() {
        let (Ok(a), Ok(b)) = (new_key(), new_key()) else {
            panic!("keys generate");
        };
        assert_ne!(a.as_str(), b.as_str());
    }
}
