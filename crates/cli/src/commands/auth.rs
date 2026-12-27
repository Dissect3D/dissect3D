//! `auth setup`: credential generation and native enrollment.

use super::*;
use crate::connection::ControlLease;
use crate::connection::preparation::ScopeAuthorizationFailure;
use std::io::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EnrollmentAccess {
    Core,
    Submission,
    Execution,
}

pub(super) fn authorize_owner_read(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &crate::connection::DiscoveredEngine,
) -> Result<serde_json::Value, CommandError> {
    let scopes = [dissect3d_api::OWNER_READ_GRANT.to_owned()];
    let receipt = profile
        .with_scope_authorization(lease, engine, &scopes)
        .map_err(|failure| match failure {
            ScopeAuthorizationFailure::BeforeSend(error) => CommandError::connection(error),
            ScopeAuthorizationFailure::RecordRewrite { client_id, authorization_id } =>
                CommandError::recovery_save_failure(
                    RequestAcceptance::Unknown,
                    "An earlier owner read authorization may have committed, but its pending record could not be saved",
                    serde_json::json!({"client_id": client_id, "authorization_id": authorization_id}),
                ),
            ScopeAuthorizationFailure::AfterWrite {
                error: error @ (ConnectionError::Unauthorized | ConnectionError::Capacity
                    | ConnectionError::Conflict | ConnectionError::EnrollmentRejected), ..
            } => CommandError::connection(error),
            ScopeAuthorizationFailure::AfterWrite { client_id, authorization_id, .. } => CommandError {
                category: "setup_uncertain",
                message: "Owner read authorization may have committed. Repeat `dissect3d auth authorize --owner-read --yes` with this profile",
                exit_code: 19,
                context: Some(Box::new(CommandErrorContext {
                    accepted: Some(serde_json::Value::Null),
                    data: Some(serde_json::json!({"client_id": client_id, "authorization_id": authorization_id})),
                    ..Default::default()
                })),
            },
            ScopeAuthorizationFailure::ReceiptUnsaved(receipt) => CommandError::recovery_save_failure(
                RequestAcceptance::Accepted { operation_id: None },
                "Owner read authorization was accepted, but the local recovery record could not be saved",
                serde_json::json!({"authorization_id": receipt.authorization_id, "scopes": receipt.scopes}),
            ),
        })?;
    serde_json::to_value(receipt).map_err(|_| invalid_error())
}

pub(super) fn setup(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &mut crate::connection::DiscoveredEngine,
    access: EnrollmentAccess,
) -> Result<serde_json::Value, CommandError> {
    let mut reused = false;
    let saved = profile.load().map_err(CommandError::connection)?;
    if saved
        .as_ref()
        .is_some_and(|credential| credential.installation_id != engine.discovery.installation_id)
    {
        return Err(CommandError::connection(ConnectionError::Incompatible));
    }
    // Explicit setup can finish the original native enrollment, even if a
    // previous CLI left its pending identity before first trust was recorded.
    if saved
        .as_ref()
        .is_some_and(|credential| credential.state != "pending")
        || profile
            .load_pending_stop()
            .map_err(CommandError::connection)?
            .is_some()
    {
        profile
            .require_trust_pin(engine)
            .map_err(CommandError::connection)?;
    }
    let mut credential = match saved {
        Some(mut existing)
            if existing.installation_id == engine.discovery.installation_id
                && existing.state == "pending" =>
        {
            // Pending identity and secret are durable before transport. Reuse
            // them exactly so a lost receipt can only replay the same request.
            existing.instance_id = engine.discovery.instance_id.clone();
            reused = true;
            existing
        }
        Some(existing)
            if existing.installation_id == engine.discovery.installation_id
                && existing.state == "active" =>
        {
            let mut existing = existing;
            existing.instance_id = engine.discovery.instance_id.clone();
            let client = engine.client(existing).map_err(CommandError::connection)?;
            match tokio_runtime().block_on(client.auth_status()) {
                Ok(status) if status.active => {
                    return serde_json::to_value(status).map_err(|_| invalid_error());
                }
                Err(dissect3d_api::ClientError::Rejected(
                    dissect3d_api::ErrorCode::Unauthorized,
                )) => {}
                Err(_) => return Err(transport_error()),
                _ => return Err(unauthorized()),
            }
            new_credential(engine, EnrollmentAccess::Core)?
        }
        _ => new_credential(engine, access)?,
    };
    if credential.execution_access {
        engine
            .supports_execution_access()
            .map_err(authorize::map_before_send)?;
    } else if credential.submission_access {
        // `connection` already completed protected discovery, process matching,
        // and the old native probe. This separate same-owner exchange gates
        // both first enrollment and replay of a pending opt-in record.
        engine
            .supports_submission_access()
            .map_err(CommandError::connection)?;
    }
    profile
        .pin_trust(lease, engine)
        .map_err(CommandError::connection)?;
    save_before_enroll(&credential, reused, |record| profile.save(lease, record))?;
    let receipt = if credential.execution_access {
        engine.enroll_execution(&credential)
    } else if credential.submission_access {
        engine.enroll_submission(&credential)
    } else {
        engine.enroll(&credential)
    }
    .map_err(|error| enrollment_error(error, &credential))?;
    credential.state = "active".to_owned();
    save_after_enroll(&credential, &receipt, |record| profile.save(lease, record))?;
    serde_json::to_value(receipt).map_err(|_| invalid_error())
}

pub(super) fn verify_trust(
    profile: &Profile,
    lease: &ControlLease<'_>,
    engine: &mut crate::connection::DiscoveredEngine,
    config: &ConfigFile,
) -> Result<serde_json::Value, CommandError> {
    let explicit = config
        .explicit_credential_reference()
        .map_err(|_| invalid_error())?;
    if explicit
        .is_some_and(|(_, installation)| installation != engine.discovery.installation_id.as_str())
    {
        return Err(CommandError::connection(ConnectionError::Incompatible));
    }
    profile
        .pin_trust(lease, engine)
        .map_err(CommandError::connection)?;
    Ok(serde_json::json!({
        "installation_id": engine.discovery.installation_id,
        "trust_verified": true,
    }))
}

/// Persist the active credential after the engine returned an enrollment
/// receipt. An execution-access save failure reports exit `19` and
/// `recovery_storage_failed` with `accepted: true` and `receipt_confirmed: true`.
pub(super) fn save_after_enroll(
    credential: &ProfileCredential,
    receipt: &dissect3d_api::EnrollmentReceipt,
    save: impl FnOnce(&ProfileCredential) -> Result<(), ConnectionError>,
) -> Result<(), CommandError> {
    save(credential).map_err(|error| {
        if credential.execution_access {
            return CommandError::recovery_save_failure(
                RequestAcceptance::Accepted { operation_id: None },
                "Execution enrollment was accepted, but the local profile could not be saved",
                serde_json::json!({
                    "client_id": receipt.client_id,
                    "enrollment_id": receipt.enrollment_id,
                    "grant_policy": dissect3d_api::EXECUTION_AUTHORIZATION_CONTRACT,
                }),
            );
        }
        enrollment_error(error, credential)
    })
}

/// Save the pending credential before enrollment. A credential retained from
/// an earlier attempt may already have been enrolled, so its save failure is
/// "acceptance unknown". A fresh credential uses the connection error mapping.
pub(super) fn save_before_enroll(
    credential: &ProfileCredential,
    reused: bool,
    save: impl FnOnce(&ProfileCredential) -> Result<(), ConnectionError>,
) -> Result<(), CommandError> {
    save(credential).map_err(|error| {
        if !reused {
            return CommandError::connection(error);
        }
        CommandError::recovery_save_failure(
            RequestAcceptance::Unknown,
            "An earlier enrollment may have committed, but its pending credential could not be saved",
            serde_json::json!({
                "client_id": credential.client_id,
                "enrollment_id": credential.enrollment_id
            }),
        )
    })
}

fn new_credential(
    engine: &crate::connection::DiscoveredEngine,
    access: EnrollmentAccess,
) -> Result<ProfileCredential, CommandError> {
    let installation_id = engine.discovery.installation_id.clone();
    let instance_id = engine.discovery.instance_id.clone();
    let (client_id, enrollment_id, secret_hex) = random_material()?;
    Ok(ProfileCredential {
        installation_id,
        instance_id,
        client_id,
        enrollment_id,
        secret_hex,
        state: "pending".to_owned(),
        submission_access: access == EnrollmentAccess::Submission,
        execution_access: access == EnrollmentAccess::Execution,
    })
}

fn random_material() -> Result<(ClientId, EnrollmentId, String), CommandError> {
    let mut ids = [0_u8; 32];
    let mut secret = [0_u8; 32];
    getrandom::fill(&mut ids)
        .and_then(|()| getrandom::fill(&mut secret))
        .map_err(|_| CommandError {
            category: "entropy_unavailable",
            message: "Secure credential generation is unavailable",
            exit_code: 6,
            context: None,
        })?;
    let client =
        ClientId::parse(format!("cli_{}", hex(&ids[..16]))).map_err(|_| invalid_error())?;
    let enrollment =
        EnrollmentId::parse(format!("enr_{}", hex(&ids[16..]))).map_err(|_| invalid_error())?;
    ids.fill(0);
    let encoded = hex(&secret);
    secret.fill(0);
    Ok((client, enrollment, encoded))
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}

pub(super) fn write_connection_handoff(
    discovery: &dissect3d_api::DiscoveryRecord,
    credential: &crate::connection::AccessCredential,
) -> Result<(), super::CommandError> {
    #[derive(serde::Serialize)]
    struct ConnectionHandoff<'a> {
        connection_version: &'static str,
        base_url: &'a str,
        installation_id: &'a dissect3d_api::InstallationId,
        instance_id: &'a dissect3d_api::InstanceId,
        client_id: &'a dissect3d_api::ClientId,
        trust_anchor_der: &'a [u8],
        trust_anchor_sha256: &'a [u8],
        secret_hex: &'a str,
    }

    let handoff = ConnectionHandoff {
        connection_version: "1.0",
        base_url: &discovery.base_url,
        installation_id: &credential.installation_id,
        instance_id: &credential.instance_id,
        client_id: &credential.client_id,
        trust_anchor_der: &discovery.trust_anchor_der,
        trust_anchor_sha256: &discovery.trust_anchor_sha256,
        secret_hex: &credential.secret_hex,
    };
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, &handoff)
        .and_then(|()| stdout.write_all(b"\n").map_err(serde_json::Error::io))
        .and_then(|()| stdout.flush().map_err(serde_json::Error::io))
        .map_err(|_| super::CommandError {
            category: "output_error",
            message: "Could not write connection material to the private pipe",
            exit_code: 6,
            context: None,
        })
}
