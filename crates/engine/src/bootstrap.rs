//! Native setup protocol for readiness probes and durable client enrollment.
//!
//! The platform channel checks the OS peer before this module reads a request.
//! This module then validates a closed JSON record, removes the raw secret from
//! the request, and gives only its digest to the serialized metadata store.

use crate::{
    CoreError, Store, VerifiedEnrollment,
    credentials::{GrantPolicy, ScopeBundle},
};
use dissect3d_api::{
    ClientId, EnrollmentId, EnrollmentReceipt, InstallationId, InstanceId, decode_json,
};
use dissect3d_platform::{BootstrapListener, OwnerIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

const BOOTSTRAP_VERSION: &str = "1.0";
pub(crate) const BOOTSTRAP_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Safe result of serving one native bootstrap connection.
///
/// It intentionally contains no request data, path, OS diagnostic or secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapServeError {
    Accept,
    Read,
    Encode,
    Write,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Probe {
        bootstrap_version: String,
        instance_id: InstanceId,
    },
    Capabilities {
        bootstrap_version: String,
        instance_id: InstanceId,
    },
    ExecutionCapabilities {
        bootstrap_version: String,
        instance_id: InstanceId,
    },
    EnrollExecution {
        bootstrap_version: String,
        execution_contract: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        enrollment_id: EnrollmentId,
        client_id: ClientId,
        client_kind: String,
        secret_hex: SecretHex,
    },
    AuthorizeScopes {
        bootstrap_version: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        client_id: ClientId,
        authorization_id: String,
        secret_hex: SecretHex,
        scopes: Vec<ScopeBundle>,
    },
    AuthorizeExecution {
        bootstrap_version: String,
        execution_contract: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        client_id: ClientId,
        authorization_id: String,
        secret_hex: SecretHex,
    },
    /// Offered only by a host that enables resource management.
    ResourceCapabilities {
        bootstrap_version: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
    },
    AuthorizeResourceManagement {
        bootstrap_version: String,
        resource_contract: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        client_id: ClientId,
        authorization_id: String,
        secret_hex: SecretHex,
    },
    Enroll {
        bootstrap_version: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        enrollment_id: EnrollmentId,
        client_id: ClientId,
        client_kind: String,
        secret_hex: SecretHex,
    },
    EnrollSubmission {
        bootstrap_version: String,
        installation_id: InstallationId,
        instance_id: InstanceId,
        enrollment_id: EnrollmentId,
        client_id: ClientId,
        client_kind: String,
        secret_hex: SecretHex,
    },
}

/// Owns the encoded secret only while validating and hashing it.
///
/// `String` is used at the serde boundary because the wire form is JSON text;
/// its allocation is overwritten on drop, and it is never formatted or cloned.
struct SecretHex(Vec<u8>);

impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(value.into_bytes()))
    }
}

impl SecretHex {
    fn digest(mut self) -> Result<dissect3d_api::TokenDigest, RequestError> {
        let bytes = self.0.as_slice();
        if bytes.len() != 64
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(RequestError::Invalid);
        }
        let mut secret = [0_u8; 32];
        for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            // The alphabet and exact byte length were checked above.
            secret[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
        }
        let digest = Sha256::digest(secret);
        secret.fill(0);
        let mut result = [0_u8; 32];
        result.copy_from_slice(&digest);
        self.0.fill(0);
        Ok(dissect3d_api::TokenDigest::new(result))
    }
}

impl Drop for SecretHex {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => unreachable!("secret alphabet was validated before conversion"),
    }
}

#[derive(Serialize)]
struct ProbeReceipt {
    bootstrap_version: &'static str,
    installation_id: InstallationId,
    instance_id: InstanceId,
    ready: bool,
}

#[derive(Serialize)]
struct CapabilitiesReceipt {
    bootstrap_version: &'static str,
    installation_id: InstallationId,
    instance_id: InstanceId,
    enrollment_policies: [&'static str; 2],
}

#[derive(Serialize)]
struct ErrorResponse {
    bootstrap_version: &'static str,
    error: &'static str,
}

#[derive(Clone, Copy, Debug)]
enum RequestError {
    Invalid,
    Conflict,
    Unauthorized,
    LimitReached,
    Unavailable,
}

impl RequestError {
    fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid_request",
            Self::Conflict => "conflict",
            Self::Unauthorized => "unauthorized",
            Self::LimitReached => "limit_reached",
            Self::Unavailable => "unavailable",
        }
    }
}

impl From<CoreError> for RequestError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Conflict => Self::Conflict,
            CoreError::Unauthorized => Self::Unauthorized,
            CoreError::LimitReached | CoreError::CapacityExceeded(_) => Self::LimitReached,
            CoreError::Busy
            | CoreError::InvalidStore
            | CoreError::StoreIncompatible
            | CoreError::NotFound
            | CoreError::DataDeleted
            | CoreError::StoreUnavailable
            | CoreError::Platform(_) => Self::Unavailable,
        }
    }
}

/// Accept, decode, execute and reply to one bounded native bootstrap request.
///
/// The listener's platform layer verifies the peer OS identity. The request is
/// then limited by the framed channel and decoded with duplicate-key and
/// trailing-data checks before any store operation is performed.
pub fn serve_bootstrap_once(
    listener: &BootstrapListener,
    store: &Store,
    timeout: Duration,
) -> Result<(), BootstrapServeError> {
    serve_bootstrap_once_with_cancel(listener, store, timeout, None, &AckPolicy::Deliver)
}

/// Whether committed replies reach the client.
pub(crate) enum AckPolicy {
    Deliver,
    /// `test-support` only. While the counter is above
    /// zero, a committed `authorize_execution` reply is not written and the
    /// channel is dropped. Every other reply is always delivered.
    #[cfg(feature = "test-support")]
    DropAuthorization(std::sync::Arc<std::sync::atomic::AtomicU32>),
}

impl AckPolicy {
    /// Consume one drop for `response`; true means the reply is withheld.
    fn withholds(&self, response: &Response) -> bool {
        matches!(response, Response::Authorization(_))
            && match self {
                Self::Deliver => false,
                #[cfg(feature = "test-support")]
                Self::DropAuthorization(remaining) => remaining
                    .try_update(
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                        |count| count.checked_sub(1),
                    )
                    .is_ok(),
            }
    }
}

pub(crate) fn serve_bootstrap_once_with_cancel(
    listener: &BootstrapListener,
    store: &Store,
    timeout: Duration,
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ack: &AckPolicy,
) -> Result<(), BootstrapServeError> {
    serve_bootstrap_once_with_options(listener, store, timeout, cancellation, ack, false)
}

/// As [`serve_bootstrap_once_with_cancel`]; `resource_management_enabled`
/// also accepts `resource_capabilities` and `authorize_resource_management`,
/// which are otherwise invalid requests.
pub(crate) fn serve_bootstrap_once_with_options(
    listener: &BootstrapListener,
    store: &Store,
    timeout: Duration,
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ack: &AckPolicy,
    resource_management_enabled: bool,
) -> Result<(), BootstrapServeError> {
    let mut channel = listener
        .accept_with_frame_timeout(timeout, BOOTSTRAP_FRAME_TIMEOUT)
        .map_err(|_| BootstrapServeError::Accept)?;
    if let Some(cancellation) = cancellation {
        channel.cancel_when(cancellation);
    }
    let mut frame = channel
        .read_frame()
        .map_err(|_| BootstrapServeError::Read)?;
    let peer = channel.peer_identity().clone();
    let decoded = decode_request(&frame);
    frame.fill(0);
    let response = match decoded {
        Ok(request) => handle_request(request, store, peer, resource_management_enabled),
        Err(error) => error_response(error),
    };
    if ack.withholds(&response) {
        // The store already committed; dropping the channel loses only the reply.
        return Ok(());
    }
    let encoded = serde_json::to_vec(&response).map_err(|_| BootstrapServeError::Encode)?;
    channel
        .write_frame(&encoded)
        .map_err(|_| BootstrapServeError::Write)?;
    Ok(())
}

fn decode_request(frame: &[u8]) -> Result<Request, RequestError> {
    let request = decode_json::<Request>(frame).map_err(|_| RequestError::Invalid)?;
    if matches!(request, Request::AuthorizeScopes { .. })
        && frame
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            != Some(b'{')
    {
        return Err(RequestError::Invalid);
    }
    Ok(request)
}

enum Response {
    Probe(ProbeReceipt),
    Capabilities(CapabilitiesReceipt),
    Enrollment(EnrollmentReceipt),
    ExecutionCapabilities(dissect3d_api::ExecutionEnrollmentCapability),
    Authorization(dissect3d_api::ExecutionAuthorizationReceipt),
    ScopeAuthorization(dissect3d_api::AuthorizeScopesReceipt),
    ResourceCapabilities(ResourceCapabilitiesReceipt),
    ResourceAuthorization(dissect3d_api::ResourceManagementAuthorizationReceipt),
    Error(ErrorResponse),
}

/// What a resource-management host offers through native bootstrap.
#[derive(Serialize)]
struct ResourceCapabilitiesReceipt {
    bootstrap_version: &'static str,
    contract_version: &'static str,
    installation_id: InstallationId,
    instance_id: InstanceId,
    authorization_operations: [&'static str; 1],
    granted_operations: [&'static str; 1],
}

impl Serialize for Response {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Probe(receipt) => receipt.serialize(serializer),
            Self::Capabilities(receipt) => receipt.serialize(serializer),
            Self::Enrollment(receipt) => receipt.serialize(serializer),
            Self::ExecutionCapabilities(receipt) => receipt.serialize(serializer),
            Self::Authorization(receipt) => receipt.serialize(serializer),
            Self::ScopeAuthorization(receipt) => receipt.serialize(serializer),
            Self::ResourceCapabilities(receipt) => receipt.serialize(serializer),
            Self::ResourceAuthorization(receipt) => receipt.serialize(serializer),
            Self::Error(error) => error.serialize(serializer),
        }
    }
}

fn handle_request(
    request: Request,
    store: &Store,
    peer: OwnerIdentity,
    resource_management_enabled: bool,
) -> Response {
    match process_request_with(request, store, peer, resource_management_enabled) {
        Ok(response) => response,
        Err(error) => error_response(error),
    }
}

#[cfg(test)]
fn process_request(
    request: Request,
    store: &Store,
    peer: OwnerIdentity,
) -> Result<Response, RequestError> {
    process_request_with(request, store, peer, false)
}

fn process_request_with(
    request: Request,
    store: &Store,
    peer: OwnerIdentity,
    resource_management_enabled: bool,
) -> Result<Response, RequestError> {
    let identity = store.identity().map_err(RequestError::from)?;
    match request {
        Request::ResourceCapabilities { .. } | Request::AuthorizeResourceManagement { .. }
            if !resource_management_enabled =>
        {
            Err(RequestError::Invalid)
        }
        Request::ResourceCapabilities {
            bootstrap_version,
            installation_id,
            instance_id,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION
                || installation_id != identity.installation_id
                || instance_id != identity.instance_id
            {
                return Err(RequestError::Invalid);
            }
            Ok(Response::ResourceCapabilities(
                ResourceCapabilitiesReceipt {
                    bootstrap_version: BOOTSTRAP_VERSION,
                    contract_version: dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT,
                    installation_id: identity.installation_id,
                    instance_id: identity.instance_id,
                    authorization_operations: ["authorize_resource_management"],
                    granted_operations: [dissect3d_api::RESOURCE_MANAGEMENT_GRANT],
                },
            ))
        }
        Request::AuthorizeResourceManagement {
            bootstrap_version,
            resource_contract,
            installation_id,
            instance_id,
            client_id,
            authorization_id,
            secret_hex,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION
                || resource_contract != dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT
                || installation_id != identity.installation_id
                || instance_id != identity.instance_id
            {
                return Err(RequestError::Invalid);
            }
            let token_digest = secret_hex.digest()?;
            store
                .authorize_resource_management(
                    crate::store::reauthorization::VerifiedAuthorization {
                        owner: peer,
                        installation_id,
                        instance_id,
                        client_id,
                        token_digest,
                        authorization_id,
                    },
                )
                .map(Response::ResourceAuthorization)
                .map_err(Into::into)
        }
        Request::ExecutionCapabilities {
            bootstrap_version,
            instance_id,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION || instance_id != identity.instance_id {
                return Err(RequestError::Invalid);
            }
            Ok(Response::ExecutionCapabilities(
                dissect3d_api::ExecutionEnrollmentCapability {
                    bootstrap_version: BOOTSTRAP_VERSION.into(),
                    contract_version: dissect3d_api::EXECUTION_AUTHORIZATION_CONTRACT.into(),
                    installation_id: identity.installation_id,
                    instance_id: identity.instance_id,
                    enrollment_policies: vec!["execution-v1".into()],
                    authorization_operations: vec![
                        "enroll_execution".into(),
                        "authorize_execution".into(),
                    ],
                },
            ))
        }
        Request::EnrollExecution {
            bootstrap_version,
            execution_contract,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            client_kind,
            secret_hex,
        } => {
            if execution_contract != dissect3d_api::EXECUTION_AUTHORIZATION_CONTRACT {
                return Err(RequestError::Invalid);
            }
            process_enrollment(
                store,
                &identity,
                peer,
                bootstrap_version,
                installation_id,
                instance_id,
                enrollment_id,
                client_id,
                client_kind,
                secret_hex,
                GrantPolicy::ExecutionV1,
            )
        }
        Request::AuthorizeScopes {
            bootstrap_version,
            installation_id,
            instance_id,
            client_id,
            authorization_id,
            secret_hex,
            scopes,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION
                || installation_id != identity.installation_id
                || instance_id != identity.instance_id
                || ScopeBundle::canonical(&scopes).is_none()
            {
                return Err(RequestError::Invalid);
            }
            store
                .authorize_scopes(
                    crate::store::reauthorization::VerifiedAuthorization {
                        owner: peer,
                        installation_id,
                        instance_id,
                        client_id,
                        token_digest: secret_hex.digest()?,
                        authorization_id,
                    },
                    &scopes,
                )
                .map(Response::ScopeAuthorization)
                .map_err(Into::into)
        }
        Request::AuthorizeExecution {
            bootstrap_version,
            execution_contract,
            installation_id,
            instance_id,
            client_id,
            authorization_id,
            secret_hex,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION
                || execution_contract != dissect3d_api::EXECUTION_AUTHORIZATION_CONTRACT
                || installation_id != identity.installation_id
                || instance_id != identity.instance_id
            {
                return Err(RequestError::Invalid);
            }
            let token_digest = secret_hex.digest()?;
            store
                .authorize_execution(crate::store::reauthorization::VerifiedAuthorization {
                    owner: peer,
                    installation_id,
                    instance_id,
                    client_id,
                    token_digest,
                    authorization_id,
                })
                .map(Response::Authorization)
                .map_err(Into::into)
        }
        Request::Probe {
            bootstrap_version,
            instance_id,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION || instance_id != identity.instance_id {
                return Err(RequestError::Invalid);
            }
            Ok(Response::Probe(ProbeReceipt {
                bootstrap_version: BOOTSTRAP_VERSION,
                installation_id: identity.installation_id,
                instance_id: identity.instance_id,
                ready: true,
            }))
        }
        Request::Capabilities {
            bootstrap_version,
            instance_id,
        } => {
            if bootstrap_version != BOOTSTRAP_VERSION || instance_id != identity.instance_id {
                return Err(RequestError::Invalid);
            }
            Ok(Response::Capabilities(CapabilitiesReceipt {
                bootstrap_version: BOOTSTRAP_VERSION,
                installation_id: identity.installation_id,
                instance_id: identity.instance_id,
                enrollment_policies: ["core-v1", "submission-v1"],
            }))
        }
        Request::Enroll {
            bootstrap_version,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            client_kind,
            secret_hex,
        } => process_enrollment(
            store,
            &identity,
            peer,
            bootstrap_version,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            client_kind,
            secret_hex,
            GrantPolicy::CoreV1,
        ),
        Request::EnrollSubmission {
            bootstrap_version,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            client_kind,
            secret_hex,
        } => process_enrollment(
            store,
            &identity,
            peer,
            bootstrap_version,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            client_kind,
            secret_hex,
            GrantPolicy::SubmissionV1,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit enrollment fields avoid an intermediate wrapper struct"
)]
fn process_enrollment(
    store: &Store,
    identity: &crate::StoreIdentity,
    peer: OwnerIdentity,
    bootstrap_version: String,
    installation_id: InstallationId,
    instance_id: InstanceId,
    enrollment_id: EnrollmentId,
    client_id: ClientId,
    client_kind: String,
    secret_hex: SecretHex,
    grant_policy: GrantPolicy,
) -> Result<Response, RequestError> {
    if bootstrap_version != BOOTSTRAP_VERSION
        || installation_id != identity.installation_id
        || instance_id != identity.instance_id
        || client_kind != "cli"
    {
        return Err(RequestError::Invalid);
    }
    let digest = secret_hex.digest()?;
    // This owner came from the channel's OS credential check, never from a
    // client supplied field. Only the distinct native message selects policy.
    let enrollment = match grant_policy {
        GrantPolicy::CoreV1 => VerifiedEnrollment::new(
            peer,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            digest,
        ),
        GrantPolicy::SubmissionV1 => VerifiedEnrollment::new_submission_access(
            peer,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            digest,
        ),
        GrantPolicy::ExecutionV1 => VerifiedEnrollment {
            owner: peer,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            token_digest: digest,
            grant_policy,
        },
    };
    store
        .enroll(enrollment)
        .map(Response::Enrollment)
        .map_err(Into::into)
}

fn error_response(error: RequestError) -> Response {
    Response::Error(ErrorResponse {
        bootstrap_version: BOOTSTRAP_VERSION,
        error: error.code(),
    })
}

#[cfg(test)]
#[path = "bootstrap/resource_tests.rs"]
mod resource_tests;
#[cfg(test)]
#[path = "bootstrap/submission_tests.rs"]
mod submission_tests;

#[cfg(test)]
#[path = "bootstrap/scope_tests.rs"]
mod scope_tests;

#[cfg(test)]
#[path = "bootstrap/owner_read_scope_tests.rs"]
mod owner_read_scope_tests;
