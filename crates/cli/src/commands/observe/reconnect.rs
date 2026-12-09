//! Bounded safe-read reconnect for polling observation (`FEAT-06a`,
//! `CT-CLI-SURFACE §2` `CR-CS-05`).
//!
//! A reconnect attempt re-runs protected discovery and credential binding off
//! the async executor, pins the engine to the initial session's
//! `(installation_id, trust_anchor_sha256, client_id)`, and re-verifies
//! `/v1/info` (`we-0.1` + `jobs.show`). It only reads: it never cancels,
//! submits, or retries a job.

use crate::commands::CommandError;
use crate::commands::execution::{execution_client_error, require_execution_ops};
use crate::config::ConfigFile;
use crate::connection::{AccessCredential, ConnectionError, DiscoveredEngine, Profile};
use dissect3d_api::{
    Client, ClientError, ClientId, ClientLimits, DiscoveryRecord, ErrorCode, ExecutionCapability,
    InstallationId,
};
use std::path::PathBuf;
use std::time::Duration;

/// Consecutive reconnect attempts before observation ends as exhausted.
pub(crate) const MAX_RECONNECT_ATTEMPTS: u32 = 5;
/// Backoff before each attempt (`7.75 s` total, spanning the `5 s` engine
/// shutdown budget).
pub(crate) const RECONNECT_BACKOFF_MS: [u64; 5] = [250, 500, 1_000, 2_000, 4_000];

/// Engine and client identity a reconnect must match exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrustPin {
    pub(crate) installation_id: InstallationId,
    pub(crate) trust_anchor_sha256: [u8; 32],
    pub(crate) client_id: ClientId,
}

impl TrustPin {
    /// Captures the pin from the initially verified engine and credential.
    pub(crate) fn from_initial(
        engine: &DiscoveredEngine,
        credential: &AccessCredential,
    ) -> Result<Self, ConnectionError> {
        Self::from_discovery(&engine.discovery, credential)
    }

    pub(super) fn from_discovery(
        discovery: &DiscoveryRecord,
        credential: &AccessCredential,
    ) -> Result<Self, ConnectionError> {
        let trust_anchor_sha256 = discovery
            .trust_anchor_sha256
            .as_slice()
            .try_into()
            .map_err(|_| ConnectionError::Invalid)?;
        Ok(Self {
            installation_id: discovery.installation_id.clone(),
            trust_anchor_sha256,
            client_id: credential.client_id.clone(),
        })
    }

    /// Verifies `installation_id` and `trust_anchor_sha256` before
    /// `Profile::credential_snapshot`, so an engine swap is `Incompatible`
    /// (exit 5) and never rebinds the saved credential. A changed
    /// `instance_id` (same-installation restart) is accepted.
    pub(crate) fn verify_engine(&self, engine: &DiscoveredEngine) -> Result<(), ReconnectFailure> {
        self.verify_discovery(&engine.discovery)
    }

    pub(super) fn verify_discovery(
        &self,
        discovery: &DiscoveryRecord,
    ) -> Result<(), ReconnectFailure> {
        if discovery.installation_id != self.installation_id
            || discovery.trust_anchor_sha256.as_slice() != self.trust_anchor_sha256.as_slice()
        {
            return Err(ReconnectFailure::Incompatible);
        }
        Ok(())
    }

    /// Verifies `client_id` after `Profile::credential_snapshot` succeeds.
    pub(crate) fn verify_credential(
        &self,
        credential: &AccessCredential,
    ) -> Result<(), ReconnectFailure> {
        if credential.client_id != self.client_id {
            return Err(ReconnectFailure::Incompatible);
        }
        Ok(())
    }
}

/// Inputs for re-discovery. Holds no secret: credentials are re-read and
/// zeroized per attempt by `Profile::credential_snapshot`.
#[derive(Clone)]
pub(crate) struct ReconnectContext {
    pub(crate) data_root: PathBuf,
    pub(crate) config_path: PathBuf,
    pub(crate) config: ConfigFile,
    pub(crate) limits: ClientLimits,
    pub(crate) pin: TrustPin,
}

/// Classification of a failed `GET /v1/jobs/{id}` (or `/v1/info`) read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollErrorClass {
    Retryable,
    NotFound,
    Unauthorized,
    Incompatible,
    ObservationFailed(ClientError),
}

/// Why one reconnect attempt did not produce a verified client.
pub(crate) enum ReconnectFailure {
    Retryable,
    Unauthorized,
    Incompatible,
    ObservationFailed(CommandError),
}

pub(crate) fn classify_poll_error(error: ClientError) -> PollErrorClass {
    match error {
        ClientError::Transport
        | ClientError::Rejected(
            ErrorCode::EngineStopping
            | ErrorCode::EngineRecovering
            | ErrorCode::Busy
            | ErrorCode::StoreUnavailable
            | ErrorCode::StorageUnavailable
            | ErrorCode::PersistenceUnavailable,
        ) => PollErrorClass::Retryable,
        ClientError::Rejected(ErrorCode::Unauthorized | ErrorCode::Forbidden) => {
            PollErrorClass::Unauthorized
        }
        ClientError::Incompatible
        | ClientError::Rejected(
            ErrorCode::IncompatibleContract
            | ErrorCode::IncompatibleProfile
            | ErrorCode::RequiredFeatureUnsupported
            | ErrorCode::OperationUnavailable
            | ErrorCode::StoreIncompatible,
        ) => PollErrorClass::Incompatible,
        ClientError::Rejected(ErrorCode::NotFound) => PollErrorClass::NotFound,
        other => PollErrorClass::ObservationFailed(other),
    }
}

pub(crate) fn classify_connection_error(error: ConnectionError) -> ReconnectFailure {
    match error {
        ConnectionError::Unavailable | ConnectionError::ProfileBusy => ReconnectFailure::Retryable,
        ConnectionError::Unauthorized => ReconnectFailure::Unauthorized,
        ConnectionError::Incompatible | ConnectionError::Invalid => ReconnectFailure::Incompatible,
        other => ReconnectFailure::ObservationFailed(CommandError::connection(other)),
    }
}

/// Delay before reconnect attempt `attempt_index` (0-based), or `None` once
/// the bounded schedule is exhausted.
pub(crate) fn backoff_delay(attempt_index: u32) -> Option<Duration> {
    let index = usize::try_from(attempt_index).ok()?;
    RECONNECT_BACKOFF_MS
        .get(index)
        .copied()
        .map(Duration::from_millis)
}

/// One reconnect attempt.
///
/// Runs `Profile::connection` → [`TrustPin::verify_engine`] →
/// `Profile::credential_snapshot` → [`TrustPin::verify_credential`] →
/// `DiscoveredEngine::client` inside `spawn_blocking`, with the probe timeout
/// clamped to `remaining`, then verifies `/v1/info` (`we-0.1` + `jobs.show`).
/// Never cancels or resubmits.
pub(crate) async fn reconnect_once(
    ctx: &ReconnectContext,
    remaining: Option<Duration>,
) -> Result<(Client, ExecutionCapability), ReconnectFailure> {
    let client = reconnect_client(ctx, remaining).await?;

    let info = client
        .execution_info()
        .await
        .map_err(|error| match classify_poll_error(error) {
            PollErrorClass::Retryable => ReconnectFailure::Retryable,
            PollErrorClass::Unauthorized => ReconnectFailure::Unauthorized,
            PollErrorClass::Incompatible => ReconnectFailure::Incompatible,
            PollErrorClass::NotFound | PollErrorClass::ObservationFailed(_) => {
                ReconnectFailure::ObservationFailed(execution_client_error(error))
            }
        })?;
    let Some(capability) = info.job_execution else {
        return Err(ReconnectFailure::Incompatible);
    };
    require_execution_ops(&capability, &info.core.granted_operations, &["jobs.show"]).map_err(
        |error| {
            if error.exit_code == 4 {
                ReconnectFailure::Unauthorized
            } else {
                ReconnectFailure::Incompatible
            }
        },
    )?;
    Ok((client, capability))
}

/// Re-establish the pinned transport before negotiating a command capability.
pub(crate) async fn reconnect_client(
    ctx: &ReconnectContext,
    remaining: Option<Duration>,
) -> Result<Client, ReconnectFailure> {
    let probe_timeout = remaining.map_or(ctx.limits.connect_timeout, |left| {
        left.min(ctx.limits.connect_timeout)
    });
    if probe_timeout.is_zero() {
        return Err(ReconnectFailure::Retryable);
    }
    let blocking_ctx = ctx.clone();
    // If the caller drops this future (Ctrl+C, Esc, deadline), the blocking
    // task still finishes; runtime shutdown waits for it, bounded by
    // `probe_timeout` (<= `connect_timeout`) because `lock_control` fails
    // fast with `ProfileBusy` instead of waiting. A late credential rebind
    // can only target the pinned installation.
    tokio::task::spawn_blocking(move || discover(&blocking_ctx, probe_timeout))
        .await
        .map_err(|_| ReconnectFailure::ObservationFailed(discovery_task_failed()))?
}

fn discovery_task_failed() -> CommandError {
    CommandError {
        category: "internal_error",
        message: "Engine re-discovery stopped unexpectedly",
        exit_code: 19,
        context: None,
    }
}

/// Blocking discovery and credential binding for one attempt.
fn discover(ctx: &ReconnectContext, probe_timeout: Duration) -> Result<Client, ReconnectFailure> {
    let profile = Profile::open(&ctx.config_path).map_err(classify_connection_error)?;
    let engine = profile
        .connection(&ctx.data_root, probe_timeout, ctx.limits)
        .map_err(classify_connection_error)?;
    ctx.pin.verify_engine(&engine)?;
    let credential = profile
        .credential_snapshot(&ctx.config, &engine)
        .map_err(classify_connection_error)?;
    ctx.pin.verify_credential(&credential)?;
    engine.client(credential).map_err(classify_connection_error)
}

#[cfg(test)]
#[path = "reconnect_tests.rs"]
mod tests;
