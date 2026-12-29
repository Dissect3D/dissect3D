//! The one access gate shared by every registered HTTP route and fallback.
//!
//! Hyper applies parser limits before this middleware runs. This layer checks
//! Host and Origin, validates the bearer, and asks the metadata actor for one
//! serialized authorization/identity snapshot before any body is decoded.

use super::UploadDeadlineSignal;
use super::{AuthorizedRequest, BODY_TIMEOUT, MAX_BODY_BYTES, ServiceState, engine_info};
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, RANGE, TRANSFER_ENCODING};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderMap, Method, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dissect3d_api::{
    ApiError, ApiErrorBody, AuthRevokeRequest, AuthStatus, ClientId, CorrelationId, ErrorCode,
    TokenDigest, decode_json,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

pub(super) fn router(state: Arc<ServiceState>) -> Router {
    let router = Router::new()
        .route("/v1/info", get(info))
        .route("/v1/auth/status", get(status))
        .route("/v1/auth/revoke", post(revoke))
        .merge(super::operations::routes())
        .merge(super::discovery::routes())
        .merge(super::inputs::routes())
        .merge(super::jobs::routes())
        .merge(super::results::routes())
        .merge(super::storage::routes());
    router
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            limit_response,
        ))
        .with_state(state)
}

async fn limit_response(
    State(state): State<Arc<ServiceState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let commit_capable = commit_capable(request.method(), request.uri().path());
    let method = match *request.method() {
        Method::GET => "get",
        Method::POST => "post",
        _ => "other",
    };
    let route = route_label(request.uri().path());
    let is_artifact_stream =
        *request.method() == Method::GET && artifact_path(request.uri().path());
    let response = next.run(request).await;
    if is_artifact_stream
        && matches!(
            response.status(),
            StatusCode::OK | StatusCode::PARTIAL_CONTENT
        )
    {
        if let Ok(permit) = state.diagnostic_permit.clone().try_acquire_owned() {
            let root = state.diagnostic_root.clone();
            let status = response.status().as_u16();
            let correlation = correlation_id();
            let _diagnostic_write = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::diagnostics::record_http_request(
                    &root,
                    correlation,
                    method,
                    route,
                    status,
                    None,
                );
            });
        }
        return response;
    }
    let limit = state.policy.control_response_bytes;
    let (parts, body) = response.into_parts();
    match to_bytes(body, limit).await {
        Ok(body) => {
            let (correlation, error_code) = if !parts.status.is_success() {
                decode_json::<ApiError>(&body).map_or_else(
                    |_| (correlation_id(), None),
                    |error| {
                        let code = serde_json::to_value(error.error.code)
                            .ok()
                            .and_then(|value| value.as_str().map(str::to_owned));
                        (error.error.correlation_id, code)
                    },
                )
            } else {
                (correlation_id(), None)
            };
            if let Ok(permit) = state.diagnostic_permit.clone().try_acquire_owned() {
                let root = state.diagnostic_root.clone();
                let status = parts.status.as_u16();
                let _diagnostic_write = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    crate::diagnostics::record_http_request(
                        &root,
                        correlation,
                        method,
                        route,
                        status,
                        error_code,
                    );
                });
            }
            Response::from_parts(parts, Body::from(body))
        }
        // Acceptance may already be durable. A broken receipt transport cannot
        // be replaced with a rejection that tells the client no job exists.
        Err(error) if commit_capable => Response::from_parts(
            parts,
            Body::from_stream(futures_util::stream::once(async move {
                Err::<Vec<u8>, _>(error)
            })),
        ),
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::TransferLimit,
            false,
        ),
    }
}

async fn authorize(
    State(state): State<Arc<ServiceState>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if request.version() != Version::HTTP_11 {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    if request.uri().scheme().is_some() || request.uri().authority().is_some() {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    if !exact_single_header(request.headers(), HOST, state.host.as_bytes()) {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::HostDenied, false);
    }
    if request.headers().get_all(ORIGIN).iter().next().is_some() {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::OriginDenied, false);
    }
    let Some((client_id, digest)) = parse_authorization(request.headers()) else {
        return error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false);
    };
    let store = state.store.clone();
    let authorized = match tokio::task::spawn_blocking(move || {
        store.authorize_snapshot(client_id, digest)
    })
    .await
    {
        Ok(Ok((identity, context))) => AuthorizedRequest { identity, context },
        Ok(Err(crate::CoreError::Busy)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true);
        }
        Ok(Err(crate::CoreError::StoreIncompatible)) => {
            return error_response(StatusCode::CONFLICT, ErrorCode::StoreIncompatible, false);
        }
        Ok(Err(crate::CoreError::Unauthorized)) => {
            return error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false);
        }
        Ok(Err(_)) | Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::PersistenceUnavailable,
                true,
            );
        }
    };
    let holds = |grant: &str| {
        authorized
            .context
            .granted_operations()
            .iter()
            .any(|item| item == grant)
    };
    if let Some(grant) = required_grant(request.method(), request.uri().path())
        && !holds(grant)
    {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::Forbidden, false);
    }
    // Reject callers with neither grant before reading the body. The
    // operations route checks the specific grant once it knows the kind.
    if request.method() == Method::POST
        && request.uri().path() == "/v1/operations"
        && !holds("engine.shutdown")
        && !holds(dissect3d_api::RESOURCE_MANAGEMENT_GRANT)
        && !holds(dissect3d_api::RESULTS_DELETE_GRANT)
        && !holds(dissect3d_api::INPUTS_DELETE_GRANT)
    {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::Forbidden, false);
    }
    // A retired, explicitly scoped request must not become an ordinary mutation.
    if request.headers().contains_key("dissect3d-job-grant") {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    request.extensions_mut().insert(authorized);
    let is_upload = request.method() == Method::POST && request.uri().path() == "/v1/inputs";
    let request_timeout = if is_upload {
        // Capture owns its single 600-second deadline, including finalization.
        // Failure cleanup may use two seconds of slack; receipt-producing work
        // never gets a second finalization budget.
        crate::inputs::policy::UPLOAD_REQUEST_TIMEOUT
    } else {
        Duration::from_millis(u64::from(state.policy.request_timeout_ms))
    };
    if is_upload && let Some(signal) = request.extensions().get::<UploadDeadlineSignal>() {
        signal.signal();
    }
    // A commit-capable mutation outlives a disconnected caller. Its outer
    // connection deadline closes the transport; never fabricate a rejection
    // while the engine-owned blocking handoff can still commit.
    if commit_capable(request.method(), request.uri().path()) {
        return serve_authorized(request, next).await;
    }
    match tokio::time::timeout(request_timeout, serve_authorized(request, next)).await {
        Ok(response) => response,
        Err(_) => error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true),
    }
}

async fn serve_authorized(request: Request<Body>, next: Next) -> Response {
    #[cfg(feature = "test-support")]
    let receipt_gate = {
        let gates = request
            .extensions()
            .get::<Arc<crate::execution::polling_receipt_fixture::ReceiptGate>>()
            .cloned();
        if let Some(gate) = &gates
            && *request.method() != Method::GET
            && !gate
                .clone()
                .trace_mutation(request.method().as_str(), request.uri().path())
                .await
        {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::PersistenceUnavailable,
                false,
            );
        }
        // Hold only the committed submission's reply until released.
        gates.filter(|_| request.method() == Method::POST && request.uri().path() == "/v1/jobs")
    };
    let response = serve_fixture_or_route(request, next).await;
    #[cfg(feature = "test-support")]
    if let Some(gate) = receipt_gate
        && response.status().is_success()
    {
        gate.wait().await;
    }
    response
}

async fn serve_fixture_or_route(request: Request<Body>, next: Next) -> Response {
    #[cfg(feature = "test-support")]
    if let Some(fixture) = request
        .extensions()
        .get::<Arc<super::polling_fixture::PollingFixture>>()
        .cloned()
    {
        return fixture.serve(request, next).await;
    }
    #[cfg(feature = "test-support")]
    if let Some(fixture) = request
        .extensions()
        .get::<Arc<super::polling_conflict_fixture::PollingConflictFixture>>()
        .cloned()
    {
        return fixture.serve(request, next).await;
    }
    next.run(request).await
}

fn required_grant(method: &Method, path: &str) -> Option<&'static str> {
    match (method, path) {
        (&Method::GET, "/v1/info") => Some("engine.info"),
        (&Method::GET, "/v1/models" | "/v1/runtimes" | "/v1/tasks") => Some("engine.info"),
        (&Method::GET, path)
            if ["/v1/models/", "/v1/runtimes/", "/v1/tasks/"]
                .iter()
                .any(|prefix| {
                    path.strip_prefix(prefix)
                        .is_some_and(|selector| !selector.is_empty() && !selector.contains('/'))
                }) =>
        {
            Some("engine.info")
        }
        (&Method::GET, "/v1/auth/status") => Some("auth.status"),
        (&Method::POST, "/v1/auth/revoke") => Some("auth.revoke_self"),
        (&Method::POST, "/v1/inputs") => Some("inputs.create"),
        (&Method::POST, "/v1/jobs") => Some("jobs.submit"),
        (&Method::POST, "/v1/jobs/recover") => Some(dissect3d_api::OWNER_READ_GRANT),
        (&Method::GET, "/v1/jobs") => Some("jobs.list"),
        (&Method::POST, path) if job_control(path) == Some("cancel") => Some("jobs.cancel"),
        (&Method::POST, path) if job_control(path) == Some("retry") => Some("jobs.retry"),
        (&Method::GET, path) if path.starts_with("/v1/jobs/") => Some("jobs.show"),
        (&Method::GET, "/v1/results") => Some("results.list"),
        (&Method::GET, path) if result_manifest_path(path) => Some("results.show"),
        (&Method::GET, path) if artifact_path(path) => Some("artifacts.read"),
        (&Method::GET, "/v1/storage") => Some("storage.show"),
        (&Method::GET, path)
            if path
                .strip_prefix("/v1/operations/")
                .is_some_and(|id| !id.is_empty() && !id.contains('/')) =>
        {
            Some("operation.show_own")
        }
        _ => None,
    }
}

/// Job submission, cancellation, linked retry and all operation kinds can
/// commit before replying. Wait for their outcome so a timeout cannot falsely
/// report that a committed mutation was rejected.
fn commit_capable(method: &Method, path: &str) -> bool {
    *method == Method::POST
        && (path == "/v1/jobs"
            || path == "/v1/operations"
            || matches!(job_control(path), Some("cancel" | "retry")))
}

/// The bounded diagnostic label of a request path; the method is recorded
/// separately, so `jobs` covers both submission and listing.
pub(super) fn route_label(path: &str) -> &'static str {
    match path {
        "/v1/info" => "info",
        "/v1/auth/status" => "auth_status",
        "/v1/auth/revoke" => "auth_revoke",
        "/v1/operations" => "operation_create",
        path if path.starts_with("/v1/operations/") => "operation_read",
        "/v1/inputs" => "input_create",
        "/v1/models" => "models_list",
        path if path.starts_with("/v1/models/") => "models_show",
        "/v1/runtimes" => "runtimes_list",
        path if path.starts_with("/v1/runtimes/") => "runtimes_show",
        "/v1/tasks" => "tasks_list",
        path if path.starts_with("/v1/tasks/") => "tasks_show",
        "/v1/jobs" => "jobs",
        "/v1/results" => "results_list",
        "/v1/storage" => "storage_show",
        path if result_manifest_path(path) => "result_manifest",
        path if artifact_path(path) => "artifact_read",
        path => match job_control(path) {
            Some("cancel") => "job_cancel",
            Some("retry") => "job_retry",
            Some(_) => "other",
            None if path
                .strip_prefix("/v1/jobs/")
                .is_some_and(|id| !id.is_empty() && !id.contains('/')) =>
            {
                "job_show"
            }
            None => "other",
        },
    }
}

/// `cancel` or `retry` for `/v1/jobs/{one segment}/{action}`.
fn job_control(path: &str) -> Option<&str> {
    let (id, action) = path.strip_prefix("/v1/jobs/")?.split_once('/')?;
    (!id.is_empty() && !action.contains('/')).then_some(action)
}

fn result_manifest_path(path: &str) -> bool {
    path.strip_prefix("/v1/results/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(id, suffix)| !id.is_empty() && suffix == "manifest")
}

fn artifact_path(path: &str) -> bool {
    path.strip_prefix("/v1/artifacts/")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

pub(super) fn has_unsupported_read_headers(headers: &HeaderMap) -> bool {
    headers.contains_key(RANGE) || has_unsupported_read_encoding(headers)
}

pub(super) fn has_unsupported_read_encoding(headers: &HeaderMap) -> bool {
    if headers.contains_key(TRANSFER_ENCODING) || headers.contains_key(CONTENT_ENCODING) {
        return true;
    }
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(text) = value.to_str() else {
            return true;
        };
        if !text.trim().eq_ignore_ascii_case("identity") {
            return true;
        }
    }
    false
}

pub(super) fn exact_single_header(
    headers: &HeaderMap,
    name: axum::http::HeaderName,
    expected: &[u8],
) -> bool {
    let values = headers.get_all(name);
    values.iter().count() == 1
        && values
            .iter()
            .next()
            .is_some_and(|value| value.as_bytes() == expected)
}

fn parse_authorization(headers: &HeaderMap) -> Option<(ClientId, TokenDigest)> {
    let values = headers.get_all(AUTHORIZATION);
    if values.iter().count() != 1 {
        return None;
    }
    let value = values.iter().next()?.to_str().ok()?;
    let bearer = value.strip_prefix("Bearer ")?;
    let (client, secret) = bearer.split_once('.')?;
    let client_id = ClientId::parse(client.to_owned()).ok()?;
    if secret.len() != 64
        || !secret
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut secret_bytes = [0_u8; 32];
    for (index, pair) in secret.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        secret_bytes[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    let digest = Sha256::digest(secret_bytes);
    secret_bytes.fill(0);
    let mut digest_bytes = [0_u8; 32];
    digest_bytes.copy_from_slice(&digest);
    Some((client_id, TokenDigest::new(digest_bytes)))
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => unreachable!("bearer alphabet was validated before conversion"),
    }
}

/// `/v1/info` of an execution host: the core record plus `job_execution`,
/// which older core clients ignore.
#[derive(serde::Serialize)]
struct ExecutionInfo {
    #[serde(flatten)]
    core: dissect3d_api::EngineInfo,
    job_execution: dissect3d_api::ExecutionCapability,
}

async fn info(
    Extension(authorized): Extension<AuthorizedRequest>,
    State(state): State<Arc<ServiceState>>,
) -> Response {
    #[cfg(test)]
    state.test_hooks.info().await;
    let mut info = engine_info(
        authorized.identity,
        authorized.context,
        &state.policy,
        state.store.is_stopping(),
    )
    .await;
    let capability = crate::submission::service::capability();
    info.supported_operations.extend(
        [
            "jobs.submit",
            "jobs.list",
            "jobs.show",
            "results.list",
            "results.show",
            "artifacts.read",
            "storage.show",
            dissect3d_api::RESULTS_DELETE_GRANT,
            dissect3d_api::INPUTS_DELETE_GRANT,
        ]
        .into_iter()
        .map(str::to_owned),
    );
    info.submission = Some(capability);
    info.result_publication = Some(crate::publication::capability());
    info.adapter_platform = Some(dissect3d_api::AdapterPlatformCapability::current());
    info.preparation = Some(state.preparation.capability());
    info.storage_lifecycle = Some(dissect3d_api::StorageLifecycleCapability {
        contract_version: dissect3d_api::STORAGE_LIFECYCLE_CONTRACT.to_owned(),
        supported_kinds: vec![
            dissect3d_api::RESULTS_DELETE_KIND.to_owned(),
            dissect3d_api::STORAGE_INPUTS_DELETE_KIND.to_owned(),
        ],
    });
    info.supported_operations.extend(
        crate::preparation::SUPPORTED_KINDS
            .iter()
            .map(|kind| kind.as_str().to_owned()),
    );
    // Engine-tracked device memory comes from the controller's workers.
    info.resources = state.resources.observed_snapshot(|| {
        state
            .execution
            .as_ref()
            .map(|execution| execution.loaded().tracked_by_device())
            .unwrap_or_default()
    });
    if info.resources.is_none() {
        info.resource_probe_status = Some(dissect3d_api::ResourceProbeStatus::Pending);
    }
    let store = state.store.clone();
    let has_active_jobs = match tokio::task::spawn_blocking(move || store.has_active_jobs()).await {
        Ok(Ok(active)) => active,
        Ok(Err(_)) | Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::StoreUnavailable,
                true,
            );
        }
    };
    info.has_active_jobs = Some(has_active_jobs);
    info.update_status = Some(state.release_check.status());
    if let Some(execution) = state.execution.as_ref() {
        // Submission-only clients refuse an engine that dispatches jobs.
        if let Some(submission) = info.submission.as_mut() {
            submission.dispatch_enabled = true;
        }
        info.supported_operations
            .extend(["jobs.cancel", "jobs.retry"].map(str::to_owned));
        if state.unload.is_some() {
            info.supported_operations
                .push(dissect3d_api::RESOURCE_MANAGEMENT_GRANT.to_owned());
            info.resource_management = Some(state.resources.capability());
        }
        return Json(ExecutionInfo {
            core: info,
            job_execution: crate::execution::control::capability(execution.worker_load_ceiling),
        })
        .into_response();
    }
    Json(info).into_response()
}

async fn status(Extension(authorized): Extension<AuthorizedRequest>) -> Json<AuthStatus> {
    let granted_operations = authorized.context.granted_operations().to_vec();
    Json(AuthStatus {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        installation_id: authorized.identity.installation_id,
        instance_id: authorized.identity.instance_id,
        client_id: authorized.context.client_id().clone(),
        active: true,
        granted_operations,
    })
}

async fn revoke(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    request: Request<Body>,
) -> Response {
    if !exact_single_header(request.headers(), CONTENT_TYPE, b"application/json") {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::InvalidRequest,
            false,
        );
    }
    let body =
        match tokio::time::timeout(BODY_TIMEOUT, to_bytes(request.into_body(), MAX_BODY_BYTES))
            .await
        {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => {
                return error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ErrorCode::TransferLimit,
                    false,
                );
            }
            Err(_) => {
                return error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    ErrorCode::InvalidRequest,
                    true,
                );
            }
        };
    let body: AuthRevokeRequest = match decode_json(&body) {
        Ok(body) => body,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    if body.api_version != dissect3d_api::API_VERSION {
        return error_response(StatusCode::CONFLICT, ErrorCode::IncompatibleContract, false);
    }
    if !body.required_features.is_empty() {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::RequiredFeatureUnsupported,
            false,
        );
    }
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.revoke_self(authorized.context)).await {
        Ok(Ok(receipt)) => Json(receipt).into_response(),
        Ok(Err(crate::CoreError::Unauthorized)) => {
            error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
        }
        Ok(Err(crate::CoreError::Busy)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true)
        }
        Ok(Err(_)) | Err(_) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::PersistenceUnavailable,
            true,
        ),
    }
}

async fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false)
}

async fn method_not_allowed() -> Response {
    error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        ErrorCode::InvalidRequest,
        false,
    )
}

pub(super) fn error_response(status: StatusCode, code: ErrorCode, retryable: bool) -> Response {
    let correlation_id = correlation_id();
    let error = ApiError {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        error: ApiErrorBody {
            code,
            message: error_message(code).to_owned(),
            correlation_id,
            retryable,
            details: None,
        },
        operation_id: None,
    };
    (status, Json(error)).into_response()
}

pub(super) fn capacity_response(limit: &'static str) -> Response {
    let mut response = ApiError {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        error: ApiErrorBody {
            code: ErrorCode::CapacityExceeded,
            message: error_message(ErrorCode::CapacityExceeded).to_owned(),
            correlation_id: correlation_id(),
            retryable: true,
            details: Some(serde_json::json!({"limit": limit})),
        },
        operation_id: None,
    };
    // Only fixed policy keys may enter diagnostics/public details.
    if !matches!(
        limit,
        "upload_concurrency_max"
            | "staged_input_records_max"
            | "staging_reserved_bytes_max"
            | "queued_jobs_max"
            | "submission_bindings_max"
            | "captured_input_bytes_max"
            | "job_metadata_bytes_max"
            | "storage_free_reserve_bytes"
    ) {
        response.error.details = None;
    }
    (StatusCode::TOO_MANY_REQUESTS, Json(response)).into_response()
}

pub(super) fn discovery_error_response(
    status: StatusCode,
    code: ErrorCode,
    details: Option<serde_json::Value>,
) -> Response {
    let error = ApiError {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        error: ApiErrorBody {
            code,
            message: error_message(code).to_owned(),
            correlation_id: correlation_id(),
            retryable: false,
            details,
        },
        operation_id: None,
    };
    (status, Json(error)).into_response()
}

fn error_message(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Unauthorized => "Credential is missing, invalid or revoked",
        ErrorCode::Forbidden => "Credential is not authorized for this operation",
        ErrorCode::OriginDenied => "Browser-origin requests are not accepted",
        ErrorCode::HostDenied => "Request Host does not match this engine endpoint",
        ErrorCode::InvalidRequest => "Request is malformed or unsupported",
        ErrorCode::IdempotencyConflict => "Idempotency key conflicts with prior content",
        ErrorCode::StoreIncompatible => "Engine metadata is incompatible",
        ErrorCode::TransferLimit => "Request or response exceeded a configured limit",
        ErrorCode::EngineRecovering => "Engine is recovering",
        ErrorCode::PersistenceUnavailable => "Engine persistence is unavailable",
        ErrorCode::StorageUnavailable => "Engine storage is unavailable",
        ErrorCode::RequiredFeatureUnsupported => "A required feature is unsupported",
        ErrorCode::IncompatibleContract => "API contract version is incompatible",
        ErrorCode::OperationUnavailable => "Operation is unavailable in this engine version",
        ErrorCode::NotFound => "Route was not found",
        ErrorCode::AmbiguousSelection => "Selection is ambiguous",
        ErrorCode::InventoryCursorExpired => "Inventory cursor expired",
        ErrorCode::Busy => "Engine is busy; retry the read later",
        ErrorCode::InputUnavailable => "Input is unavailable",
        ErrorCode::NotPrepared => "Selected support is not prepared",
        ErrorCode::IncompatibleProfile => "Selected runtime profile is incompatible",
        ErrorCode::JobCursorExpired => "Job cursor expired",
        ErrorCode::DataDeleted => "Previously accepted data is unavailable",
        ErrorCode::LengthRequired => "A valid Content-Length is required",
        ErrorCode::PayloadTooLarge => "Request payload exceeded a configured limit",
        ErrorCode::UnsupportedMediaType => "Input media type is unsupported",
        ErrorCode::InvalidInput => "Input content is invalid",
        ErrorCode::UnsupportedParameter => "A requested parameter is unsupported",
        ErrorCode::CapacityExceeded => "Engine submission capacity is exhausted",
        ErrorCode::EngineStopping => "Engine is stopping",
        ErrorCode::StoreUnavailable => "Engine metadata store is unavailable",
        ErrorCode::StorageIntegrityFault => "Stored input integrity could not be verified",
        ErrorCode::ExecutionDeadlineExceeded => "The execution deadline was exceeded",
        ErrorCode::WorkerProtocolError => "The worker protocol failed",
        ErrorCode::WorkerLaunchFailed => "The worker could not be launched",
        ErrorCode::WorkerFailed => "The worker failed",
        ErrorCode::CleanupUnconfirmed => "Worker cleanup is unconfirmed",
        ErrorCode::JobNotTerminal => "The source job is not terminal",
        ErrorCode::RetryPrerequisiteUnavailable => "A retry prerequisite is unavailable",
        ErrorCode::ArtifactUnavailable => "Published artifact is unavailable",
        ErrorCode::OperationCursorExpired => "Operation cursor expired",
        ErrorCode::LicenseAcceptanceRequired => {
            "Review and accept the applicable license before preparation"
        }
        ErrorCode::EvaluationConsentRequired => "Evaluation consent is required",
        ErrorCode::AcquisitionPrerequisiteMissing => "An acquisition prerequisite is missing",
        ErrorCode::AlreadyPrepared => {
            "An active realization already exists. Verify its readiness before preparing again"
        }
        ErrorCode::IntegrityCheckFailed => "Preparation integrity check failed",
        ErrorCode::ActiveExecutionProtected => {
            "Cannot unload model while an active job attempt is executing; cancel the job first."
        }
        ErrorCode::ReferenceProtected => {
            "Target is protected by an active job, cleanup hold, pin, or deletion in progress."
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "The fallback is a fixed literal in the corr_ + 32 lowercase hex grammar that \
              CorrelationId::parse accepts; dissect3d-api exposes no infallible constructor."
)]
pub(super) fn correlation_id() -> CorrelationId {
    let mut random = [0_u8; 16];
    if getrandom::fill(&mut random).is_ok() {
        let mut encoded = String::with_capacity(37);
        encoded.push_str("corr_");
        for byte in random {
            encoded.push(hex_digit(byte >> 4) as char);
            encoded.push(hex_digit(byte & 15) as char);
        }
        if let Ok(value) = CorrelationId::parse(encoded) {
            return value;
        }
    }
    CorrelationId::parse("corr_00000000000000000000000000000000")
        .expect("fixed correlation identifier is valid")
}

fn hex_digit(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        _ => b'a' + value - 10,
    }
}

/// Parse `Dissect3D-Acquisition-Auth` (`{"provider_id","secret"}`, at most
/// 4,096 bytes) directly into redacted memory. A malformed, repeated or
/// oversized header is refused; the value is never logged or persisted.
pub(super) fn extract_acquisition_auth(
    headers: &axum::http::HeaderMap,
) -> Result<Option<crate::preparation::AcquisitionAuth>, ()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        provider_id: String,
        secret: String,
    }
    let mut values = headers
        .get_all(dissect3d_api::ACQUISITION_AUTH_HEADER)
        .iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.len() > 4096 {
        return Err(());
    }
    let wire: Wire = decode_json(value.as_bytes()).map_err(|_| ())?;
    let provider_ok = (1..=64).contains(&wire.provider_id.len())
        && wire
            .provider_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    let secret_ok = !wire.secret.is_empty() && !wire.secret.chars().any(char::is_control);
    if !provider_ok || !secret_ok {
        return Err(());
    }
    Ok(Some(crate::preparation::AcquisitionAuth {
        provider_id: wire.provider_id,
        secret: wire.secret.into(),
    }))
}

#[cfg(test)]
#[path = "access_regressions.rs"]
mod access_regressions;

#[cfg(test)]
#[path = "operations_regressions.rs"]
mod operations_regressions;

#[cfg(test)]
mod response_limit_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Response;

    #[tokio::test]
    async fn control_response_limit_rejects_instead_of_truncating() {
        let response = Response::new(Body::from("four"));
        assert!(to_bytes(response.into_body(), 3).await.is_err());
        let response = Response::new(Body::from("four"));
        assert_eq!(
            to_bytes(response.into_body(), 4).await.expect("body"),
            "four"
        );
    }

    #[tokio::test]
    async fn auth_status_reports_the_authenticated_clients_full_grant_set() {
        let grants = [
            "auth.revoke_self",
            "auth.status",
            "engine.info",
            "engine.shutdown",
            "inputs.create",
            "jobs.list",
            "jobs.show",
            "jobs.submit",
            "operation.show_own",
        ]
        .map(str::to_owned)
        .to_vec();
        let authorized = AuthorizedRequest {
            identity: super::super::StoreIdentity {
                installation_id: dissect3d_api::InstallationId::parse(
                    "ins_0123456789abcdef0123456789abcdef",
                )
                .unwrap(),
                instance_id: dissect3d_api::InstanceId::parse(
                    "eng_0123456789abcdef0123456789abcdef",
                )
                .unwrap(),
            },
            context: crate::AuthContext {
                installation_id: dissect3d_api::InstallationId::parse(
                    "ins_0123456789abcdef0123456789abcdef",
                )
                .unwrap(),
                client_id: ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap(),
                granted_operations: grants.clone(),
            },
        };
        let actual = status(Extension(authorized)).await.0;
        assert_eq!(actual.granted_operations, grants);
    }
}
