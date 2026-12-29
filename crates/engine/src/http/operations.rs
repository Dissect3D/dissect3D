//! Create, list and inspect operations under `/v1/operations`.
//! The create route checks the grant for the requested operation kind.
//! Replacement, repair and removal are unavailable.
use super::access::{
    discovery_error_response, error_response, exact_single_header, extract_acquisition_auth,
};
use super::{AuthorizedRequest, BODY_TIMEOUT, MAX_BODY_BYTES, ServiceState};
use crate::execution::unload::UnloadError;
use crate::preparation::{AcquisitionAuth, DEFERRED_KINDS, SubmitError};
use crate::store::operations::StoredOperation;
use crate::store::preparation::ListError;
use crate::store::storage_delete::StorageDeleteError;
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Path, Request, State};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dissect3d_api::{
    ErrorCode, IdempotencyKey, ModelsUnloadRequest, OperationId, OperationListQuery,
    OperationReceipt, OperationState, OperationTarget, PreparationOperationKind,
    PreparationOperationRequest, ShutdownRequest, decode_json,
};
use std::sync::Arc;

pub(super) fn routes() -> Router<Arc<ServiceState>> {
    Router::new()
        .route("/v1/operations", post(operation_create).get(operation_list))
        .route("/v1/operations/{operation_id}", get(operation))
}

fn holds(authorized: &AuthorizedRequest, grant: &str) -> bool {
    authorized
        .context
        .granted_operations()
        .iter()
        .any(|item| item == grant)
}

async fn storage_delete(
    state: &ServiceState,
    authorized: AuthorizedRequest,
    key: IdempotencyKey,
    kind: &str,
    body: &[u8],
) -> Response {
    let required_grant = match kind {
        dissect3d_api::RESULTS_DELETE_KIND => dissect3d_api::RESULTS_DELETE_GRANT,
        dissect3d_api::STORAGE_INPUTS_DELETE_KIND => dissect3d_api::INPUTS_DELETE_GRANT,
        _ => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    if !holds(&authorized, required_grant) {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::Forbidden, false);
    }
    let request: dissect3d_api::StorageDeleteOperationRequest = match decode_json(body) {
        Ok(request) => request,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    if request.kind != request.target.operation_kind() {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    if request.api_version != dissect3d_api::API_VERSION {
        return error_response(StatusCode::CONFLICT, ErrorCode::IncompatibleContract, false);
    }
    if !request.required_features.is_empty() {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::RequiredFeatureUnsupported,
            false,
        );
    }
    let result = state
        .storage_lifecycle
        .submit_delete(authorized.context, key, request.target)
        .await;
    match result {
        Ok(receipt) => {
            let status = if receipt.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(receipt)).into_response()
        }
        Err(StorageDeleteError::Unauthorized) => {
            error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
        }
        Err(StorageDeleteError::NotFound) => {
            error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false)
        }
        Err(StorageDeleteError::IdempotencyConflict) => {
            error_response(StatusCode::CONFLICT, ErrorCode::IdempotencyConflict, false)
        }
        Err(StorageDeleteError::ReferenceProtected {
            reason,
            blocking_job_count,
            retryable,
        }) => {
            let mut details = serde_json::json!({ "reason": reason });
            if blocking_job_count > 0 {
                details["blocking_job_count"] = serde_json::json!(blocking_job_count);
            }
            if retryable {
                let correlation_id = super::access::correlation_id();
                let body = dissect3d_api::ApiError {
                    api_version: dissect3d_api::API_VERSION.to_owned(),
                    error: dissect3d_api::ApiErrorBody {
                        code: ErrorCode::ReferenceProtected,
                        message: "Target deletion is already in progress.".to_owned(),
                        correlation_id,
                        retryable: true,
                        details: Some(details),
                    },
                    operation_id: None,
                };
                (StatusCode::CONFLICT, Json(body)).into_response()
            } else {
                discovery_error_response(
                    StatusCode::CONFLICT,
                    ErrorCode::ReferenceProtected,
                    Some(details),
                )
            }
        }
        Err(StorageDeleteError::Busy) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true)
        }
        Err(StorageDeleteError::LimitReached) => error_response(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::CapacityExceeded,
            false,
        ),
        Err(StorageDeleteError::InvalidStore) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        ),
        Err(StorageDeleteError::StoreUnavailable) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::PersistenceUnavailable,
            true,
        ),
    }
}

async fn unload(
    state: &ServiceState,
    authorized: AuthorizedRequest,
    key: IdempotencyKey,
    body: &[u8],
) -> Response {
    let Some(service) = state.unload.clone() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::OperationUnavailable,
            false,
        );
    };
    // The per-kind grant is checked after the strict decode.
    let request: ModelsUnloadRequest = match decode_json(body) {
        Ok(request) => request,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    if !holds(&authorized, dissect3d_api::RESOURCE_MANAGEMENT_GRANT) {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::Forbidden, false);
    }
    if request.api_version != dissect3d_api::API_VERSION {
        return error_response(StatusCode::CONFLICT, ErrorCode::IncompatibleContract, false);
    }
    if !request.required_features.is_empty() {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::RequiredFeatureUnsupported,
            false,
        );
    }
    match service
        .request_unload(authorized.context, key, request)
        .await
    {
        Ok(receipt) => {
            let status = if receipt.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(receipt)).into_response()
        }
        Err(UnloadError::NotFound) => {
            error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false)
        }
        Err(UnloadError::ActiveExecutionProtected {
            active_attempt_count,
        }) => discovery_error_response(
            StatusCode::CONFLICT,
            ErrorCode::ActiveExecutionProtected,
            Some(serde_json::json!({ "active_attempt_count": active_attempt_count })),
        ),
        Err(UnloadError::CleanupUnconfirmed) => {
            error_response(StatusCode::CONFLICT, ErrorCode::CleanupUnconfirmed, false)
        }
        Err(UnloadError::IdempotencyConflict) => {
            error_response(StatusCode::CONFLICT, ErrorCode::IdempotencyConflict, false)
        }
        Err(UnloadError::Unauthorized) => {
            error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
        }
        Err(UnloadError::LimitReached) => {
            error_response(StatusCode::TOO_MANY_REQUESTS, ErrorCode::Busy, true)
        }
        Err(UnloadError::Busy) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true)
        }
        Err(UnloadError::Unavailable) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::PersistenceUnavailable,
            true,
        ),
    }
}

fn preparation_kind(kind: &str) -> Option<PreparationOperationKind> {
    crate::preparation::SUPPORTED_KINDS
        .into_iter()
        .find(|candidate| candidate.as_str() == kind)
}

fn submit_error_response(error: SubmitError) -> Response {
    let (status, retryable) = match error {
        SubmitError::Gate(gate) => (gate_status(gate), false),
        SubmitError::Forbidden => (StatusCode::FORBIDDEN, false),
        SubmitError::InvalidRequest => (StatusCode::BAD_REQUEST, false),
        SubmitError::IncompatibleContract
        | SubmitError::IdempotencyConflict
        | SubmitError::LicenseRequired
        | SubmitError::AlreadyPrepared
        | SubmitError::IncompatibleRealization => (StatusCode::CONFLICT, false),
        SubmitError::RequiredFeatureUnsupported
        | SubmitError::AmbiguousSelection
        | SubmitError::InvalidInput => (StatusCode::UNPROCESSABLE_ENTITY, false),
        SubmitError::NotFound => (StatusCode::NOT_FOUND, false),
        SubmitError::Unauthorized => (StatusCode::UNAUTHORIZED, false),
        SubmitError::LimitReached => (StatusCode::TOO_MANY_REQUESTS, true),
        SubmitError::Busy | SubmitError::Unavailable | SubmitError::RealizerUnavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, true)
        }
    };
    error_response(status, error.code(), retryable)
}

async fn preparation(
    state: &ServiceState,
    authorized: AuthorizedRequest,
    key: IdempotencyKey,
    acquisition: Result<Option<AcquisitionAuth>, ()>,
    body: &[u8],
) -> Response {
    let request: PreparationOperationRequest = match decode_json(body) {
        Ok(request) => request,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    let Ok(acquisition) = acquisition else {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    };
    match state
        .preparation
        .submit(authorized.context, key, request, acquisition)
        .await
    {
        Ok(receipt) => {
            let status = if receipt.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(receipt)).into_response()
        }
        Err(error) => submit_error_response(error),
    }
}

fn list_query(raw: Option<&str>) -> Option<OperationListQuery> {
    let params =
        super::discovery::query_params(raw, &["kind", "state", "limit", "cursor"], 4096).ok()?;
    let limit = match params.get("limit") {
        Some(value) => {
            if value.is_empty() || value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(value.parse::<u16>().ok()?)
        }
        None => None,
    };
    let state = match params.get("state").map(String::as_str) {
        None => None,
        Some("queued") => Some(OperationState::Queued),
        Some("running") => Some(OperationState::Running),
        Some("succeeded") => Some(OperationState::Succeeded),
        Some("failed") => Some(OperationState::Failed),
        Some("interrupted") => Some(OperationState::Interrupted),
        Some(_) => return None,
    };
    let kind = params.get("kind").cloned();
    if kind.as_ref().is_some_and(|kind| {
        kind.is_empty()
            || kind.len() > 32
            || !kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_')
    }) {
        return None;
    }
    Some(OperationListQuery {
        kind,
        state,
        limit,
        cursor: params.get("cursor").cloned(),
    })
}

pub(super) async fn operation_list(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    request: Request<Body>,
) -> Response {
    let Some(query) = list_query(request.uri().query()) else {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    };
    match state.preparation.list(authorized.context, query).await {
        Ok(page) => Json(page).into_response(),
        Err(ListError::InvalidQuery) => {
            error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false)
        }
        Err(ListError::CursorExpired) => error_response(
            StatusCode::CONFLICT,
            ErrorCode::OperationCursorExpired,
            false,
        ),
        Err(ListError::Store(crate::CoreError::Unauthorized)) => {
            error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
        }
        Err(ListError::Store(crate::CoreError::Busy)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true)
        }
        Err(ListError::Store(_)) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::PersistenceUnavailable,
            true,
        ),
    }
}

pub(super) async fn operation(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    Path(raw_id): Path<String>,
) -> Response {
    let operation_id = match OperationId::parse(raw_id) {
        Ok(id) => id,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    match state
        .preparation
        .show(authorized.context.clone(), operation_id.clone())
        .await
    {
        Ok(snapshot) => return Json(snapshot).into_response(),
        Err(crate::CoreError::NotFound) => {}
        Err(crate::CoreError::Unauthorized) => {
            return error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false);
        }
        Err(crate::CoreError::Busy) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true);
        }
        Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::PersistenceUnavailable,
                true,
            );
        }
    }
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || {
        store.show_maintenance_operation(&authorized.context, operation_id)
    })
    .await
    {
        Ok(Ok(StoredOperation::Shutdown(snapshot))) => Json(snapshot).into_response(),
        Ok(Ok(StoredOperation::Unload(snapshot))) => Json(snapshot).into_response(),
        Ok(Ok(StoredOperation::StorageDelete(snapshot))) => Json(snapshot).into_response(),
        Ok(Err(crate::CoreError::Unauthorized)) => {
            error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
        }
        Ok(Err(crate::CoreError::NotFound)) => {
            error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false)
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

pub(super) async fn operation_create(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    request: Request<Body>,
) -> Response {
    let keys = request.headers().get_all("Idempotency-Key");
    if keys.iter().count() != 1 {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    let Some(key) = keys
        .iter()
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| IdempotencyKey::parse(value.to_owned()).ok())
    else {
        return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    };
    if !exact_single_header(request.headers(), CONTENT_TYPE, b"application/json") {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::InvalidRequest,
            false,
        );
    }
    // Parsed straight into redacted memory; used only by preparation kinds.
    let acquisition = extract_acquisition_auth(request.headers());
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
    let kind = match decode_json::<serde_json::Value>(&body) {
        Ok(value) => value
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        Err(_) => return error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false),
    };
    if kind.as_deref() == Some(dissect3d_api::MODELS_UNLOAD_KIND) {
        return unload(&state, authorized, key, &body).await;
    }
    if let Some(delete_kind) = kind.as_deref().filter(|k| {
        matches!(
            *k,
            dissect3d_api::RESULTS_DELETE_KIND | dissect3d_api::STORAGE_INPUTS_DELETE_KIND
        )
    }) {
        return storage_delete(&state, authorized, key, delete_kind, &body).await;
    }
    if let Some(kind) = kind.as_deref() {
        if preparation_kind(kind).is_some() {
            return preparation(&state, authorized, key, acquisition, &body).await;
        }
        if DEFERRED_KINDS.contains(&kind) {
            // Replacement, repair and removal are reserved lifecycle kinds.
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::OperationUnavailable,
                false,
            );
        }
    }
    drop(acquisition);
    if !holds(&authorized, "engine.shutdown") {
        return error_response(StatusCode::FORBIDDEN, ErrorCode::Forbidden, false);
    }
    let body: ShutdownRequest = match decode_json(&body) {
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
    if body.kind != "engine.shutdown" || body.target.kind != "engine" {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::OperationUnavailable,
            false,
        );
    }
    let store = state.store.clone();
    let receipt = match tokio::task::spawn_blocking(move || {
        store.request_shutdown(authorized.context, body.target.instance_id, key)
    })
    .await
    {
        Ok(Ok(receipt)) => receipt,
        Ok(Err(crate::CoreError::Unauthorized)) => {
            return error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false);
        }
        Ok(Err(crate::CoreError::Conflict)) => {
            return error_response(StatusCode::CONFLICT, ErrorCode::IdempotencyConflict, false);
        }
        Ok(Err(crate::CoreError::LimitReached)) => {
            return error_response(StatusCode::TOO_MANY_REQUESTS, ErrorCode::Busy, true);
        }
        Ok(Err(crate::CoreError::Busy)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true);
        }
        Ok(Err(_)) | Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::PersistenceUnavailable,
                true,
            );
        }
    };
    let status = if receipt.replayed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        Json(OperationReceipt {
            api_version: receipt.api_version,
            accepted: true,
            operation_id: receipt.operation_id,
            target: OperationTarget {
                kind: "engine".to_owned(),
                instance_id: receipt.instance_id,
            },
            state: receipt.state,
            replayed: receipt.replayed,
        }),
    )
        .into_response()
}

/// Admission refusals map invalid declarations to `422`, missing grants to
/// `403`, and all other tiers to `409`.
pub(super) const fn gate_status(gate: crate::preparation::gate::GateError) -> StatusCode {
    use crate::preparation::gate::GateError;
    match gate {
        GateError::InvalidDeclaration => StatusCode::UNPROCESSABLE_ENTITY,
        GateError::Forbidden => StatusCode::FORBIDDEN,
        GateError::IncompatibleProfile
        | GateError::AcquisitionPrerequisiteMissing
        | GateError::EvaluationConsentRequired => StatusCode::CONFLICT,
    }
}
