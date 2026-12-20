//! Creator-private HTTP routes for committed results, manifests, and streamed
//! artifact bytes.
//!
//! Handlers stay thin: validate request framing/headers, delegate metadata
//! reads to the serialized `Store` actor and file verification to
//! `publication::storage::read_committed` on blocking threads, and map internal
//! failures once to safe public error codes.

use super::{AuthorizedRequest, ServiceState, access};
use crate::CoreError;
use crate::publication::storage::{
    ARTIFACT_STREAM_CHUNK_BYTES, ArtifactFault, VerifiedArtifact, check_result_availability_until,
    open_verified_artifact_until, read_committed_until,
};
use crate::store::results::generated_name;
use axum::body::Body;
use axum::extract::{Extension, Path, Request, State};
use axum::http::StatusCode;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue,
};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use dissect3d_api::{ErrorCode, MANIFEST_BYTES_MAX, ResultsQuery, validate_result_filename};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;

const X_CONTENT_SHA256: HeaderName = HeaderName::from_static("x-content-sha256");

pub(super) fn routes() -> Router<Arc<ServiceState>> {
    Router::new()
        .route("/v1/results", get(list))
        .route("/v1/results/{result_id}/manifest", get(manifest))
        .route("/v1/artifacts/{artifact_id}", get(artifact))
}

/// Admission covers queued and running work, including abandoned requests.
#[derive(Clone)]
struct ReadBudget {
    deadline: Instant,
    permit: Arc<OwnedSemaphorePermit>,
}

impl ReadBudget {
    fn admit(state: &ServiceState, request: &Request<Body>) -> Result<Self, ArtifactFault> {
        let deadline = request
            .extensions()
            .get::<super::RequestDeadline>()
            .map_or_else(
                || {
                    Instant::now()
                        + Duration::from_millis(u64::from(state.policy.request_timeout_ms))
                },
                super::RequestDeadline::for_result_read,
            );
        let permit = state
            .result_read_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ArtifactFault::VerificationUnavailable)?;
        let budget = Self {
            deadline,
            permit: Arc::new(permit),
        };
        budget.check()?;
        Ok(budget)
    }

    fn check(&self) -> Result<(), ArtifactFault> {
        if Instant::now() >= self.deadline {
            Err(ArtifactFault::VerificationUnavailable)
        } else {
            Ok(())
        }
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(Instant) -> T + Send + 'static,
    ) -> Result<T, ArtifactFault> {
        self.check()?;
        let owner = self.clone();
        let task = tokio::task::spawn_blocking(move || {
            owner.check()?;
            let _permit = owner.permit;
            Ok(work(owner.deadline))
        });
        let result = tokio::time::timeout_at(self.deadline.into(), task)
            .await
            .map_err(|_| ArtifactFault::VerificationUnavailable)?
            .map_err(|_| ArtifactFault::VerificationUnavailable)??;
        self.check()?;
        Ok(result)
    }
}

async fn list(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    request: Request<Body>,
) -> Response {
    if access::has_unsupported_read_headers(request.headers()) {
        return access::error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    let query =
        match super::discovery::query_params(request.uri().query(), &["limit", "cursor"], 4096)
            .and_then(|params| super::discovery::page_query(&params))
        {
            Ok(page) => ResultsQuery {
                limit: page.limit,
                cursor: page.cursor,
            },
            Err(_) => {
                return access::error_response(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    false,
                );
            }
        };
    let budget = match ReadBudget::admit(&state, &request) {
        Ok(budget) => budget,
        Err(fault) => return map_artifact_fault(fault),
    };
    let store = state.store.clone();
    let raw = match budget
        .blocking(move |_| store.list_results_raw(authorized.context, query))
        .await
    {
        Ok(Ok(raw)) => raw,
        Ok(Err(problem)) => return super::jobs::error(problem),
        Err(fault) => return map_artifact_fault(fault),
    };
    let root = state.diagnostic_root.clone();
    let page = match budget
        .blocking(move |deadline| {
            let availabilities = raw
                .rows
                .iter()
                .map(|row| {
                    if row.deleted {
                        Ok(dissect3d_api::ResultAvailability::Deleted)
                    } else {
                        check_result_availability_until(&root, row, deadline)
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(raw.pack(&availabilities))
        })
        .await
    {
        Ok(Ok(Ok(page))) => page,
        Ok(Ok(Err(problem))) => return super::jobs::error(problem),
        Ok(Err(fault)) | Err(fault) => return map_artifact_fault(fault),
    };
    Json(page).into_response()
}

async fn manifest(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    Path(result_id): Path<String>,
    request: Request<Body>,
) -> Response {
    if request.uri().query().is_some() || access::has_unsupported_read_headers(request.headers()) {
        return access::error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    if !generated_name(&result_id, "res_") {
        return access::error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false);
    }
    let budget = match ReadBudget::admit(&state, &request) {
        Ok(budget) => budget,
        Err(fault) => return map_artifact_fault(fault),
    };
    let store = state.store.clone();
    let stored = match budget
        .blocking(move |_| store.result_manifest_file(authorized.context, result_id))
        .await
    {
        Ok(Ok(stored)) => stored,
        Ok(Err(error)) => return map_store_error(error),
        Err(fault) => return map_artifact_fault(fault),
    };
    if stored.file.byte_length > MANIFEST_BYTES_MAX as u64 {
        return access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        );
    }
    let root = state.diagnostic_root.clone();
    let file = stored.file.clone();
    let bytes = match budget
        .blocking(move |deadline| read_committed_until(&root, &file, deadline))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(fault)) | Err(fault) => return map_artifact_fault(fault),
    };
    let digest = hex_sha256(&stored.file.sha256);
    let Ok(length_header) = HeaderValue::from_str(&bytes.len().to_string()) else {
        return access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        );
    };
    let Ok(digest_header) = HeaderValue::from_str(&digest) else {
        return access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        );
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CONTENT_LENGTH, length_header);
    headers.insert(X_CONTENT_SHA256, digest_header);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn artifact(
    State(state): State<Arc<ServiceState>>,
    Extension(authorized): Extension<AuthorizedRequest>,
    Path(artifact_id): Path<String>,
    request: Request<Body>,
) -> Response {
    if request.uri().query().is_some() || access::has_unsupported_read_headers(request.headers()) {
        return access::error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, false);
    }
    if !generated_name(&artifact_id, "art_") {
        return access::error_response(StatusCode::NOT_FOUND, ErrorCode::NotFound, false);
    }
    let budget = match ReadBudget::admit(&state, &request) {
        Ok(budget) => budget,
        Err(fault) => return map_artifact_fault(fault),
    };
    let store = state.store.clone();
    let auth_for_lookup = authorized.context.clone();
    let stored = match budget
        .blocking(move |_| store.result_artifact_file(auth_for_lookup, artifact_id))
        .await
    {
        Ok(Ok(stored)) => stored,
        Ok(Err(error)) => return map_store_error(error),
        Err(fault) => return map_artifact_fault(fault),
    };
    if validate_result_filename(&stored.filename).is_err() || !safe_media_type(&stored.media_type) {
        return access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        );
    }
    // Verify committed length and SHA-256 before sending headers so missing or
    // corrupted bytes return 410/503 cleanly. Serve verified buffers or
    // compare each streaming chunk with a witness from that same pass.
    let root = state.diagnostic_root.clone();
    let verified = stored.clone();
    let content = match budget
        .blocking(move |deadline| open_verified_artifact_until(&root, &verified, deadline))
        .await
    {
        Ok(Ok(content)) => content,
        Ok(Err(fault)) | Err(fault) => return map_artifact_fault(fault),
    };
    let digest = hex_sha256(&stored.file.sha256);
    let disposition = format!("attachment; filename=\"{}\"", stored.filename);
    let (Ok(content_type), Ok(content_length), Ok(digest_header), Ok(disposition_header)) = (
        HeaderValue::from_str(&stored.media_type),
        HeaderValue::from_str(&stored.file.byte_length.to_string()),
        HeaderValue::from_str(&digest),
        HeaderValue::from_str(&disposition),
    ) else {
        return access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        );
    };
    // Backpressure-aware 64 KiB stream with no producer queue. Active delivery re-checks
    // credential revocation between chunks so revoked clients stop at bounded
    // boundaries.
    let body = match content {
        VerifiedArtifact::Buffered(bytes) => Body::from_stream(artifact_body_stream(
            io::Cursor::new(bytes),
            stored.file.byte_length,
            None,
            state.store.clone(),
            authorized.context,
            budget,
        )),
        VerifiedArtifact::Chunked {
            reader,
            chunk_digests,
        } => Body::from_stream(artifact_body_stream(
            reader,
            stored.file.byte_length,
            Some(chunk_digests),
            state.store.clone(),
            authorized.context,
            budget,
        )),
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, content_type);
    headers.insert(CONTENT_LENGTH, content_length);
    headers.insert(X_CONTENT_SHA256, digest_header);
    headers.insert(CONTENT_DISPOSITION, disposition_header);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn artifact_body_stream(
    reader: impl Read + Send + 'static,
    length: u64,
    chunk_digests: Option<Vec<[u8; 32]>>,
    store: Arc<crate::Store>,
    auth: crate::AuthContext,
    budget: ReadBudget,
) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> {
    let stream_state = StreamState {
        reader,
        remaining: length,
        chunk_digests: chunk_digests.map(Vec::into_iter),
        sent: false,
        store,
        auth,
    };
    futures_util::stream::unfold(Some((stream_state, budget)), |state| async move {
        let (mut state, budget) = state?;
        if state.remaining == 0 {
            return None;
        }
        let read = budget
            .blocking(move |deadline| {
                let chunk = state.read_verified_chunk(deadline)?;
                Ok((chunk, state))
            })
            .await;
        Some(match read {
            Ok(Ok((chunk, state))) => (Ok(chunk), Some((state, budget))),
            Ok(Err(error)) => (Err(error), None),
            Err(_) => (
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "result verification unavailable",
                )),
                None,
            ),
        })
    })
}

struct StreamState<R> {
    reader: R,
    remaining: u64,
    chunk_digests: Option<std::vec::IntoIter<[u8; 32]>>,
    sent: bool,
    store: Arc<crate::Store>,
    auth: crate::AuthContext,
}

impl<R: Read> StreamState<R> {
    fn read_verified_chunk(&mut self, deadline: Instant) -> io::Result<axum::body::Bytes> {
        if self.sent
            && self
                .store
                .check_active_grant(self.auth.clone(), "artifacts.read")
                .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "credential revoked",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let len = self.remaining.min(ARTIFACT_STREAM_CHUNK_BYTES as u64) as usize;
        let mut bytes = vec![0; len];
        self.reader.read_exact(&mut bytes)?;
        let remaining = self.remaining - len as u64;
        if let Some(digests) = &mut self.chunk_digests {
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            if digests.next() != Some(digest)
                || (remaining == 0 && (digests.len() != 0 || self.reader.read(&mut [0])? != 0))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "committed artifact changed during delivery",
                ));
            }
        }
        self.remaining = remaining;
        self.sent = true;
        Ok(axum::body::Bytes::from(bytes))
    }
}

fn map_artifact_fault(fault: ArtifactFault) -> Response {
    match fault {
        ArtifactFault::Unavailable => {
            access::error_response(StatusCode::GONE, ErrorCode::ArtifactUnavailable, false)
        }
        ArtifactFault::VerificationUnavailable => access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageUnavailable,
            true,
        ),
        ArtifactFault::Integrity => access::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        ),
    }
}

pub(super) fn map_store_error(error: CoreError) -> Response {
    let (status, code, retryable) = match error {
        CoreError::Unauthorized => (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false),
        CoreError::NotFound => (StatusCode::NOT_FOUND, ErrorCode::NotFound, false),
        CoreError::DataDeleted => (StatusCode::GONE, ErrorCode::DataDeleted, false),
        CoreError::Busy => (StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true),
        CoreError::InvalidStore => (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageIntegrityFault,
            false,
        ),
        CoreError::StoreIncompatible => (StatusCode::CONFLICT, ErrorCode::StoreIncompatible, false),
        CoreError::Platform(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StorageUnavailable,
            true,
        ),
        CoreError::StoreUnavailable | CoreError::Conflict | CoreError::LimitReached => (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::StoreUnavailable,
            true,
        ),
        CoreError::CapacityExceeded(limit) => return access::capacity_response(limit),
    };
    access::error_response(status, code, retryable)
}

fn safe_media_type(value: &str) -> bool {
    let Some((major, minor)) = value.split_once('/') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && !minor.contains('/')
        && major
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
        && minor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
}

fn hex_sha256(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[path = "results_tests.rs"]
mod tests;
