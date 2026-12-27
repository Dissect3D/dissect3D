//! Verified acquisition of declared assets.
//!
//! One engine task fetches each digest. Callers share its result and may
//! leave without cancelling it. Engine shutdown can cancel a fetch. The
//! platform stages the streamed bytes and publishes the blob only after its
//! declared length and SHA-256 match. Redirects are followed here, never by the HTTP client,
//! so the acquisition credential is attached only to requests whose origin
//! equals the declared source's origin and never survives a cross-origin or
//! downgrading redirect. Errors carry no URL, header, path or secret.

use crate::{CoreError, Store, domain::preparation::PreparedBlobRecord};
use dissect3d_api::{ContentDigest, RedactedString};
use dissect3d_platform::preparation_files::{BlobError, VerifiedBlobFile};
use dissect3d_platform::{DeploymentDir, OwnedRoot};
use futures_util::future::{BoxFuture, Shared};
use futures_util::{FutureExt, Stream, StreamExt};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use url::Url;

mod local;

/// Fixed acquisition bounds.
#[derive(Clone, Debug)]
pub(crate) struct AcquisitionConfig {
    /// Longest wait for response headers or the next body chunk.
    pub(crate) stall_timeout: Duration,
    pub(crate) max_redirects: usize,
    /// Plain `http` to a loopback host, for loopback fixtures only.
    pub(crate) allow_loopback_http: bool,
}

impl Default for AcquisitionConfig {
    fn default() -> Self {
        Self {
            stall_timeout: Duration::from_secs(30),
            max_redirects: 5,
            allow_loopback_http: false,
        }
    }
}

/// One declared blob: where to fetch it and what it must hash to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlobFetchSpec {
    pub(crate) url: Url,
    pub(crate) sha256: String,
    pub(crate) byte_length: u64,
}

/// An acquisition credential bound to the one origin it may be sent to.
pub(crate) struct OriginCredential {
    origin: url::Origin,
    secret: RedactedString,
}

impl std::fmt::Debug for OriginCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OriginCredential")
            .field("origin", &self.origin.ascii_serialization())
            .field("secret", &self.secret)
            .finish()
    }
}

impl OriginCredential {
    /// Bind a request credential to a declared source. `None` when the
    /// credential names another provider than the declaration.
    pub(crate) fn for_declared_source(
        auth: &super::AcquisitionAuth,
        declared_provider: &str,
        source: &Url,
    ) -> Option<Arc<Self>> {
        (auth.provider_id == declared_provider).then(|| {
            Arc::new(Self {
                origin: source.origin(),
                secret: auth.secret.clone(),
            })
        })
    }

    fn applies_to(&self, url: &Url) -> bool {
        self.origin.is_tuple() && url.origin() == self.origin
    }
}

/// An immutable commit resolved once from a development `mutable_ref`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedRevision(String);

impl ResolvedRevision {
    pub(crate) fn from_pin(pin: &str) -> Result<Self, AcquisitionError> {
        if !matches!(pin.len(), 40 | 64)
            || !pin
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(AcquisitionError::InvalidSource);
        }
        Ok(Self(pin.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquisitionError {
    /// The source, digest, length, path or redirect is not acceptable.
    InvalidSource,
    Unauthorized,
    NotFound,
    /// Transient network or upstream failure after every attempt.
    Network,
    /// No headers or body bytes within the stall timeout, every attempt.
    Stalled,
    DigestMismatch,
    LengthMismatch,
    InsufficientSpace,
    Storage,
    Busy,
    /// Engine shutdown stopped the fetch; its partial file was removed.
    Cancelled,
}

impl AcquisitionError {
    fn retryable(self) -> bool {
        matches!(self, Self::Network | Self::Stalled)
    }
}

impl From<BlobError> for AcquisitionError {
    fn from(error: BlobError) -> Self {
        match error {
            BlobError::InvalidSpec => Self::InvalidSource,
            BlobError::InsufficientSpace => Self::InsufficientSpace,
            BlobError::LengthMismatch => Self::LengthMismatch,
            BlobError::DigestMismatch => Self::DigestMismatch,
            BlobError::PartialExists | BlobError::Storage(_) => Self::Storage,
        }
    }
}

/// A response body as a stream of chunks.
pub(crate) type ChunkStream =
    Pin<Box<dyn Stream<Item = Result<Vec<u8>, TransportError>> + Send + 'static>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportError {
    Status(u16),
    Network,
    /// Too many redirects, a redirect without a usable location, or one
    /// leaving HTTPS.
    Redirect,
}

impl From<TransportError> for AcquisitionError {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Status(401 | 403) => Self::Unauthorized,
            TransportError::Status(404 | 410) => Self::NotFound,
            TransportError::Status(408 | 429 | 500..=599) | TransportError::Network => {
                Self::Network
            }
            TransportError::Status(_) => Self::InvalidSource,
            TransportError::Redirect => Self::InvalidSource,
        }
    }
}

/// The HTTP seam: production uses [`HttpTransport`]; tests script bodies.
pub(crate) trait Transport: Send + Sync + 'static {
    fn get(
        &self,
        url: Url,
        credential: Option<Arc<OriginCredential>>,
    ) -> BoxFuture<'static, Result<ChunkStream, TransportError>>;
}

/// `reqwest` with automatic redirects disabled; redirects are followed by
/// [`HttpTransport::get`] so the credential's origin rule applies per hop.
pub(crate) struct HttpTransport {
    client: reqwest::Client,
    max_redirects: usize,
    allow_loopback_http: bool,
}

impl HttpTransport {
    pub(crate) fn new(config: &AcquisitionConfig) -> Result<Self, AcquisitionError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .map_err(|_| AcquisitionError::Network)?;
        Ok(Self {
            client,
            max_redirects: config.max_redirects,
            allow_loopback_http: config.allow_loopback_http,
        })
    }
}

fn acceptable_scheme(url: &Url, allow_loopback_http: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" if allow_loopback_http => match url.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            Some(url::Host::Domain(name)) => name == "localhost",
            None => false,
        },
        _ => false,
    }
}

impl Transport for HttpTransport {
    fn get(
        &self,
        url: Url,
        credential: Option<Arc<OriginCredential>>,
    ) -> BoxFuture<'static, Result<ChunkStream, TransportError>> {
        let client = self.client.clone();
        let max_redirects = self.max_redirects;
        let allow_loopback_http = self.allow_loopback_http;
        async move {
            let mut current = url;
            let mut credential = credential.filter(|c| c.applies_to(&current));
            for _ in 0..=max_redirects {
                if !acceptable_scheme(&current, allow_loopback_http) {
                    return Err(TransportError::Redirect);
                }
                let mut request = client.get(current.clone());
                if let Some(credential) = &credential {
                    request = request.bearer_auth(credential.secret.expose_secret());
                }
                let response = request.send().await.map_err(|_| TransportError::Network)?;
                let status = response.status();
                if status.is_redirection() {
                    let next = response
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|location| current.join(location).ok())
                        .ok_or(TransportError::Redirect)?;
                    if current.scheme() == "https" && next.scheme() != "https" {
                        return Err(TransportError::Redirect);
                    }
                    if next.origin() != current.origin() {
                        credential = None;
                    }
                    current = next;
                    continue;
                }
                if !status.is_success() {
                    return Err(TransportError::Status(status.as_u16()));
                }
                let stream: ChunkStream = Box::pin(response.bytes_stream().map(|chunk| {
                    chunk
                        .map(|bytes| bytes.to_vec())
                        .map_err(|_| TransportError::Network)
                }));
                return Ok(stream);
            }
            Err(TransportError::Redirect)
        }
        .boxed()
    }
}

const MAX_INFLIGHT_BLOBS: usize = 64;

type SharedFetch = Shared<BoxFuture<'static, Result<VerifiedBlobFile, AcquisitionError>>>;

#[derive(Clone)]
pub(crate) enum AcquisitionSource {
    Online(Arc<dyn Transport>),
    Local(Arc<DeploymentDir>),
}

/// Digest-deduplicated, shutdown-aware blob acquisition into one data root.
pub(crate) struct AcquisitionEngine {
    root: Arc<OwnedRoot>,
    store: Arc<Store>,
    source: AcquisitionSource,
    config: AcquisitionConfig,
    inflight: Arc<Mutex<HashMap<String, SharedFetch>>>,
    shutdown: watch::Receiver<bool>,
}

impl AcquisitionEngine {
    #[cfg(test)]
    pub(crate) fn new(
        root: Arc<OwnedRoot>,
        store: Arc<Store>,
        transport: Arc<dyn Transport>,
        config: AcquisitionConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self::with_source(
            root,
            store,
            AcquisitionSource::Online(transport),
            config,
            shutdown,
        )
    }

    pub(crate) fn with_source(
        root: Arc<OwnedRoot>,
        store: Arc<Store>,
        source: AcquisitionSource,
        config: AcquisitionConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            root,
            store,
            source,
            config,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            shutdown,
        }
    }

    pub(crate) fn is_local(&self) -> bool {
        matches!(self.source, AcquisitionSource::Local(_))
    }

    /// Fetch and verify one blob, or reuse it when already published. A
    /// second caller for the same digest joins the running fetch. Dropping
    /// a caller never cancels the fetch; engine shutdown does.
    pub(crate) async fn acquire_blob_dedup(
        &self,
        spec: BlobFetchSpec,
        credential: Option<Arc<OriginCredential>>,
    ) -> Result<VerifiedBlobFile, AcquisitionError> {
        if spec.byte_length == 0
            || spec.sha256.len() != 64
            || !spec
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !acceptable_scheme(&spec.url, self.config.allow_loopback_http)
        {
            return Err(AcquisitionError::InvalidSource);
        }
        let declared_length = spec.byte_length;
        let shared = {
            let mut inflight = self
                .inflight
                .lock()
                .map_err(|_| AcquisitionError::Storage)?;
            if *self.shutdown.borrow() {
                return Err(AcquisitionError::Cancelled);
            }
            if let Some(running) = inflight.get(&spec.sha256) {
                running.clone()
            } else {
                if inflight.len() == MAX_INFLIGHT_BLOBS {
                    return Err(AcquisitionError::Busy);
                }
                let key = spec.sha256.clone();
                let slot = key.clone();
                let map = Arc::clone(&self.inflight);
                let fetch = fetch_blob(
                    Arc::clone(&self.root),
                    Arc::clone(&self.store),
                    self.source.clone(),
                    self.config.clone(),
                    spec,
                    credential,
                    self.shutdown.clone(),
                );
                // The fetch runs as its own task so no caller owns it. It
                // retires its slot under the same lock that inserted it.
                let task = tokio::spawn(async move {
                    let result = fetch.await;
                    if let Ok(mut inflight) = map.lock() {
                        inflight.remove(&key);
                    }
                    result
                });
                let shared = async move { task.await.unwrap_or(Err(AcquisitionError::Storage)) }
                    .boxed()
                    .shared();
                inflight.insert(slot, shared.clone());
                shared
            }
        };
        let blob = shared.await?;
        if blob.length() != declared_length {
            return Err(AcquisitionError::LengthMismatch);
        }
        Ok(blob)
    }

    /// After shutdown has been signalled, wait for disk cleanup only until
    /// the caller's shared deadline. A timed-out task remains engine-owned.
    pub(crate) async fn drain_until(&self, deadline: Instant) -> bool {
        let pending: Vec<_> = {
            let Ok(inflight) = self.inflight.lock() else {
                return false;
            };
            if !*self.shutdown.borrow() {
                return false;
            }
            inflight.values().cloned().collect()
        };
        tokio::time::timeout_at(deadline, futures_util::future::join_all(pending))
            .await
            .is_ok()
    }

    /// Resolve the development declaration's `mutable_ref` through the
    /// provider's revision API before staging, so every file uses one commit.
    pub(crate) async fn resolve_immutable_revision_once(
        &self,
        endpoint: &Url,
        source_repo: &str,
        mutable_ref: &str,
        credential: Option<Arc<OriginCredential>>,
    ) -> Result<ResolvedRevision, AcquisitionError> {
        let AcquisitionSource::Online(transport) = &self.source else {
            return Err(AcquisitionError::InvalidSource);
        };
        let url = provider_url(
            endpoint,
            &["api", "models"],
            source_repo,
            &["revision", mutable_ref],
        )?;
        if !acceptable_scheme(&url, self.config.allow_loopback_http) {
            return Err(AcquisitionError::InvalidSource);
        }
        let read_revision = async {
            let mut stream = transport.get(url, credential).await?;
            let mut body = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                if chunk.len() > 65_536 - body.len() {
                    return Err(TransportError::Redirect);
                }
                body.extend_from_slice(&chunk);
            }
            Ok::<_, TransportError>(body)
        };
        let mut shutdown = self.shutdown.clone();
        let body = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => return Err(AcquisitionError::Cancelled),
            body = tokio::time::timeout(self.config.stall_timeout, read_revision) => {
                body.map_err(|_| AcquisitionError::Stalled)??
            }
        };
        let value: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| AcquisitionError::InvalidSource)?;
        let sha = value["sha"].as_str().unwrap_or_default();
        if sha.len() != 40 {
            return Err(AcquisitionError::InvalidSource);
        }
        ResolvedRevision::from_pin(sha)
    }
}

/// `{endpoint}/{repo}/resolve/{revision}/{path}`: every repository and path
/// segment is percent-encoded, so a declared shard path cannot leave the
/// endpoint's origin or the pinned revision.
pub(crate) fn resolve_file_url(
    endpoint: &Url,
    source_repo: &str,
    revision: &ResolvedRevision,
    path: &dissect3d_platform::RelativePath,
) -> Result<Url, AcquisitionError> {
    let mut tail = vec!["resolve", revision.as_str()];
    tail.extend(path.as_str().split('/'));
    provider_url(endpoint, &[], source_repo, &tail)
}

fn provider_url(
    endpoint: &Url,
    head: &[&str],
    source_repo: &str,
    tail: &[&str],
) -> Result<Url, AcquisitionError> {
    let repo: Vec<&str> = source_repo.split('/').collect();
    if repo.len() != 2
        || repo.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
        || tail
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(AcquisitionError::InvalidSource);
    }
    let mut url = endpoint.clone();
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| AcquisitionError::InvalidSource)?;
        segments.pop_if_empty();
        segments.extend(head.iter().chain(&repo).chain(tail));
    }
    url.set_query(None);
    url.set_fragment(None);
    if url.origin() != endpoint.origin() {
        return Err(AcquisitionError::InvalidSource);
    }
    Ok(url)
}

const RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

async fn fetch_blob(
    root: Arc<OwnedRoot>,
    store: Arc<Store>,
    source: AcquisitionSource,
    config: AcquisitionConfig,
    spec: BlobFetchSpec,
    credential: Option<Arc<OriginCredential>>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<VerifiedBlobFile, AcquisitionError> {
    let (cached, _reservation) = {
        let root = Arc::clone(&root);
        let store = Arc::clone(&store);
        let sha = spec.sha256.clone();
        let length = spec.byte_length;
        tokio::task::spawn_blocking(move || {
            // Retire the interrupted partial first: during Unix publication
            // it can be the second link to the final name.
            root.discard_partial_blob(&sha)?;
            let cached = root.verified_blob(&sha, length)?;
            let reservation = if cached.is_none() {
                Some(
                    store
                        .reserve_preparation_bytes(length)
                        .map_err(|error| match error {
                            CoreError::CapacityExceeded(_) => AcquisitionError::InsufficientSpace,
                            CoreError::Busy => AcquisitionError::Cancelled,
                            _ => AcquisitionError::Storage,
                        })?,
                )
            } else {
                None
            };
            Ok::<_, AcquisitionError>((cached, reservation))
        })
        .await
        .map_err(|_| AcquisitionError::Storage)??
    };
    let blob = match (source, cached) {
        (AcquisitionSource::Local(set), cached) => {
            let shutdown = shutdown.clone();
            tokio::task::spawn_blocking(move || {
                local::import(&root, &set, &spec, &shutdown, cached)
            })
            .await
            .map_err(|_| AcquisitionError::Storage)??
        }
        (AcquisitionSource::Online(_), Some(blob)) => blob,
        (AcquisitionSource::Online(transport), None) => {
            let mut delays = RETRY_BACKOFFS.into_iter();
            loop {
                match fetch_once(
                    Arc::clone(&root),
                    transport.as_ref(),
                    &config,
                    &spec,
                    credential.clone(),
                    &mut shutdown,
                )
                .await
                {
                    Ok(blob) => break blob,
                    Err(error) if error.retryable() => {
                        let Some(backoff) = delays.next() else {
                            return Err(error);
                        };
                        tokio::select! {
                            biased;
                            _ = shutdown.wait_for(|stop| *stop) => return Err(AcquisitionError::Cancelled),
                            () = tokio::time::sleep(backoff) => {}
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    };
    if *shutdown.borrow() {
        return Err(AcquisitionError::Cancelled);
    }
    let digest = ContentDigest::parse(blob.sha256()).map_err(|_| AcquisitionError::Storage)?;
    let byte_length = blob.length();
    tokio::task::spawn_blocking(move || {
        store.record_verified_blob(PreparedBlobRecord {
            digest,
            byte_length,
        })
    })
    .await
    .map_err(|_| AcquisitionError::Storage)?
    .map_err(|_| AcquisitionError::Storage)?;
    Ok(blob)
}

async fn fetch_once(
    root: Arc<OwnedRoot>,
    transport: &dyn Transport,
    config: &AcquisitionConfig,
    spec: &BlobFetchSpec,
    credential: Option<Arc<OriginCredential>>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<VerifiedBlobFile, AcquisitionError> {
    let opened = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stop| *stop) => return Err(AcquisitionError::Cancelled),
        opened = tokio::time::timeout(config.stall_timeout, transport.get(spec.url.clone(), credential)) => opened,
    };
    let mut stream = opened.map_err(|_| AcquisitionError::Stalled)??;
    let sha = spec.sha256.clone();
    let length = spec.byte_length;
    let mut stager = tokio::task::spawn_blocking(move || root.begin_blob(&sha, length))
        .await
        .map_err(|_| AcquisitionError::Storage)??;
    let failure = loop {
        let next = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => break AcquisitionError::Cancelled,
            next = tokio::time::timeout(config.stall_timeout, stream.next()) => next,
        };
        match next {
            Err(_) => break AcquisitionError::Stalled,
            Ok(Some(Err(error))) => break error.into(),
            Ok(None) => {
                return tokio::task::spawn_blocking(move || stager.finish())
                    .await
                    .map_err(|_| AcquisitionError::Storage)?
                    .map_err(AcquisitionError::from);
            }
            Ok(Some(Ok(bytes))) => {
                stager = tokio::task::spawn_blocking(move || match stager.write_chunk(&bytes) {
                    Ok(()) => Ok(stager),
                    Err(error) => {
                        let _ = stager.abandon();
                        Err(error)
                    }
                })
                .await
                .map_err(|_| AcquisitionError::Storage)??;
            }
        }
    };
    tokio::task::spawn_blocking(move || stager.abandon())
        .await
        .map_err(|_| AcquisitionError::Storage)??;
    Err(failure)
}

#[cfg(test)]
#[path = "acquisition_tests.rs"]
mod tests;
