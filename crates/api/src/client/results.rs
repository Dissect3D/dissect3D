//! Shared typed client for creator-private result publication reads.
//!
//! All methods verify `EngineInfo.result_publication` before issuing a route
//! request, enforce finite response and streaming bounds, and return safe
//! `ClientError` categories without leaking raw transport or path details.

use super::*;
use crate::{
    ContentDigest, MANIFEST_BYTES_MAX, ManifestDecodeError, ParsedResultManifest, RESULT_FEATURE,
    ResultManifest, ResultPage, ResultPublicationCapability, ResultsQuery, StorageSnapshot,
    decode_any_result_manifest, decode_result_manifest, decode_result_page,
    decode_storage_snapshot,
};
use reqwest::StatusCode;
use reqwest::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, ETAG, IF_RANGE, RANGE, TRANSFER_ENCODING,
};
use std::collections::VecDeque;
use std::ops::RangeInclusive;

use crate::RESULT_CONTRACT;
const ARTIFACT_STREAM_CHUNK_BYTES: usize = 65_536;
const X_CONTENT_SHA256: &str = "x-content-sha256";
const ARTIFACT_READ: &str = "dissect3d-artifact-read";
const SINGLE_RANGE_V1: &str = "single-range-v1";

/// Canonical manifest decoded and verified against its exact wire bytes.
///
/// `raw_bytes` lets clients save the verified `manifest.json` verbatim
/// and preserve its digest.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedManifest {
    pub manifest: ResultManifest,
    pub raw_bytes: Vec<u8>,
    pub sha256: ContentDigest,
}

/// Either supported manifest interpretation (`rp-0.1` or `part-set-1.0`),
/// verified against its exact wire bytes like [`VerifiedManifest`].
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAnyManifest {
    pub manifest: ParsedResultManifest,
    pub raw_bytes: Vec<u8>,
    pub sha256: ContentDigest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamLifecycle {
    Open,
    Eof,
    Failed(ClientError),
}

enum ArtifactRead<'a> {
    Legacy,
    NegotiatedWhole,
    Interval {
        interval: RangeInclusive<u64>,
        size: u64,
        sha256: &'a ContentDigest,
        if_range: Option<&'a ContentDigest>,
    },
}

/// Bounded, backpressure-aware stream of one published artifact's bytes.
///
/// Each [`next_chunk`](Self::next_chunk) call yields at most 64 KiB, enforces
/// `Content-Length` and the caller's byte cap incrementally, and verifies the
/// final byte count at EOF. Whole responses also verify the SHA-256 digest.
/// A partial stream carries the whole digest for verifying the assembled file.
pub struct ArtifactStream {
    response: reqwest::Response,
    content_length: u64,
    sha256: ContentDigest,
    media_type: String,
    filename: Option<String>,
    received: u64,
    max_bytes: u64,
    chunk_timeout: Duration,
    hasher: Option<Sha256>,
    supports_ranges: bool,
    partial: bool,
    pending: VecDeque<Vec<u8>>,
    lifecycle: StreamLifecycle,
}

impl ArtifactStream {
    pub fn content_length(&self) -> u64 {
        self.content_length
    }

    pub fn sha256(&self) -> &ContentDigest {
        &self.sha256
    }

    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// The peer advertised byte ranges and a matching strong whole-object ETag.
    pub fn supports_ranges(&self) -> bool {
        self.supports_ranges
    }

    /// Whether the response contains the requested interval (`206`) or the
    /// whole artifact (`200`). The latter must replace any staged prefix.
    pub fn is_partial(&self) -> bool {
        self.partial
    }

    /// Read the next chunk (at most 64 KiB), or `None` after EOF checks pass.
    /// Treat the staged bytes as provisional until all integrity checks pass.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if let Some(chunk) = self.pending.pop_front() {
            return Ok(Some(chunk));
        }
        match self.lifecycle {
            StreamLifecycle::Open => {}
            StreamLifecycle::Eof => return Ok(None),
            StreamLifecycle::Failed(error) => return Err(error),
        }
        loop {
            let next = match tokio::time::timeout(self.chunk_timeout, self.response.chunk()).await {
                Ok(Ok(chunk)) => chunk,
                Ok(Err(_)) | Err(_) => {
                    self.lifecycle = StreamLifecycle::Failed(ClientError::Transport);
                    return Err(ClientError::Transport);
                }
            };
            match next {
                Some(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let Some(next_total) = self.received.checked_add(chunk.len() as u64) else {
                        self.lifecycle = StreamLifecycle::Failed(ClientError::TransferLimit);
                        return Err(ClientError::TransferLimit);
                    };
                    if next_total > self.max_bytes {
                        self.lifecycle = StreamLifecycle::Failed(ClientError::TransferLimit);
                        return Err(ClientError::TransferLimit);
                    }
                    if next_total > self.content_length {
                        self.lifecycle = StreamLifecycle::Failed(ClientError::InvalidResponse);
                        return Err(ClientError::InvalidResponse);
                    }
                    self.received = next_total;
                    if let Some(hasher) = &mut self.hasher {
                        hasher.update(&chunk);
                    }
                    for slice in chunk.chunks(ARTIFACT_STREAM_CHUNK_BYTES) {
                        self.pending.push_back(slice.to_vec());
                    }
                    return Ok(self.pending.pop_front());
                }
                None => {
                    if self.received != self.content_length {
                        let error = if self.supports_ranges {
                            ClientError::Transport
                        } else {
                            ClientError::InvalidResponse
                        };
                        self.lifecycle = StreamLifecycle::Failed(error);
                        return Err(error);
                    }
                    if let Some(hasher) = self.hasher.take() {
                        let digest = hasher.finalize().into();
                        if format_sha256(&digest) != self.sha256.as_str() {
                            self.lifecycle = StreamLifecycle::Failed(ClientError::InvalidResponse);
                            return Err(ClientError::InvalidResponse);
                        }
                    }
                    self.lifecycle = StreamLifecycle::Eof;
                    return Ok(None);
                }
            }
        }
    }
}

impl Client {
    /// Verify `EngineInfo.result_publication` and the client's grant for
    /// `operation` before calling any result or storage read route.
    pub async fn require_result_publication_capability(
        &self,
        operation: &str,
    ) -> Result<ResultPublicationCapability, ClientError> {
        let info = self.info().await?;
        validate_result_publication_capability(&info, operation)?;
        info.result_publication
            .ok_or(ClientError::Rejected(ErrorCode::OperationUnavailable))
    }

    /// List one creator-scoped page of committed results (`GET /v1/results`).
    pub async fn results(&self, query: ResultsQuery) -> Result<ResultPage, ClientError> {
        let limit = query.limit.unwrap_or(20);
        if !(1..=100).contains(&limit)
            || query
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.is_empty() || cursor.len() > 1024)
        {
            return Err(ClientError::InvalidMaterial);
        }
        self.require_result_publication_capability("results.list")
            .await?;
        let mut path = "/v1/results".to_owned();
        let mut first = true;
        push_query(&mut path, &mut first, "limit", &limit.to_string());
        if let Some(cursor) = query.cursor {
            push_query(&mut path, &mut first, "cursor", &cursor);
        }
        let body = self
            .get_result_bytes(&path, self.limits.max_response_bytes)
            .await?;
        let page = decode_result_page(&body).map_err(|_| ClientError::InvalidResponse)?;
        if page.items.len() > usize::from(limit) {
            return Err(ClientError::InvalidResponse);
        }
        Ok(page)
    }

    /// Read one creator-scoped canonical manifest (`GET /v1/results/{id}/manifest`).
    pub async fn result_manifest(&self, result_id: &str) -> Result<VerifiedManifest, ClientError> {
        let (raw_bytes, sha256) = self.result_manifest_bytes(result_id).await?;
        let manifest = match decode_result_manifest(&raw_bytes) {
            Ok(manifest) => manifest,
            Err(_) => {
                if has_unsupported_manifest_feature(&raw_bytes) {
                    return Err(ClientError::Incompatible);
                }
                return Err(ClientError::InvalidResponse);
            }
        };
        if manifest.result_id != result_id {
            return Err(ClientError::InvalidResponse);
        }
        Ok(VerifiedManifest {
            manifest,
            raw_bytes,
            sha256,
        })
    }

    /// Read one manifest of either supported interpretation. Any
    /// `manifest_version` or `required_features` entry this client does not
    /// implement fails closed with [`ClientError::Incompatible`].
    pub async fn result_manifest_any(
        &self,
        result_id: &str,
    ) -> Result<VerifiedAnyManifest, ClientError> {
        let (raw_bytes, sha256) = self.result_manifest_bytes(result_id).await?;
        let manifest = decode_any_result_manifest(&raw_bytes).map_err(|error| match error {
            ManifestDecodeError::UnsupportedFeature => ClientError::Incompatible,
            ManifestDecodeError::Invalid => ClientError::InvalidResponse,
        })?;
        if manifest.result_id() != result_id {
            return Err(ClientError::InvalidResponse);
        }
        Ok(VerifiedAnyManifest {
            manifest,
            raw_bytes,
            sha256,
        })
    }

    /// Fetch exact manifest bytes with media-type, length and digest checks.
    async fn result_manifest_bytes(
        &self,
        result_id: &str,
    ) -> Result<(Vec<u8>, ContentDigest), ClientError> {
        if !valid_result_id(result_id, "res_") {
            return Err(ClientError::InvalidMaterial);
        }
        self.require_result_publication_capability("results.show")
            .await?;
        let path = format!("/v1/results/{result_id}/manifest");
        let max_bytes = self.limits.max_response_bytes.min(MANIFEST_BYTES_MAX);
        let (headers, raw_bytes) = self.get_result_response(&path, max_bytes).await?;
        let media = single_header_str(&headers, CONTENT_TYPE.as_str())
            .ok_or(ClientError::InvalidResponse)?;
        if !media.eq_ignore_ascii_case("application/json") {
            return Err(ClientError::InvalidResponse);
        }
        if let Some(raw_len) = optional_single_header_str(&headers, CONTENT_LENGTH.as_str())? {
            let declared: usize = raw_len.parse().map_err(|_| ClientError::InvalidResponse)?;
            if declared != raw_bytes.len() {
                return Err(ClientError::InvalidResponse);
            }
        }
        let digest: [u8; 32] = Sha256::digest(&raw_bytes).into();
        let sha256 = ContentDigest::parse(format_sha256(&digest))
            .map_err(|_| ClientError::InvalidResponse)?;
        if let Some(header_digest) = optional_single_header_str(&headers, X_CONTENT_SHA256)? {
            let expected =
                ContentDigest::parse(header_digest).map_err(|_| ClientError::InvalidResponse)?;
            if expected != sha256 {
                return Err(ClientError::InvalidResponse);
            }
        }
        Ok((raw_bytes, sha256))
    }

    /// Open a bounded, verified stream for one published artifact
    /// (`GET /v1/artifacts/{id}`).
    pub async fn artifact(
        &self,
        artifact_id: &str,
        max_bytes: u64,
    ) -> Result<ArtifactStream, ClientError> {
        self.read_artifact(artifact_id, max_bytes, ArtifactRead::Legacy)
            .await
    }

    /// Open a whole-artifact stream and opt in to byte range negotiation.
    /// Older peers can return a verified whole stream without range support.
    pub async fn artifact_with_range_support(
        &self,
        artifact_id: &str,
        max_bytes: u64,
    ) -> Result<ArtifactStream, ClientError> {
        self.read_artifact(artifact_id, max_bytes, ArtifactRead::NegotiatedWhole)
            .await
    }

    /// Read one inclusive byte interval after a verified peer advertised
    /// byte-range support. Supply the complete size and digest from the
    /// manifest and the optional strong `If-Range` digest. The end offset
    /// is clipped to the last byte; the start must lie inside the object.
    ///
    /// A whole fallback is length- and digest-verified at EOF. For a partial
    /// response, the caller must verify the assembled whole before use.
    pub async fn artifact_range(
        &self,
        artifact_id: &str,
        interval: RangeInclusive<u64>,
        size: u64,
        sha256: &ContentDigest,
        if_range: Option<&ContentDigest>,
    ) -> Result<ArtifactStream, ClientError> {
        if interval.is_empty() || *interval.start() >= size {
            return Err(ClientError::InvalidMaterial);
        }
        self.read_artifact(
            artifact_id,
            size,
            ArtifactRead::Interval {
                interval,
                size,
                sha256,
                if_range,
            },
        )
        .await
    }

    async fn read_artifact(
        &self,
        artifact_id: &str,
        max_bytes: u64,
        read: ArtifactRead<'_>,
    ) -> Result<ArtifactStream, ClientError> {
        if !valid_result_id(artifact_id, "art_") || max_bytes == 0 {
            return Err(ClientError::InvalidMaterial);
        }
        self.require_result_publication_capability("artifacts.read")
            .await?;
        let path = format!("/v1/artifacts/{artifact_id}");
        let mut request = self
            .upload_http
            .get(format!("{}{}", self.base_url, path))
            .header(AUTHORIZATION, self.authorization()?);
        let negotiated = !matches!(read, ArtifactRead::Legacy);
        if negotiated {
            request = request.header(ARTIFACT_READ, SINGLE_RANGE_V1);
        }
        if let ArtifactRead::Interval {
            interval, if_range, ..
        } = &read
        {
            request = request.header(
                RANGE,
                format!("bytes={}-{}", interval.start(), interval.end()),
            );
            if let Some(tag) = if_range {
                request = request.header(IF_RANGE, strong_etag(tag));
            }
        }
        let response = tokio::time::timeout(self.limits.request_timeout, request.send())
            .await
            .map_err(|_| ClientError::Transport)?
            .map_err(|_| ClientError::Transport)?;
        let status = response.status();
        let partial = status == StatusCode::PARTIAL_CONTENT;
        if status != StatusCode::OK && !(partial && matches!(read, ArtifactRead::Interval { .. })) {
            if negotiated && status.is_success() {
                return Err(ClientError::InvalidResponse);
            }
            let body = tokio::time::timeout(
                self.limits.request_timeout,
                read_bounded(response, self.limits.max_response_bytes),
            )
            .await
            .map_err(|_| ClientError::Transport)??;
            let error: ApiError = decode_json(&body).map_err(|_| ClientError::InvalidResponse)?;
            if error.api_version != API_VERSION {
                return Err(ClientError::Incompatible);
            }
            return Err(ClientError::Rejected(error.error.code));
        }
        let headers = response.headers();
        if negotiated
            && (headers.contains_key(TRANSFER_ENCODING)
                || headers.contains_key(CONTENT_ENCODING)
                || (!partial && headers.contains_key(CONTENT_RANGE)))
        {
            return Err(ClientError::InvalidResponse);
        }
        let content_length = single_header_str(headers, CONTENT_LENGTH.as_str())
            .and_then(parse_decimal)
            .ok_or(ClientError::InvalidResponse)?;
        if content_length == 0 {
            return Err(ClientError::InvalidResponse);
        }
        if content_length > max_bytes {
            return Err(ClientError::TransferLimit);
        }
        let raw_digest =
            single_header_str(headers, X_CONTENT_SHA256).ok_or(ClientError::InvalidResponse)?;
        let sha256 = ContentDigest::parse(raw_digest).map_err(|_| ClientError::InvalidResponse)?;
        let etag_matches = negotiated
            && single_header_str(headers, ETAG.as_str())
                .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
                == Some(sha256.as_str());
        let supports_ranges = etag_matches
            && single_header_str(headers, ACCEPT_RANGES.as_str())
                .is_some_and(|value| value.eq_ignore_ascii_case("bytes"));
        if let ArtifactRead::Interval {
            interval,
            size,
            sha256: expected_digest,
            if_range,
        } = read
        {
            if !etag_matches || sha256 != *expected_digest {
                return Err(ClientError::InvalidResponse);
            }
            if partial {
                let first = *interval.start();
                let last = (*interval.end()).min(size - 1);
                if if_range.is_some_and(|tag| tag != expected_digest)
                    || content_length != last - first + 1
                    || single_header_str(headers, CONTENT_RANGE.as_str())
                        .and_then(parse_content_range)
                        != Some((first, last, size))
                {
                    return Err(ClientError::InvalidResponse);
                }
            } else if content_length != size {
                return Err(ClientError::InvalidResponse);
            }
        }
        let media_type = single_header_str(headers, CONTENT_TYPE.as_str())
            .ok_or(ClientError::InvalidResponse)?;
        if !valid_media_type(media_type)
            || (partial && media_type.eq_ignore_ascii_case("multipart/byteranges"))
        {
            return Err(ClientError::InvalidResponse);
        }
        let media_type = media_type.to_owned();
        let disposition = single_header_str(headers, CONTENT_DISPOSITION.as_str())
            .ok_or(ClientError::InvalidResponse)?;
        let filename = parse_attachment_disposition(disposition)?;
        Ok(ArtifactStream {
            response,
            content_length,
            sha256,
            media_type,
            filename,
            received: 0,
            max_bytes,
            chunk_timeout: self.limits.request_timeout,
            hasher: (!partial).then(Sha256::new),
            supports_ranges,
            partial,
            pending: VecDeque::new(),
            lifecycle: StreamLifecycle::Open,
        })
    }

    /// Read creator-scoped storage usage and engine capacity constraints
    /// (`GET /v1/storage`).
    pub async fn storage(&self) -> Result<StorageSnapshot, ClientError> {
        self.require_result_publication_capability("storage.show")
            .await?;
        let body = self
            .get_result_bytes("/v1/storage", self.limits.max_response_bytes)
            .await?;
        decode_storage_snapshot(&body).map_err(|_| ClientError::InvalidResponse)
    }

    async fn get_result_bytes(&self, path: &str, maximum: usize) -> Result<Vec<u8>, ClientError> {
        let (_, body) = self.get_result_response(path, maximum).await?;
        Ok(body)
    }

    async fn get_result_response(
        &self,
        path: &str,
        maximum: usize,
    ) -> Result<(reqwest::header::HeaderMap, Vec<u8>), ClientError> {
        retry_safe_read(
            self.limits.read_attempts,
            self.limits.request_timeout,
            || async {
                let response = self
                    .http
                    .get(format!("{}{}", self.base_url, path))
                    .header(AUTHORIZATION, self.authorization()?)
                    .send()
                    .await
                    .map_err(|_| ClientError::Transport)?;
                let status = response.status();
                let headers = response.headers().clone();
                let body = read_bounded(response, maximum).await?;
                if status != reqwest::StatusCode::OK {
                    let error: ApiError =
                        decode_json(&body).map_err(|_| ClientError::InvalidResponse)?;
                    if error.api_version != API_VERSION {
                        return Err(ClientError::Incompatible);
                    }
                    return Err(ClientError::Rejected(error.error.code));
                }
                Ok((headers, body))
            },
        )
        .await
    }
}

pub(super) fn validate_result_publication_capability(
    info: &EngineInfo,
    operation: &str,
) -> Result<(), ClientError> {
    let capability = info
        .result_publication
        .as_ref()
        .ok_or(ClientError::Rejected(ErrorCode::OperationUnavailable))?;
    if capability.contract_version != RESULT_CONTRACT
        || capability.limits.is_empty()
        || capability.limits.len() > 128
        || capability.operations.len() > 32
        || capability.required_features != [RESULT_FEATURE]
    {
        return Err(ClientError::Rejected(ErrorCode::IncompatibleContract));
    }
    if !capability.operations.iter().any(|item| item == operation) {
        return Err(ClientError::Rejected(ErrorCode::OperationUnavailable));
    }
    if !info.granted_operations.iter().any(|item| item == operation) {
        return Err(ClientError::Rejected(ErrorCode::Forbidden));
    }
    Ok(())
}

fn valid_result_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn strong_etag(digest: &ContentDigest) -> String {
    format!("\"{}\"", digest.as_str())
}

fn parse_decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (unit, range) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (interval, size) = range.split_once('/')?;
    let (first, last) = interval.split_once('-')?;
    Some((
        parse_decimal(first)?,
        parse_decimal(last)?,
        parse_decimal(size)?,
    ))
}

fn single_header_str<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

/// Distinguish an absent header (`Ok(None)`) from a duplicate or non-UTF-8
/// header (`Err(ClientError::InvalidResponse)`) so malformed headers never
/// silently bypass verification.
fn optional_single_header_str<'a>(
    headers: &'a reqwest::header::HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, ClientError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ClientError::InvalidResponse);
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| ClientError::InvalidResponse)
}

fn parse_attachment_disposition(value: &str) -> Result<Option<String>, ClientError> {
    let mut parts = value.split(';').map(str::trim);
    let kind = parts.next().ok_or(ClientError::InvalidResponse)?;
    if !kind.eq_ignore_ascii_case("attachment") {
        return Err(ClientError::InvalidResponse);
    }
    for param in parts {
        if let Some(rest) = param.strip_prefix("filename=") {
            let unquoted = rest
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(rest);
            if !unquoted.is_empty() {
                return Ok(Some(unquoted.to_owned()));
            }
        }
    }
    Ok(None)
}

fn format_sha256(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from(hex_digit(byte >> 4)));
        out.push(char::from(hex_digit(byte & 0x0f)));
    }
    out
}

fn has_unsupported_manifest_feature(bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct ManifestHeader {
        #[serde(default)]
        manifest_version: Option<String>,
        #[serde(default)]
        required_features: Option<Vec<String>>,
    }
    let Ok(header) = crate::decode_submission_json::<ManifestHeader>(bytes, MANIFEST_BYTES_MAX)
    else {
        return false;
    };
    if header
        .manifest_version
        .as_deref()
        .is_some_and(|version| version != crate::MANIFEST_VERSION)
    {
        return true;
    }
    header
        .required_features
        .is_some_and(|features| features.iter().any(|feature| feature != RESULT_FEATURE))
}

#[cfg(test)]
#[path = "results_tests.rs"]
mod tests;
