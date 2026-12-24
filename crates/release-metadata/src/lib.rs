//! Release metadata validation, version comparison, cache policy and upgrade
//! instructions shared by the Dissect3D engine and CLI.
//!
//! Callers supply the manifest bytes and current time and handle all I/O.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use url::Url;

pub const DEFAULT_CHANNEL: &str = "stable";
pub const DEFAULT_MANIFEST_URL: &str =
    "https://dissect3d.com/releases/stable/release-manifest.json";
pub const ALLOWED_RELEASE_ORIGIN: &str = "https://github.com/Dissect3D/dissect3D/releases/";
pub const MAX_MANIFEST_BYTES: usize = 65_536;
pub const MAX_MANIFEST_DEPTH: usize = 32;
pub const MAX_CACHE_BYTES: usize = 16_384;
pub const SUCCESS_CACHE_TTL_MS: u64 = 86_400_000;
pub const FAILURE_BACKOFF_MS: u64 = 900_000;
pub const CONNECT_TIMEOUT_SECS: u64 = 5;
pub const TOTAL_TIMEOUT_SECS: u64 = 10;

/// Pure validation or parsing failure for release metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataError {
    TooLarge,
    InvalidUtf8,
    MalformedJson,
    DuplicateKey,
    NestingTooDeep,
    UnsupportedVersion,
    UnsupportedChannel,
    InvalidSemVer,
    InvalidUrl,
    InvalidDigest,
}

/// Strict `major.minor.patch` SemVer value (no prerelease or build metadata).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

/// Parse a strict stable `major.minor.patch` SemVer string.
pub fn parse_stable_semver(raw: &str) -> Result<SemVer, MetadataError> {
    let mut parts = raw.split('.');
    let major = parse_numeric_part(parts.next().ok_or(MetadataError::InvalidSemVer)?)?;
    let minor = parse_numeric_part(parts.next().ok_or(MetadataError::InvalidSemVer)?)?;
    let patch = parse_numeric_part(parts.next().ok_or(MetadataError::InvalidSemVer)?)?;
    if parts.next().is_some() {
        return Err(MetadataError::InvalidSemVer);
    }
    Ok(SemVer {
        major,
        minor,
        patch,
    })
}

fn parse_numeric_part(part: &str) -> Result<u64, MetadataError> {
    if part.is_empty()
        || !part.bytes().all(|b| b.is_ascii_digit())
        || (part.len() > 1 && part.starts_with('0'))
    {
        return Err(MetadataError::InvalidSemVer);
    }
    part.parse::<u64>()
        .map_err(|_| MetadataError::InvalidSemVer)
}

/// Parse a current build version for comparison against a stable release.
/// Accepts `major.minor.patch` or `major.minor.patch-<prerelease>`.
pub fn parse_comparable_current_version(raw: &str) -> Result<(SemVer, bool), MetadataError> {
    let without_build = raw.split('+').next().unwrap_or(raw);
    if let Some((core, pre)) = without_build.split_once('-') {
        if pre.is_empty() {
            return Err(MetadataError::InvalidSemVer);
        }
        Ok((parse_stable_semver(core)?, true))
    } else {
        Ok((parse_stable_semver(without_build)?, false))
    }
}

/// True when `latest` (strict stable SemVer) is strictly newer than `current`.
pub fn is_newer_stable(latest: &str, current: &str) -> Result<bool, MetadataError> {
    let latest_ver = parse_stable_semver(latest)?;
    let (current_ver, current_is_prerelease) = parse_comparable_current_version(current)?;
    if latest_ver > current_ver {
        return Ok(true);
    }
    if latest_ver == current_ver && current_is_prerelease {
        return Ok(true);
    }
    Ok(false)
}

/// True when a version string identifies a development build (`-dev`).
pub fn is_dev_version(version: &str) -> bool {
    version.contains("-dev")
}

/// Canonical target key (`<os>-<arch>`) for the current host.
pub fn current_target() -> String {
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// Contents of `release-manifest.json`. Use [`decode_manifest`] to validate untrusted bytes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ReleaseManifest {
    pub manifest_version: String,
    pub channel: String,
    pub version: String,
    #[serde(default)]
    pub published_at: Option<String>,
    pub release_notes_url: String,
    pub artifacts: BTreeMap<String, TargetArtifacts>,
}

/// Known artifact entries for one `<os>-<arch>` target (permits additive fields).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TargetArtifacts {
    #[serde(default)]
    pub installer: Option<ArtifactEntry>,
    #[serde(default)]
    pub archive: Option<ArtifactEntry>,
}

impl TargetArtifacts {
    pub fn has_any(&self) -> bool {
        self.installer.is_some() || self.archive.is_some()
    }
}

/// One validated release artifact entry (permits additive fields).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ArtifactEntry {
    pub url: String,
    pub sha256: String,
}

/// Validate a feed URL (HTTPS only, no credentials/query/fragment/control chars).
pub fn validate_feed_url(raw: &str) -> Result<Url, MetadataError> {
    validate_clean_https_url(raw)
}

/// Validate a release notes or artifact URL under the approved GitHub Releases prefix.
pub fn validate_release_url(raw: &str, expected_prefix: &str) -> Result<Url, MetadataError> {
    let url = validate_clean_https_url(raw)?;
    if !url.as_str().starts_with(expected_prefix) {
        return Err(MetadataError::InvalidUrl);
    }
    Ok(url)
}

fn validate_clean_https_url(raw: &str) -> Result<Url, MetadataError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MetadataError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| MetadataError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(MetadataError::InvalidUrl);
    }
    Ok(url)
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a size- and depth-limited release manifest. Reject duplicate keys
/// even in unknown fields, which are otherwise ignored for forward compatibility.
pub fn decode_manifest(bytes: &[u8]) -> Result<ReleaseManifest, MetadataError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(MetadataError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MetadataError::InvalidUtf8)?;
    check_json_structure(text, MAX_MANIFEST_DEPTH)?;

    let manifest: ReleaseManifest =
        serde_json::from_str(text).map_err(|_| MetadataError::MalformedJson)?;

    if manifest.manifest_version != "1.0" {
        return Err(MetadataError::UnsupportedVersion);
    }
    if manifest.channel != DEFAULT_CHANNEL {
        return Err(MetadataError::UnsupportedChannel);
    }
    let _ = parse_stable_semver(&manifest.version)?;

    let expected_notes_prefix = format!("{ALLOWED_RELEASE_ORIGIN}tag/v{}", manifest.version);
    let notes_url = validate_release_url(&manifest.release_notes_url, ALLOWED_RELEASE_ORIGIN)?;
    if notes_url.as_str() != expected_notes_prefix {
        return Err(MetadataError::InvalidUrl);
    }

    let expected_download_prefix =
        format!("{ALLOWED_RELEASE_ORIGIN}download/v{}/", manifest.version);
    for target in manifest.artifacts.values() {
        for entry in [target.installer.as_ref(), target.archive.as_ref()]
            .into_iter()
            .flatten()
        {
            let _ = validate_release_url(&entry.url, &expected_download_prefix)?;
            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(MetadataError::InvalidDigest);
            }
        }
    }

    Ok(manifest)
}

/// Outcome of comparing a validated manifest against the current build and host target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvaluationState {
    UpToDate,
    UpdateAvailable,
    UnavailableForPlatform,
}

/// Evaluate a validated manifest against `current_version` and `host_target`.
pub fn evaluate_manifest(
    manifest: &ReleaseManifest,
    current_version: &str,
    host_target: &str,
) -> Result<EvaluationState, MetadataError> {
    if !is_newer_stable(&manifest.version, current_version)? {
        return Ok(EvaluationState::UpToDate);
    }
    let has_target = manifest
        .artifacts
        .get(host_target)
        .is_some_and(TargetArtifacts::has_any);
    if has_target {
        Ok(EvaluationState::UpdateAvailable)
    } else {
        Ok(EvaluationState::UnavailableForPlatform)
    }
}

/// Persisted local update-check cache record shared by engine and CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCacheRecord {
    pub schema_version: String,
    pub check_state: String,
    pub channel: String,
    pub checked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
}

/// Decision for whether a cached record can be reused without outbound traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheDecision {
    Fresh,
    BackoffActive,
    Expired,
}

/// Decode a local `update-check-cache.json` bounded to `MAX_CACHE_BYTES`.
/// Any error is non-fatal for callers (treat as absent/expired).
pub fn decode_cache(bytes: &[u8]) -> Result<UpdateCacheRecord, MetadataError> {
    if bytes.len() > MAX_CACHE_BYTES {
        return Err(MetadataError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MetadataError::InvalidUtf8)?;
    check_json_structure(text, MAX_MANIFEST_DEPTH)?;
    let record: UpdateCacheRecord =
        serde_json::from_str(text).map_err(|_| MetadataError::MalformedJson)?;
    if record.schema_version != "1.0" || record.channel != DEFAULT_CHANNEL {
        return Err(MetadataError::UnsupportedVersion);
    }
    match record.check_state.as_str() {
        "check_failed" => Ok(record),
        "up_to_date" | "update_available" | "unavailable_for_platform" => {
            let latest = record
                .latest_version
                .as_deref()
                .ok_or(MetadataError::MalformedJson)?;
            let _ = parse_stable_semver(latest)?;
            let notes = record
                .release_notes_url
                .as_deref()
                .ok_or(MetadataError::MalformedJson)?;
            let _ = validate_release_url(notes, ALLOWED_RELEASE_ORIGIN)?;
            Ok(record)
        }
        _ => Err(MetadataError::MalformedJson),
    }
}

/// Decide whether `record` is still fresh, in failure backoff, or expired at `now_ms`.
/// Clock skew (`now_ms < checked_at_ms`) is conservatively treated as `Expired`.
pub fn evaluate_cache(
    record: &UpdateCacheRecord,
    now_ms: u64,
    expected_target: &str,
    force: bool,
) -> CacheDecision {
    if force {
        return CacheDecision::Expired;
    }
    if now_ms < record.checked_at_ms {
        return CacheDecision::Expired;
    }
    let age_ms = now_ms - record.checked_at_ms;
    if record.check_state == "check_failed" {
        return if age_ms < FAILURE_BACKOFF_MS {
            CacheDecision::BackoffActive
        } else {
            CacheDecision::Expired
        };
    }
    if record
        .target
        .as_deref()
        .is_some_and(|target| target != expected_target)
    {
        return CacheDecision::Expired;
    }
    if age_ms < SUCCESS_CACHE_TTL_MS {
        CacheDecision::Fresh
    } else {
        CacheDecision::Expired
    }
}

/// Choose upgrade instructions for the installation method and operating system.
pub fn upgrade_guidance(install_source: Option<&str>, os: &str, release_notes_url: &str) -> String {
    match (install_source, os) {
        (Some("install_script"), "windows") => {
            "irm https://dissect3d.com/install.ps1 | iex".to_owned()
        }
        (Some("install_script"), "linux") => {
            "curl -fsSL https://dissect3d.com/install.sh | sh".to_owned()
        }
        (Some("inno_setup"), "windows") => format!(
            "Download Dissect3DSetup from {release_notes_url} or run: irm https://dissect3d.com/install.ps1 | iex"
        ),
        (Some("pkg"), "macos") => format!(
            "Download the macOS .pkg from {release_notes_url} or run: curl -fsSL https://dissect3d.com/install.sh | sh"
        ),
        _ => format!("Download the latest release from {release_notes_url}"),
    }
}

/// Format a single line of upgrade guidance for an interactive terminal.
pub fn format_tty_hint(current_version: &str, latest_version: &str, guidance: &str) -> String {
    format!(
        "Update available: Dissect3D {latest_version} (current {current_version}). Run: {guidance}"
    )
}

/// Enforce JSON nesting depth and reject duplicate object keys at every depth,
/// without rejecting unknown fields.
fn check_json_structure(text: &str, max_depth: usize) -> Result<(), MetadataError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    struct Checker {
        depth: usize,
        max_depth: usize,
    }
    impl<'de> serde::de::DeserializeSeed<'de> for Checker {
        type Value = ();
        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for Checker {
        type Value = ();
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("bounded JSON value without duplicate object keys")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            if self.depth >= self.max_depth {
                return Err(serde::de::Error::custom("DEPTH_EXCEEDED"));
            }
            while seq
                .next_element_seed(Checker {
                    depth: self.depth + 1,
                    max_depth: self.max_depth,
                })?
                .is_some()
            {}
            Ok(())
        }
        fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            if self.depth >= self.max_depth {
                return Err(serde::de::Error::custom("DEPTH_EXCEEDED"));
            }
            let mut keys = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key) {
                    return Err(serde::de::Error::custom("DUPLICATE_KEY"));
                }
                map.next_value_seed(Checker {
                    depth: self.depth + 1,
                    max_depth: self.max_depth,
                })?;
            }
            Ok(())
        }
    }

    use serde::de::DeserializeSeed;
    let checker = Checker {
        depth: 0,
        max_depth,
    };
    checker.deserialize(&mut deserializer).map_err(|error| {
        let message = error.to_string();
        if message.contains("DUPLICATE_KEY") {
            MetadataError::DuplicateKey
        } else if message.contains("DEPTH_EXCEEDED") {
            MetadataError::NestingTooDeep
        } else {
            MetadataError::MalformedJson
        }
    })?;
    deserializer
        .end()
        .map_err(|_| MetadataError::MalformedJson)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid_manifest_json() -> String {
        format!(
            r#"{{
                "manifest_version": "1.0",
                "channel": "stable",
                "version": "0.1.1",
                "published_at": "2026-12-24T00:00:00Z",
                "release_notes_url": "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1",
                "future_additive_field": true,
                "artifacts": {{
                    "windows-x86_64": {{
                        "installer": {{
                            "url": "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.1/Dissect3DSetup-0.1.1-x86_64.exe",
                            "sha256": "{SAMPLE_SHA}",
                            "extra_meta": "allowed"
                        }},
                        "archive": {{
                            "url": "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.1/dissect3d-0.1.1-windows-x86_64.zip",
                            "sha256": "{SAMPLE_SHA}"
                        }}
                    }},
                    "linux-x86_64": {{
                        "archive": {{
                            "url": "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.1/dissect3d-0.1.1-linux-x86_64.tar.gz",
                            "sha256": "{SAMPLE_SHA}"
                        }}
                    }}
                }}
            }}"#
        )
    }

    #[test]
    fn valid_manifest_decodes_with_additive_fields_and_evaluates_targets() {
        let manifest = decode_manifest(valid_manifest_json().as_bytes()).expect("valid manifest");
        assert_eq!(manifest.version, "0.1.1");
        assert_eq!(
            evaluate_manifest(&manifest, "0.1.0", "windows-x86_64"),
            Ok(EvaluationState::UpdateAvailable)
        );
        assert_eq!(
            evaluate_manifest(&manifest, "0.1.1", "windows-x86_64"),
            Ok(EvaluationState::UpToDate)
        );
        assert_eq!(
            evaluate_manifest(&manifest, "0.2.0", "windows-x86_64"),
            Ok(EvaluationState::UpToDate)
        );
        assert_eq!(
            evaluate_manifest(&manifest, "0.1.0", "macos-arm64"),
            Ok(EvaluationState::UnavailableForPlatform)
        );
    }

    #[test]
    fn numeric_semver_comparison_handles_multi_digit_components() {
        assert_eq!(is_newer_stable("0.10.0", "0.2.0"), Ok(true));
        assert_eq!(is_newer_stable("0.2.0", "0.10.0"), Ok(false));
        assert_eq!(is_newer_stable("0.1.0", "0.1.0-rc.1"), Ok(true));
        assert_eq!(
            parse_stable_semver("0.1.0-rc.1"),
            Err(MetadataError::InvalidSemVer)
        );
        assert_eq!(
            parse_stable_semver("01.0.0"),
            Err(MetadataError::InvalidSemVer)
        );
        assert!(is_dev_version("0.1.0-dev"));
        assert!(!is_dev_version("0.1.0"));
    }

    #[test]
    fn manifest_rejects_duplicate_keys_prerelease_bad_origin_and_bad_digest() {
        let dup = r#"{"manifest_version":"1.0","manifest_version":"1.0","channel":"stable","version":"0.1.1","release_notes_url":"https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1","artifacts":{}}"#;
        assert_eq!(
            decode_manifest(dup.as_bytes()),
            Err(MetadataError::DuplicateKey)
        );

        let prerelease = valid_manifest_json().replace("0.1.1", "0.1.1-rc.1");
        assert_eq!(
            decode_manifest(prerelease.as_bytes()),
            Err(MetadataError::InvalidSemVer)
        );

        let bad_origin = valid_manifest_json().replace(
            "https://github.com/Dissect3D/dissect3D/releases/",
            "https://evil.example/releases/",
        );
        assert_eq!(
            decode_manifest(bad_origin.as_bytes()),
            Err(MetadataError::InvalidUrl)
        );

        let bad_sha = valid_manifest_json().replace(SAMPLE_SHA, "NOT-A-HEX-DIGEST");
        assert_eq!(
            decode_manifest(bad_sha.as_bytes()),
            Err(MetadataError::InvalidDigest)
        );
    }

    #[test]
    fn cache_ttl_failure_backoff_and_clock_skew_are_enforced() {
        let ok_rec = UpdateCacheRecord {
            schema_version: "1.0".to_owned(),
            check_state: "update_available".to_owned(),
            channel: "stable".to_owned(),
            checked_at_ms: 1_000_000,
            target: Some("windows-x86_64".to_owned()),
            latest_version: Some("0.1.1".to_owned()),
            release_notes_url: Some(
                "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1".to_owned(),
            ),
        };
        assert_eq!(
            evaluate_cache(
                &ok_rec,
                1_000_000 + SUCCESS_CACHE_TTL_MS - 1,
                "windows-x86_64",
                false
            ),
            CacheDecision::Fresh
        );
        assert_eq!(
            evaluate_cache(
                &ok_rec,
                1_000_000 + SUCCESS_CACHE_TTL_MS,
                "windows-x86_64",
                false
            ),
            CacheDecision::Expired
        );
        assert_eq!(
            evaluate_cache(&ok_rec, 999_999, "windows-x86_64", false),
            CacheDecision::Expired
        );
        assert_eq!(
            evaluate_cache(&ok_rec, 1_000_500, "windows-x86_64", true),
            CacheDecision::Expired
        );
        assert_eq!(
            evaluate_cache(&ok_rec, 1_000_500, "linux-x86_64", false),
            CacheDecision::Expired
        );

        let fail_rec = UpdateCacheRecord {
            schema_version: "1.0".to_owned(),
            check_state: "check_failed".to_owned(),
            channel: "stable".to_owned(),
            checked_at_ms: 1_000_000,
            target: None,
            latest_version: None,
            release_notes_url: None,
        };
        assert_eq!(
            evaluate_cache(
                &fail_rec,
                1_000_000 + FAILURE_BACKOFF_MS - 1,
                "windows-x86_64",
                false
            ),
            CacheDecision::BackoffActive
        );
        assert_eq!(
            evaluate_cache(
                &fail_rec,
                1_000_000 + FAILURE_BACKOFF_MS,
                "windows-x86_64",
                false
            ),
            CacheDecision::Expired
        );
        assert_eq!(
            evaluate_cache(&fail_rec, 1_000_500, "windows-x86_64", true),
            CacheDecision::Expired
        );
    }

    #[test]
    fn upgrade_guidance_matches_c03_table() {
        let url = "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1";
        assert_eq!(
            upgrade_guidance(Some("install_script"), "windows", url),
            "irm https://dissect3d.com/install.ps1 | iex"
        );
        assert_eq!(
            upgrade_guidance(Some("install_script"), "linux", url),
            "curl -fsSL https://dissect3d.com/install.sh | sh"
        );
        assert_eq!(
            upgrade_guidance(Some("inno_setup"), "windows", url),
            format!(
                "Download Dissect3DSetup from {url} or run: irm https://dissect3d.com/install.ps1 | iex"
            )
        );
        assert_eq!(
            upgrade_guidance(Some("pkg"), "macos", url),
            format!(
                "Download the macOS .pkg from {url} or run: curl -fsSL https://dissect3d.com/install.sh | sh"
            )
        );
        assert_eq!(
            upgrade_guidance(Some("archive"), "windows", url),
            format!("Download the latest release from {url}")
        );
        assert_eq!(
            upgrade_guidance(None, "linux", url),
            format!("Download the latest release from {url}")
        );
    }
}
