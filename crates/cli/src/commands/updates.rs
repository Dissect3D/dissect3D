//! Manage update preferences and handle `engine check-updates` in the CLI.
//!
//! Only an explicit check can fetch a release manifest here. Interactive hints
//! reuse cached results or authenticated engine information. The engine owns
//! periodic refreshes.

use crate::commands::CommandError;
use crate::config::{ConfigProblem, Source};
use dissect3d_api::{EngineInfo, UpdateCheckState, UpdateStatus, decode_json};
use dissect3d_release_metadata::{
    ALLOWED_RELEASE_ORIGIN, CONNECT_TIMEOUT_SECS, CacheDecision, DEFAULT_CHANNEL,
    DEFAULT_MANIFEST_URL, EvaluationState, MAX_CACHE_BYTES, MAX_MANIFEST_BYTES, TOTAL_TIMEOUT_SECS,
    UpdateCacheRecord, current_target, decode_cache, decode_manifest, evaluate_cache,
    evaluate_manifest, format_tty_hint, is_dev_version, is_newer_stable, parse_stable_semver,
    upgrade_guidance, validate_feed_url, validate_release_url,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PREFERENCES_SCHEMA_VERSION: &str = "1.0";
const MAX_PREFERENCES_BYTES: u64 = 16_384;
const MAX_INSTALL_RECEIPT_BYTES: u64 = 4_096;
pub(crate) const NO_UPDATE_CHECK_ENV: &str = "DISSECT3D_NO_UPDATE_CHECK";

static OBSERVED_ENGINE_UPDATE: Mutex<Option<UpdateStatus>> = Mutex::new(None);

pub(crate) fn reset_observed_update() {
    if let Ok(mut guard) = OBSERVED_ENGINE_UPDATE.lock() {
        *guard = None;
    }
}

pub(crate) fn observe_engine_update(info: &EngineInfo) {
    if let Some(status) = observed_status(&info.platform, info.update_status.as_ref())
        && let Ok(mut guard) = OBSERVED_ENGINE_UPDATE.lock()
    {
        *guard = Some(status.clone());
    }
}

// Engine status describes releases for the engine host. The CLI may
// target a different architecture, even on the same machine.
fn observed_status<'a>(
    platform: &dissect3d_api::PlatformInfo,
    status: Option<&'a UpdateStatus>,
) -> Option<&'a UpdateStatus> {
    if platform.os != std::env::consts::OS || platform.architecture != std::env::consts::ARCH {
        return None;
    }
    status
}

fn take_observed_engine_update() -> Option<UpdateStatus> {
    OBSERVED_ENGINE_UPDATE
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

/// Update preferences are stored separately so edits leave the client configuration intact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdatePreferencesFile {
    pub(crate) schema_version: String,
    pub(crate) preferences: UpdatePreferences,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdatePreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) update_check: Option<bool>,
    #[serde(default)]
    pub(crate) skipped_update_version: Option<String>,
}

impl Default for UpdatePreferencesFile {
    fn default() -> Self {
        Self {
            schema_version: PREFERENCES_SCHEMA_VERSION.to_owned(),
            preferences: UpdatePreferences::default(),
        }
    }
}

#[derive(Deserialize)]
struct InstallReceipt {
    #[serde(default)]
    install_source: Option<String>,
}

pub(crate) fn sidecar_preferences_path(config_path: &Path) -> PathBuf {
    sidecar_file_path(config_path, "update-preferences.json")
}

pub(crate) fn sidecar_cache_path(config_path: &Path) -> PathBuf {
    sidecar_file_path(config_path, "update-check-cache.json")
}

fn is_standard_client_config(config_path: &Path) -> bool {
    config_path.file_name().and_then(|name| name.to_str()) == Some("client.json")
}

// Keep the standard files beside `client.json`. Custom profiles in the same
// directory need separate state directories so they never share preferences or cache.
fn sidecar_file_path(config_path: &Path, filename: &str) -> PathBuf {
    if is_standard_client_config(config_path) {
        config_path.with_file_name(filename)
    } else {
        let mut state = config_path.as_os_str().to_os_string();
        state.push(".state");
        PathBuf::from(state).join(filename)
    }
}

pub(crate) fn is_update_preference_key(key: &str) -> bool {
    matches!(key, "update_check" | "skipped_update_version")
}

pub(crate) fn no_update_check_env_active() -> bool {
    std::env::var(NO_UPDATE_CHECK_ENV).ok().as_deref() == Some("1")
}

pub(crate) fn load_preferences(
    config_path: &Path,
) -> Result<Option<UpdatePreferencesFile>, ConfigProblem> {
    let bytes = if is_standard_client_config(config_path) {
        let path = sidecar_preferences_path(config_path);
        let file = match dissect3d_platform::open_regular_file(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ConfigProblem::Io),
        };
        let mut bytes = Vec::new();
        file.take(MAX_PREFERENCES_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigProblem::Io)?;
        bytes
    } else {
        let profile = match crate::connection::Profile::open_existing(config_path) {
            Ok(profile) => profile,
            Err(crate::connection::ConnectionError::Unavailable) => return Ok(None),
            Err(_) => return Err(ConfigProblem::Io),
        };
        let rel = dissect3d_platform::RelativePath::parse("update-preferences.json")
            .map_err(|_| ConfigProblem::Io)?;
        match profile
            .root()
            .read_file(&rel, MAX_PREFERENCES_BYTES as usize)
        {
            Ok(bytes) => bytes,
            Err(dissect3d_platform::PlatformError::NotFound) => return Ok(None),
            Err(dissect3d_platform::PlatformError::InvalidFile) => {
                return Err(ConfigProblem::Invalid);
            }
            Err(_) => return Err(ConfigProblem::Io),
        }
    };
    if bytes.len() as u64 > MAX_PREFERENCES_BYTES {
        return Err(ConfigProblem::Invalid);
    }
    let parsed: UpdatePreferencesFile = decode_json(&bytes).map_err(|_| ConfigProblem::Invalid)?;
    if parsed.schema_version != PREFERENCES_SCHEMA_VERSION {
        return Err(ConfigProblem::Invalid);
    }
    if let Some(version) = &parsed.preferences.skipped_update_version
        && parse_stable_semver(version).is_err()
    {
        return Err(ConfigProblem::Invalid);
    }
    Ok(Some(parsed))
}

pub(crate) fn save_preferences(
    config_path: &Path,
    prefs: &UpdatePreferencesFile,
) -> Result<(), ConfigProblem> {
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|_| ConfigProblem::Invalid)?;
    if bytes.len() as u64 > MAX_PREFERENCES_BYTES {
        return Err(ConfigProblem::Invalid);
    }
    if is_standard_client_config(config_path) {
        let path = sidecar_preferences_path(config_path);
        write_atomic_private(&path, &bytes).map_err(|_| ConfigProblem::Io)
    } else {
        let profile =
            crate::connection::Profile::open(config_path).map_err(|_| ConfigProblem::Io)?;
        let rel = dissect3d_platform::RelativePath::parse("update-preferences.json")
            .map_err(|_| ConfigProblem::Io)?;
        profile
            .root()
            .write_atomic(&rel, &bytes)
            .map_err(|_| ConfigProblem::Io)
    }
}

fn remove_preferences_file(config_path: &Path) -> Result<(), ConfigProblem> {
    let path = sidecar_preferences_path(config_path);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ConfigProblem::Io),
    }
}

pub(crate) fn effective_update_preferences(
    config_path: &Path,
    env_disabled: bool,
) -> Result<[(String, serde_json::Value, Source); 2], ConfigProblem> {
    let stored = load_preferences(config_path)?;
    let (update_check_val, update_check_source) = if env_disabled {
        (serde_json::json!(false), Source::Environment)
    } else if let Some(configured) = stored
        .as_ref()
        .and_then(|file| file.preferences.update_check)
    {
        (serde_json::json!(configured), Source::Configuration)
    } else {
        (serde_json::json!(true), Source::Default)
    };
    let (skipped_val, skipped_source) = match stored
        .as_ref()
        .and_then(|file| file.preferences.skipped_update_version.as_ref())
    {
        Some(version) => (serde_json::json!(version), Source::Configuration),
        None => (serde_json::Value::Null, Source::Default),
    };
    Ok([
        (
            "update_check".to_owned(),
            update_check_val,
            update_check_source,
        ),
        (
            "skipped_update_version".to_owned(),
            skipped_val,
            skipped_source,
        ),
    ])
}

pub(crate) fn set_update_preference(
    config_path: &Path,
    key: &str,
    raw: &str,
) -> Result<serde_json::Value, ConfigProblem> {
    let mut prefs = load_preferences(config_path)?.unwrap_or_default();
    let stored = match key {
        "update_check" => match raw {
            "true" => {
                prefs.preferences.update_check = Some(true);
                serde_json::json!(true)
            }
            "false" => {
                prefs.preferences.update_check = Some(false);
                serde_json::json!(false)
            }
            _ => return Err(ConfigProblem::InvalidValue),
        },
        "skipped_update_version" => {
            parse_stable_semver(raw).map_err(|_| ConfigProblem::InvalidValue)?;
            prefs.preferences.skipped_update_version = Some(raw.to_owned());
            serde_json::json!(raw)
        }
        _ => return Err(ConfigProblem::UnknownKey),
    };
    save_preferences(config_path, &prefs)?;
    Ok(stored)
}

pub(crate) fn unset_update_preference(config_path: &Path, key: &str) -> Result<(), ConfigProblem> {
    let Some(mut prefs) = load_preferences(config_path)? else {
        return Ok(());
    };
    match key {
        "update_check" => prefs.preferences.update_check = None,
        "skipped_update_version" => prefs.preferences.skipped_update_version = None,
        _ => return Err(ConfigProblem::UnknownKey),
    }
    if prefs.preferences.update_check.is_none()
        && prefs.preferences.skipped_update_version.is_none()
    {
        remove_preferences_file(config_path)
    } else {
        save_preferences(config_path, &prefs)
    }
}

/// True if `dissect3d engine start` must pass `DISSECT3D_NO_UPDATE_CHECK=1` to
/// the launched engine process.
pub(crate) fn should_disable_engine_update_check(config_path: &Path) -> bool {
    if is_dev_version(crate::CLI_VERSION) || no_update_check_env_active() {
        return true;
    }
    match load_preferences(config_path) {
        Ok(Some(prefs)) => prefs.preferences.update_check == Some(false),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Inputs for an explicit release check. Tests can supply a local feed, trust
/// root and clock without adding command-line or environment overrides.
pub struct UpdateCheckRuntime {
    pub current_version: String,
    pub host_target: String,
    pub host_os: String,
    pub feed_url: String,
    pub no_update_check_env: bool,
    pub install_root: Option<PathBuf>,
    pub custom_ca_der: Option<Vec<u8>>,
    pub now_ms: u64,
}

impl UpdateCheckRuntime {
    pub(crate) fn production() -> Self {
        Self {
            current_version: crate::CLI_VERSION.to_owned(),
            host_target: current_target(),
            host_os: std::env::consts::OS.to_owned(),
            feed_url: DEFAULT_MANIFEST_URL.to_owned(),
            no_update_check_env: no_update_check_env_active(),
            install_root: dissect3d_platform::canonical_install_root().ok(),
            custom_ca_der: None,
            now_ms: current_epoch_ms(),
        }
    }
}

pub(crate) fn check_updates(
    config_path: &Path,
    force: bool,
) -> Result<serde_json::Value, CommandError> {
    check_updates_with_runtime(config_path, force, &UpdateCheckRuntime::production())
}

pub(crate) fn check_updates_with_runtime(
    config_path: &Path,
    force: bool,
    rt: &UpdateCheckRuntime,
) -> Result<serde_json::Value, CommandError> {
    let prefs = load_preferences(config_path).map_err(|_| CommandError {
        category: "usage_error",
        message: "The selected update preferences file is malformed or unsupported",
        exit_code: 2,
        context: None,
    })?;
    let install_source = rt.install_root.as_deref().and_then(read_install_source);

    if is_dev_version(&rt.current_version) {
        return Ok(disabled_response(
            "disabled_dev",
            rt,
            install_source.as_deref(),
        ));
    }
    if rt.no_update_check_env
        || prefs
            .as_ref()
            .is_some_and(|p| p.preferences.update_check == Some(false))
    {
        return Ok(disabled_response(
            "disabled_opt_out",
            rt,
            install_source.as_deref(),
        ));
    }

    if let Some(cached) = read_cache_file(config_path) {
        match evaluate_cache(&cached, rt.now_ms, &rt.host_target, force) {
            CacheDecision::Fresh => {
                if let Some(reevaluated) = reevaluate_cached_record(&cached, &rt.current_version) {
                    return Ok(response_from_record(
                        &reevaluated,
                        rt,
                        install_source.as_deref(),
                    ));
                }
            }
            CacheDecision::BackoffActive => {
                return Err(update_check_failed_error());
            }
            CacheDecision::Expired => {}
        }
    }

    match fetch_manifest_and_evaluate(rt) {
        Ok(record) => {
            let _ = write_cache_file_locked(config_path, &record);
            Ok(response_from_record(&record, rt, install_source.as_deref()))
        }
        Err(()) => {
            let failed = UpdateCacheRecord {
                schema_version: "1.0".to_owned(),
                check_state: "check_failed".to_owned(),
                channel: DEFAULT_CHANNEL.to_owned(),
                checked_at_ms: rt.now_ms,
                target: None,
                latest_version: None,
                release_notes_url: None,
            };
            let _ = write_cache_file_locked(config_path, &failed);
            Err(update_check_failed_error())
        }
    }
}

fn reevaluate_cached_record(
    record: &UpdateCacheRecord,
    current_version: &str,
) -> Option<UpdateCacheRecord> {
    let latest = record.latest_version.as_deref()?;
    let newer = is_newer_stable(latest, current_version).ok()?;
    let mut updated = record.clone();
    match record.check_state.as_str() {
        "up_to_date" => {
            if newer {
                return None;
            }
        }
        "update_available" | "unavailable_for_platform" => {
            if !newer {
                updated.check_state = "up_to_date".to_owned();
            }
        }
        _ => return None,
    }
    Some(updated)
}

fn disabled_response(
    check_state: &str,
    rt: &UpdateCheckRuntime,
    install_source: Option<&str>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("check_state".to_owned(), serde_json::json!(check_state));
    map.insert("channel".to_owned(), serde_json::json!(DEFAULT_CHANNEL));
    map.insert(
        "current_version".to_owned(),
        serde_json::json!(rt.current_version),
    );
    if let Some(source) = install_source {
        map.insert("install_source".to_owned(), serde_json::json!(source));
    }
    serde_json::Value::Object(map)
}

fn response_from_record(
    record: &UpdateCacheRecord,
    rt: &UpdateCheckRuntime,
    install_source: Option<&str>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "check_state".to_owned(),
        serde_json::json!(record.check_state),
    );
    map.insert("channel".to_owned(), serde_json::json!(record.channel));
    map.insert(
        "current_version".to_owned(),
        serde_json::json!(rt.current_version),
    );
    if let Some(latest) = &record.latest_version {
        map.insert("latest_version".to_owned(), serde_json::json!(latest));
    }
    map.insert(
        "checked_at_ms".to_owned(),
        serde_json::json!(record.checked_at_ms),
    );
    if let Some(notes) = &record.release_notes_url {
        map.insert("release_notes_url".to_owned(), serde_json::json!(notes));
        if record.check_state == "update_available" {
            let guidance = upgrade_guidance(install_source, &rt.host_os, notes);
            map.insert("upgrade_guidance".to_owned(), serde_json::json!(guidance));
        }
    }
    if let Some(source) = install_source {
        map.insert("install_source".to_owned(), serde_json::json!(source));
    }
    serde_json::Value::Object(map)
}

fn update_check_failed_error() -> CommandError {
    CommandError {
        category: "update_check_failed",
        message: "Could not retrieve valid release update metadata",
        exit_code: 3,
        context: None,
    }
}

fn fetch_manifest_and_evaluate(rt: &UpdateCheckRuntime) -> Result<UpdateCacheRecord, ()> {
    let url = validate_feed_url(&rt.feed_url).map_err(|_| ())?;
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .tls_backend_rustls()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(TOTAL_TIMEOUT_SECS));
    if let Some(ca_der) = &rt.custom_ca_der {
        let cert = reqwest::Certificate::from_der(ca_der).map_err(|_| ())?;
        builder = builder.tls_certs_only([cert]).no_proxy();
    }
    let client = builder.build().map_err(|_| ())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let body = runtime.block_on(async move {
        let mut response = client.get(url).send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_MANIFEST_BYTES as u64)
        {
            return Err(());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if bytes.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    })?;

    let manifest = decode_manifest(&body).map_err(|_| ())?;
    let eval =
        evaluate_manifest(&manifest, &rt.current_version, &rt.host_target).map_err(|_| ())?;
    let state = match eval {
        EvaluationState::UpToDate => "up_to_date",
        EvaluationState::UpdateAvailable => "update_available",
        EvaluationState::UnavailableForPlatform => "unavailable_for_platform",
    };
    Ok(UpdateCacheRecord {
        schema_version: "1.0".to_owned(),
        check_state: state.to_owned(),
        channel: manifest.channel,
        checked_at_ms: rt.now_ms,
        target: Some(rt.host_target.clone()),
        latest_version: Some(manifest.version),
        release_notes_url: Some(manifest.release_notes_url),
    })
}

/// Show at most one update hint on stderr when both stdin and stderr are terminals.
pub(crate) fn maybe_emit_tty_hint(
    config_path: &Path,
    json_output: bool,
    non_interactive: bool,
    command_eligible: bool,
) {
    if json_output
        || non_interactive
        || !command_eligible
        || !std::io::stdin().is_terminal()
        || !std::io::stderr().is_terminal()
    {
        return;
    }
    let rt = UpdateCheckRuntime::production();
    if let Some(line) = compute_tty_hint(config_path, &rt, take_observed_engine_update().as_ref()) {
        crate::output::write_stderr_line(&line);
    }
}

pub(crate) fn compute_tty_hint(
    config_path: &Path,
    rt: &UpdateCheckRuntime,
    observed_engine: Option<&UpdateStatus>,
) -> Option<String> {
    if is_dev_version(&rt.current_version) || rt.no_update_check_env {
        return None;
    }
    let prefs = match load_preferences(config_path) {
        Ok(prefs) => prefs,
        Err(_) => return None,
    };
    if prefs
        .as_ref()
        .is_some_and(|p| p.preferences.update_check == Some(false))
    {
        return None;
    }

    if let Some(status) = observed_engine {
        maybe_persist_observed_status(config_path, status, rt);
    }

    let cached = read_cache_file(config_path)?;
    if evaluate_cache(&cached, rt.now_ms, &rt.host_target, false) != CacheDecision::Fresh {
        return None;
    }
    if cached.check_state != "update_available" {
        return None;
    }
    let latest = cached.latest_version.as_deref()?;
    let notes = cached.release_notes_url.as_deref()?;
    if !is_newer_stable(latest, &rt.current_version).unwrap_or(false) {
        return None;
    }
    if prefs
        .as_ref()
        .and_then(|p| p.preferences.skipped_update_version.as_deref())
        == Some(latest)
    {
        return None;
    }
    let install_source = rt.install_root.as_deref().and_then(read_install_source);
    let guidance = upgrade_guidance(install_source.as_deref(), &rt.host_os, notes);
    Some(format_tty_hint(&rt.current_version, latest, &guidance))
}

fn maybe_persist_observed_status(
    config_path: &Path,
    status: &UpdateStatus,
    rt: &UpdateCheckRuntime,
) {
    if status.channel != DEFAULT_CHANNEL {
        return;
    }
    let Some(checked_at_ms) = status.checked_at_ms else {
        return;
    };
    let Some(latest) = status.latest_version.as_deref() else {
        return;
    };
    let Some(notes) = status.release_notes_url.as_deref() else {
        return;
    };
    if parse_stable_semver(latest).is_err()
        || validate_release_url(notes, ALLOWED_RELEASE_ORIGIN).is_err()
    {
        return;
    }
    let state = match status.check_state {
        UpdateCheckState::UnavailableForPlatform => "unavailable_for_platform",
        UpdateCheckState::UpToDate | UpdateCheckState::UpdateAvailable => {
            if is_newer_stable(latest, &rt.current_version).unwrap_or(false) {
                "update_available"
            } else {
                "up_to_date"
            }
        }
        _ => return,
    };
    let record = UpdateCacheRecord {
        schema_version: "1.0".to_owned(),
        check_state: state.to_owned(),
        channel: status.channel.clone(),
        checked_at_ms,
        target: Some(rt.host_target.clone()),
        latest_version: Some(latest.to_owned()),
        release_notes_url: Some(notes.to_owned()),
    };
    if evaluate_cache(&record, rt.now_ms, &rt.host_target, false) == CacheDecision::Fresh {
        let _ = write_cache_file_locked(config_path, &record);
    }
}

fn read_install_source(install_root: &Path) -> Option<String> {
    let path = install_root.join("install.json");
    let file = dissect3d_platform::open_regular_file(&path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_INSTALL_RECEIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_INSTALL_RECEIPT_BYTES {
        return None;
    }
    let receipt: InstallReceipt = serde_json::from_slice(&bytes).ok()?;
    receipt.install_source
}

fn read_cache_file(config_path: &Path) -> Option<UpdateCacheRecord> {
    let bytes = if is_standard_client_config(config_path) {
        let path = sidecar_cache_path(config_path);
        let file = dissect3d_platform::open_regular_file(&path).ok()?;
        let mut bytes = Vec::new();
        file.take(MAX_CACHE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        bytes
    } else {
        let profile = crate::connection::Profile::open_existing(config_path).ok()?;
        let rel = dissect3d_platform::RelativePath::parse("update-check-cache.json").ok()?;
        profile.root().read_file(&rel, MAX_CACHE_BYTES).ok()?
    };
    if bytes.len() > MAX_CACHE_BYTES {
        return None;
    }
    decode_cache(&bytes).ok()
}

fn write_cache_file_locked(config_path: &Path, record: &UpdateCacheRecord) -> std::io::Result<()> {
    let _lock = crate::config::lock_mutation(config_path)
        .map_err(|_| std::io::Error::other("profile mutation lock unavailable"))?;
    let bytes = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
    if bytes.len() > MAX_CACHE_BYTES {
        return Err(std::io::Error::other("cache record too large"));
    }
    if is_standard_client_config(config_path) {
        let path = sidecar_cache_path(config_path);
        write_atomic_private(&path, &bytes)
    } else {
        let profile = crate::connection::Profile::open(config_path)
            .map_err(|_| std::io::Error::other("private profile state unavailable"))?;
        let rel = dissect3d_platform::RelativePath::parse("update-check-cache.json")
            .map_err(|_| std::io::Error::other("invalid cache path"))?;
        profile
            .root()
            .write_atomic(&rel, &bytes)
            .map_err(|_| std::io::Error::other("atomic cache write failed"))
    }
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("entropy unavailable"))?;
    let mut hex = String::with_capacity(32);
    for byte in nonce {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("missing filename"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{hex}"));
    let tmp_path = path.with_file_name(tmp_name);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    let write_res = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "updates_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "update_host_regressions.rs"]
mod update_host_regressions;
