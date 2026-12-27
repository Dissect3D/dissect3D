//! Refresh release metadata in the background so `GET /v1/info` can return
//! the latest known status without waiting for the release server.

use dissect3d_api::{UpdateCheckState, UpdateStatus};
use dissect3d_platform::{OwnedRoot, RelativePath};
use dissect3d_release_metadata::{
    CONNECT_TIMEOUT_SECS, CacheDecision, DEFAULT_CHANNEL, DEFAULT_MANIFEST_URL, EvaluationState,
    FAILURE_BACKOFF_MS, MAX_CACHE_BYTES, MAX_MANIFEST_BYTES, SUCCESS_CACHE_TTL_MS,
    TOTAL_TIMEOUT_SECS, UpdateCacheRecord, current_target, decode_cache, decode_manifest,
    evaluate_cache, evaluate_manifest, is_dev_version, is_newer_stable, validate_feed_url,
};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

const ENGINE_CACHE_FILE: &str = "run/update-check-cache.json";
const NO_UPDATE_CHECK_ENV: &str = "DISSECT3D_NO_UPDATE_CHECK";

#[derive(Clone)]
pub(crate) struct ReleaseCheckConfig {
    pub(crate) current_version: String,
    pub(crate) host_target: String,
    pub(crate) feed_url: String,
    pub(crate) opt_out: bool,
    #[cfg(test)]
    pub(crate) custom_ca_der: Option<Vec<u8>>,
    #[cfg(test)]
    pub(crate) now_ms_override: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl ReleaseCheckConfig {
    pub(crate) fn production() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            host_target: current_target(),
            feed_url: DEFAULT_MANIFEST_URL.to_owned(),
            opt_out: std::env::var(NO_UPDATE_CHECK_ENV).ok().as_deref() == Some("1")
                || std::env::var_os(dissect3d_platform::OFFLINE_SET_ENV).is_some(),
            #[cfg(test)]
            custom_ca_der: None,
            #[cfg(test)]
            now_ms_override: None,
        }
    }

    fn now_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = &self.now_ms_override {
            return clock();
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Engine-owned update-check state and cancellable background refresher.
pub(crate) struct ReleaseChecker {
    root: Arc<OwnedRoot>,
    config: ReleaseCheckConfig,
    status: RwLock<UpdateStatus>,
}

impl ReleaseChecker {
    pub(crate) fn new(root: Arc<OwnedRoot>, config: ReleaseCheckConfig) -> Arc<Self> {
        let initial = if is_dev_version(&config.current_version) {
            status_without_details(UpdateCheckState::DisabledDev)
        } else if config.opt_out {
            status_without_details(UpdateCheckState::DisabledOptOut)
        } else {
            load_initial_cached_status(&root, &config)
                .unwrap_or_else(|| status_without_details(UpdateCheckState::Unchecked))
        };
        Arc::new(Self {
            root,
            config,
            status: RwLock::new(initial),
        })
    }

    /// Read the current cached/in-memory status without ever blocking on network I/O.
    pub(crate) fn status(&self) -> UpdateStatus {
        self.status
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| status_without_details(UpdateCheckState::Unchecked))
    }

    /// Run periodic background refresh until `shutdown` fires or is dropped.
    /// Immediately returns without network I/O when disabled.
    pub(crate) async fn run_background(self: Arc<Self>, mut shutdown: oneshot::Receiver<()>) {
        if is_dev_version(&self.config.current_version) || self.config.opt_out {
            return;
        }
        // The disk cache seeds the first deadline. Once running, keep the
        // schedule even when the cache cannot be written or disappears.
        let mut wait = self.initial_wait_duration();
        loop {
            if !wait.is_zero() {
                tokio::select! {
                    _ = &mut shutdown => return,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
            let started = tokio::time::Instant::now();
            let interval = tokio::select! {
                _ = &mut shutdown => return,
                interval = self.refresh_once() => interval,
            };
            wait = interval.saturating_sub(started.elapsed());
        }
    }

    fn initial_wait_duration(&self) -> Duration {
        let Some(record) = read_cache_record(&self.root) else {
            return Duration::ZERO;
        };
        let now_ms = self.config.now_ms();
        match evaluate_cache(&record, now_ms, &self.config.host_target, false) {
            CacheDecision::Expired => Duration::ZERO,
            CacheDecision::Fresh => {
                if status_from_cache(&record, &self.config.current_version).is_none() {
                    return Duration::ZERO;
                }
                let elapsed = now_ms.saturating_sub(record.checked_at_ms);
                Duration::from_millis(SUCCESS_CACHE_TTL_MS.saturating_sub(elapsed).max(1))
            }
            CacheDecision::BackoffActive => {
                let elapsed = now_ms.saturating_sub(record.checked_at_ms);
                Duration::from_millis(FAILURE_BACKOFF_MS.saturating_sub(elapsed).max(1))
            }
        }
    }

    async fn refresh_once(&self) -> Duration {
        let now_ms = self.config.now_ms();
        match fetch_and_evaluate(&self.config, now_ms).await {
            Ok((status, record)) => {
                write_cache_record(&self.root, &record);
                if let Ok(mut guard) = self.status.write() {
                    *guard = status;
                }
                Duration::from_millis(SUCCESS_CACHE_TTL_MS)
            }
            Err(()) => {
                let failed = UpdateCacheRecord {
                    schema_version: "1.0".to_owned(),
                    check_state: "check_failed".to_owned(),
                    channel: DEFAULT_CHANNEL.to_owned(),
                    checked_at_ms: now_ms,
                    target: None,
                    latest_version: None,
                    release_notes_url: None,
                };
                write_cache_record(&self.root, &failed);
                if let Ok(mut guard) = self.status.write() {
                    *guard = status_without_details(UpdateCheckState::CheckFailed);
                }
                Duration::from_millis(FAILURE_BACKOFF_MS)
            }
        }
    }
}

fn status_without_details(check_state: UpdateCheckState) -> UpdateStatus {
    UpdateStatus {
        check_state,
        channel: DEFAULT_CHANNEL.to_owned(),
        latest_version: None,
        checked_at_ms: None,
        release_notes_url: None,
    }
}

fn load_initial_cached_status(
    root: &OwnedRoot,
    config: &ReleaseCheckConfig,
) -> Option<UpdateStatus> {
    let record = read_cache_record(root)?;
    let now_ms = config.now_ms();
    match evaluate_cache(&record, now_ms, &config.host_target, false) {
        CacheDecision::Fresh => status_from_cache(&record, &config.current_version),
        CacheDecision::BackoffActive => Some(status_without_details(UpdateCheckState::CheckFailed)),
        CacheDecision::Expired => None,
    }
}

fn status_from_cache(record: &UpdateCacheRecord, current_version: &str) -> Option<UpdateStatus> {
    if record.check_state == "check_failed" {
        return Some(status_without_details(UpdateCheckState::CheckFailed));
    }
    let latest = record.latest_version.as_deref()?;
    let newer = is_newer_stable(latest, current_version).ok()?;
    let state = match record.check_state.as_str() {
        "up_to_date" => {
            if newer {
                return None;
            }
            UpdateCheckState::UpToDate
        }
        "update_available" => {
            if newer {
                UpdateCheckState::UpdateAvailable
            } else {
                UpdateCheckState::UpToDate
            }
        }
        "unavailable_for_platform" => {
            if newer {
                UpdateCheckState::UnavailableForPlatform
            } else {
                UpdateCheckState::UpToDate
            }
        }
        _ => return None,
    };
    Some(UpdateStatus {
        check_state: state,
        channel: record.channel.clone(),
        latest_version: record.latest_version.clone(),
        checked_at_ms: Some(record.checked_at_ms),
        release_notes_url: record.release_notes_url.clone(),
    })
}

fn read_cache_record(root: &OwnedRoot) -> Option<UpdateCacheRecord> {
    let path = RelativePath::parse(ENGINE_CACHE_FILE).ok()?;
    let bytes = root.read_file(&path, MAX_CACHE_BYTES).ok()?;
    decode_cache(&bytes).ok()
}

fn write_cache_record(root: &OwnedRoot, record: &UpdateCacheRecord) {
    if let Ok(path) = RelativePath::parse(ENGINE_CACHE_FILE)
        && let Ok(bytes) = serde_json::to_vec(record)
    {
        let _ = root.write_atomic(&path, &bytes);
    }
}

async fn fetch_and_evaluate(
    config: &ReleaseCheckConfig,
    now_ms: u64,
) -> Result<(UpdateStatus, UpdateCacheRecord), ()> {
    let url = validate_feed_url(&config.feed_url).map_err(|_| ())?;
    let builder = reqwest::Client::builder()
        .https_only(true)
        .tls_backend_rustls()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(TOTAL_TIMEOUT_SECS));

    #[cfg(test)]
    let builder = if let Some(ca_der) = &config.custom_ca_der {
        let cert = reqwest::Certificate::from_der(ca_der).map_err(|_| ())?;
        builder.tls_certs_only([cert]).no_proxy()
    } else {
        builder
    };

    let client = builder.build().map_err(|_| ())?;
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
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }

    let manifest = decode_manifest(&body).map_err(|_| ())?;
    let eval = evaluate_manifest(&manifest, &config.current_version, &config.host_target)
        .map_err(|_| ())?;
    let (check_state, state_wire) = match eval {
        EvaluationState::UpToDate => (UpdateCheckState::UpToDate, "up_to_date"),
        EvaluationState::UpdateAvailable => (UpdateCheckState::UpdateAvailable, "update_available"),
        EvaluationState::UnavailableForPlatform => (
            UpdateCheckState::UnavailableForPlatform,
            "unavailable_for_platform",
        ),
    };
    let status = UpdateStatus {
        check_state,
        channel: manifest.channel.clone(),
        latest_version: Some(manifest.version.clone()),
        checked_at_ms: Some(now_ms),
        release_notes_url: Some(manifest.release_notes_url.clone()),
    };
    let record = UpdateCacheRecord {
        schema_version: "1.0".to_owned(),
        check_state: state_wire.to_owned(),
        channel: manifest.channel,
        checked_at_ms: now_ms,
        target: Some(config.host_target.clone()),
        latest_version: Some(manifest.version),
        release_notes_url: Some(manifest.release_notes_url),
    };
    Ok((status, record))
}

#[cfg(test)]
#[path = "release_check_tests.rs"]
mod tests;
