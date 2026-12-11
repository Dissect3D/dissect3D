//! Test-support resource refresh for the FEAT-06a S-16 polling fixture.
//!
//! The `polling_refresh` example asks the running polling-contract host for
//! one inventory refresh by writing a private request file into the engine's
//! owner-checked data root. This task serves at most one request per engine
//! instance: it refreshes the shared [`ResourceMonitor`] from the configured
//! probe, wakes the controller's ordinary eligibility scan, and acknowledges
//! the request with its exact nonce. The Store and the HTTP job
//! representation stay authoritative; nothing here writes job rows or
//! replies. A duplicate or malformed request is never consumed, so the
//! requester reaches its own deadline and fails.
use super::controller::ExecutionHandle;
use crate::resources::ResourceMonitor;
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The request file, relative to the engine data root.
pub const POLLING_REFRESH_REQUEST: &str = "polling-refresh.request";
/// Acknowledgment path, relative to the engine data root.
pub const POLLING_REFRESH_ACK: &str = "polling-refresh.ack";
/// Byte length of both the request and the matching acknowledgment.
pub const POLLING_REFRESH_NONCE_BYTES: usize = 16;
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Serve one refresh request, or stop when the controller closes.
pub(crate) fn spawn(
    root: Arc<OwnedRoot>,
    resources: Arc<ResourceMonitor>,
    handle: Weak<ExecutionHandle>,
) -> Option<tokio::task::JoinHandle<()>> {
    let name = RelativePath::parse(POLLING_REFRESH_REQUEST).ok()?;
    let ack = RelativePath::parse(POLLING_REFRESH_ACK).ok()?;
    Some(tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if handle.strong_count() == 0 {
                return;
            }
            let (reader, request) = (Arc::clone(&root), name.clone());
            let pending = tokio::task::spawn_blocking(move || {
                reader.read_file(&request, POLLING_REFRESH_NONCE_BYTES).ok()
            })
            .await
            .ok()
            .flatten();
            let Some(bytes) = pending else {
                continue;
            };
            if bytes.len() != POLLING_REFRESH_NONCE_BYTES {
                continue;
            }
            resources.refresh().await;
            let Some(controller) = handle.upgrade() else {
                return;
            };
            controller.wake();
            drop(controller);
            let _ = tokio::task::spawn_blocking(move || root.write_atomic(&ack, &bytes)).await;
            return;
        }
    }))
}
