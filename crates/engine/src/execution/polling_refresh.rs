//! Test-support resource refresh for the FEAT-06a S-16 polling fixture.
//!
//! The `polling_refresh` example asks the running polling-contract host for
//! one inventory refresh by writing a private request file into the engine's
//! owner-checked data root. This task serves at most one request per engine
//! instance: it refreshes the shared [`ResourceMonitor`] from the configured
//! probe, wakes the controller's ordinary eligibility scan and then removes
//! the request as the requester's acknowledgment. The Store and the HTTP job
//! representation stay authoritative; nothing here writes job rows or
//! replies. A duplicate or malformed request is never consumed, so the
//! requester reaches its own deadline and fails.
use super::controller::ExecutionHandle;
use crate::resources::ResourceMonitor;
use dissect3d_platform::{OwnedRoot, PlatformError, RelativePath};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The request file, relative to the engine data root.
pub const POLLING_REFRESH_REQUEST: &str = "polling-refresh.request";
/// The exact request body.
pub const POLLING_REFRESH_BODY: &[u8] = b"refresh\n";
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const REQUEST_LIMIT: usize = 64;
/// Bound on retrying the acknowledging removal of a served request.
const REMOVE_DEADLINE: Duration = Duration::from_millis(5_000);

/// Serve one refresh request for the life of the controller. The task ends
/// when the last controller handle is dropped.
pub(crate) fn spawn(
    root: Arc<OwnedRoot>,
    resources: Arc<ResourceMonitor>,
    handle: Weak<ExecutionHandle>,
) -> Option<tokio::task::JoinHandle<()>> {
    let name = RelativePath::parse(POLLING_REFRESH_REQUEST).ok()?;
    Some(tokio::spawn(async move {
        let mut served = false;
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if handle.strong_count() == 0 {
                return;
            }
            let (reader, request) = (Arc::clone(&root), name.clone());
            let pending = tokio::task::spawn_blocking(move || {
                match reader.read_file(&request, REQUEST_LIMIT) {
                    Ok(bytes) => Some(bytes),
                    Err(PlatformError::NotFound) => None,
                    // An unreadable request is never consumed.
                    Err(_) => None,
                }
            })
            .await
            .ok()
            .flatten();
            let Some(bytes) = pending else {
                continue;
            };
            if served || bytes != POLLING_REFRESH_BODY {
                continue;
            }
            resources.refresh().await;
            let Some(controller) = handle.upgrade() else {
                return;
            };
            controller.wake();
            drop(controller);
            served = true;
            acknowledge(&root, &name).await;
        }
    }))
}

/// Remove the served request, retrying a transient failure (for example a
/// Windows sharing violation while the requester checks for it) until the
/// file is gone or the bound passes.
async fn acknowledge(root: &Arc<OwnedRoot>, name: &RelativePath) {
    let deadline = tokio::time::Instant::now() + REMOVE_DEADLINE;
    loop {
        let (remover, request) = (Arc::clone(root), name.clone());
        let removed = tokio::task::spawn_blocking(move || remover.remove_file(&request)).await;
        if matches!(removed, Ok(Ok(()) | Err(PlatformError::NotFound)))
            || tokio::time::Instant::now() >= deadline
        {
            return;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
