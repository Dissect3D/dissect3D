//! FEAT-06a S-16 consumer comparison controls for the separate
//! `polling_conflict_host` example. This is not the accepted
//! byte-protected `polling_fixture`: it accepts only `pass`, `capture`,
//! `duplicate` and two deliberately conflicting equal-revision replays of a
//! captured authorized reply. Every scripted reply is produced after the real
//! route has checked negotiation and creator ownership, and only for the job
//! whose reply was captured. The trace uses the same `polling-contract`
//! record format so the accepted runner's trace fence applies unchanged.
use super::access::{error_response, route_label};
use axum::Json;
use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dissect3d_api::{ErrorCode, decode_json};
use dissect3d_platform::{OwnedRoot, RelativePath};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

const RESPONSE_LIMIT: usize = 262_144;
const TRACE_LIMIT: usize = 128;
const SCRIPT_LIMIT: usize = 32;
/// The blocker a conflicting replay substitutes when the captured list is empty.
const SUBSTITUTE_BLOCKER: &str = "insufficient_memory";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    Pass,
    Capture,
    Duplicate,
    /// A captured queued reply with only `blockers` and `storage_status` changed.
    QueuedBlockerStorageConflict,
    /// A captured nonqueued reply with only `blockers` changed.
    NonqueuedBlockerConflict,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Script {
    job_show: VecDeque<Action>,
}

pub(crate) struct PollingConflictFixture {
    script: Mutex<Script>,
    snapshot: Mutex<Option<Value>>,
    trace: SyncSender<String>,
    traced: AtomicUsize,
}

impl PollingConflictFixture {
    pub(crate) fn load(root: &OwnedRoot) -> Option<Arc<Self>> {
        let name = RelativePath::parse("polling-contract.json").ok()?;
        let bytes = root.read_file(&name, 4096).ok()?;
        let script: Script = decode_json(&bytes).ok()?;
        if script.job_show.len() > SCRIPT_LIMIT {
            return None;
        }
        let (trace, records) = sync_channel::<String>(TRACE_LIMIT + 1);
        std::thread::Builder::new()
            .name("polling-conflict-trace".to_owned())
            .spawn(move || {
                for record in records {
                    if writeln!(io::stderr().lock(), "polling-contract {record}").is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Arc::new(Self {
            script: Mutex::new(script),
            snapshot: Mutex::new(None),
            trace,
            traced: AtomicUsize::new(0),
        }))
    }

    pub(crate) async fn serve(&self, request: Request, next: Next) -> Response {
        let route = route_label(request.uri().path());
        let verb = match *request.method() {
            Method::GET => "GET",
            Method::POST => "POST",
            _ => "OTHER",
        };
        if (verb, route) != ("GET", "job_show") {
            self.record(format!("{verb} {route} {:?}", Action::Pass));
            return next.run(request).await;
        }
        if !matches!(super::jobs::negotiated(request.headers()), Ok(true)) {
            return next.run(request).await;
        }
        let Some(job_id) = request
            .uri()
            .path()
            .strip_prefix("/v1/jobs/")
            .map(str::to_owned)
        else {
            return self.fixture_error();
        };
        let response = next.run(request).await;
        // The real route checks negotiation and creator ownership first.
        if response.status() != StatusCode::OK {
            return response;
        }
        let action = self.take_action();
        self.record(format!("{verb} {route} {action:?}"));
        match action {
            Action::Pass => response,
            Action::Capture => self.capture(response).await,
            Action::Duplicate
            | Action::QueuedBlockerStorageConflict
            | Action::NonqueuedBlockerConflict => self
                .replay(&job_id, action)
                .map_or_else(|| self.fixture_error(), |value| Json(value).into_response()),
        }
    }

    fn take_action(&self) -> Action {
        let Ok(mut script) = self.script.lock() else {
            return Action::Pass;
        };
        script.job_show.pop_front().unwrap_or(Action::Pass)
    }

    async fn capture(&self, response: Response) -> Response {
        let (_, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, RESPONSE_LIMIT).await else {
            return self.fixture_error();
        };
        let Ok(mut snapshot) = decode_json::<Value>(&bytes) else {
            return self.fixture_error();
        };
        let Some(fields) = snapshot.as_object_mut() else {
            return self.fixture_error();
        };
        // The same fixed protocol inputs as the accepted polling fixture, so
        // the oracle is independent of progress coalescing and dispatch timing.
        fields.insert("snapshot_revision".into(), json!(10));
        fields.insert("progress".into(), Value::Null);
        let Ok(mut saved) = self.snapshot.lock() else {
            return self.fixture_error();
        };
        *saved = Some(snapshot.clone());
        Json(snapshot).into_response()
    }

    /// The captured reply for the same job, unchanged or with exactly the
    /// fields its action names changed.
    fn replay(&self, job_id: &str, action: Action) -> Option<Value> {
        let mut value = self.snapshot.lock().ok()?.as_ref()?.clone();
        let snapshot = value.as_object_mut()?;
        if snapshot.get("job_id")?.as_str()? != job_id {
            return None;
        }
        let queued = snapshot.get("state")?.as_str()? == "queued";
        match action {
            Action::Duplicate => return Some(value),
            Action::QueuedBlockerStorageConflict
                if queued && snapshot.get("storage_status")?.as_str()? == "verified" =>
            {
                snapshot.insert("storage_status".into(), json!("storage_integrity_fault"));
            }
            Action::NonqueuedBlockerConflict if !queued => {}
            _ => return None,
        }
        let blockers = snapshot.get("blockers")?.as_array()?;
        let changed = if blockers.is_empty() {
            json!([SUBSTITUTE_BLOCKER])
        } else {
            json!([])
        };
        snapshot.insert("blockers".into(), changed);
        Some(value)
    }

    fn record(&self, message: String) {
        match self.traced.fetch_add(1, Ordering::Relaxed) {
            count if count < TRACE_LIMIT => {
                let _ = self.trace.try_send(message);
            }
            TRACE_LIMIT => {
                let _ = self.trace.try_send("trace limit exceeded".to_owned());
            }
            _ => {}
        }
    }

    fn fixture_error(&self) -> Response {
        self.record("invalid fixture state".to_owned());
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InvalidRequest,
            false,
        )
    }
}

#[cfg(test)]
#[path = "polling_conflict_fixture_tests.rs"]
mod tests;
