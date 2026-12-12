//! Scripted replies at the authorized HTTP boundary of the execution example.
//! The script and trace contain no credentials or request bodies.

use super::access::{error_response, route_label};
use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dissect3d_api::{ErrorCode, JobId, decode_json};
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

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Pass,
    Capture,
    Duplicate,
    Advance,
    WrongJob,
    Older,
    Conflict,
    Busy,
    Unauthorized,
    Stall,
    LoseAck,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Script {
    info: VecDeque<Action>,
    job_show: VecDeque<Action>,
    job_cancel: VecDeque<Action>,
}

pub(crate) struct PollingFixture {
    script: Mutex<Script>,
    snapshot: Mutex<Option<Value>>,
    trace: SyncSender<String>,
    traced: AtomicUsize,
}

impl PollingFixture {
    pub(crate) fn load(root: &OwnedRoot) -> Option<Arc<Self>> {
        let name = RelativePath::parse("polling-contract.json").ok()?;
        let bytes = root.read_file(&name, 4096).ok()?;
        let script: Script = decode_json(&bytes).ok()?;
        if script.info.len() + script.job_show.len() + script.job_cancel.len() > 32
            || !script
                .info
                .iter()
                .all(|action| matches!(action, Action::Pass | Action::Stall))
            || !script
                .job_cancel
                .iter()
                .all(|action| matches!(action, Action::Pass | Action::LoseAck))
            || script
                .job_show
                .iter()
                .any(|action| matches!(action, Action::LoseAck))
        {
            return None;
        }
        let (trace, records) = sync_channel::<String>(TRACE_LIMIT + 1);
        std::thread::Builder::new()
            .name("polling-fixture-trace".to_owned())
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
        if (verb, route) == ("GET", "job_show") {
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
            // Let the real route check negotiation and creator ownership first.
            if response.status() != StatusCode::OK {
                return response;
            }
            let action = self.take_action(verb, route);
            self.trace(verb, route, action);
            return self.job_reply(&job_id, response, action).await;
        }
        let action = self.take_action(verb, route);
        self.trace(verb, route, action);
        match action {
            Action::Pass => next.run(request).await,
            // The authorized read or outer connection deadline cancels this wait.
            Action::Stall => std::future::pending().await,
            Action::LoseAck => {
                let response = next.run(request).await;
                if response.status().is_success() {
                    self.record("cancel committed".to_owned());
                    Response::new(Body::from_stream(futures_util::stream::once(async {
                        Err::<Vec<u8>, _>(std::io::Error::other(
                            "private polling fixture reply loss",
                        ))
                    })))
                } else {
                    response
                }
            }
            _ => self.fixture_error(),
        }
    }

    fn trace(&self, verb: &str, route: &str, action: Action) {
        self.record(format!("{verb} {route} {action:?}"));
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

    async fn job_reply(&self, job_id: &str, response: Response, action: Action) -> Response {
        match action {
            Action::Pass => response,
            Action::Busy => error_response(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Busy, true),
            Action::Unauthorized => {
                error_response(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, false)
            }
            Action::Stall => std::future::pending().await,
            Action::Capture => {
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
                // Fixed protocol inputs let the consumer oracle be independent
                // of the Store's progress coalescing and dispatch timing.
                fields.insert("snapshot_revision".into(), json!(10));
                fields.insert("progress".into(), Value::Null);
                if let Ok(mut saved) = self.snapshot.lock() {
                    *saved = Some(snapshot.clone());
                }
                Json(snapshot).into_response()
            }
            Action::Duplicate => self
                .scripted_snapshot(job_id, action)
                .and_then(|value| serde_json::to_string_pretty(&value).ok())
                .map_or_else(
                    || self.fixture_error(),
                    |body| ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
                ),
            Action::Advance | Action::WrongJob | Action::Older | Action::Conflict => self
                .scripted_snapshot(job_id, action)
                .map_or_else(|| self.fixture_error(), |value| Json(value).into_response()),
            Action::LoseAck => self.fixture_error(),
        }
    }

    fn take_action(&self, verb: &str, route: &str) -> Action {
        let Ok(mut script) = self.script.lock() else {
            return Action::Pass;
        };
        let steps = match (verb, route) {
            ("GET", "info") => &mut script.info,
            ("GET", "job_show") => &mut script.job_show,
            ("POST", "job_cancel") => &mut script.job_cancel,
            _ => return Action::Pass,
        };
        steps.pop_front().unwrap_or(Action::Pass)
    }

    fn scripted_snapshot(&self, job_id: &str, action: Action) -> Option<Value> {
        let mut saved = self.snapshot.lock().ok()?;
        let mut value = saved.as_ref()?.clone();
        let snapshot = value.as_object_mut()?;
        if snapshot.get("job_id")?.as_str()? != job_id {
            return None;
        }
        let revision = snapshot.get("snapshot_revision")?.as_u64()?;
        match action {
            Action::Duplicate => {}
            Action::Advance => {
                snapshot.insert("snapshot_revision".into(), json!(revision.checked_add(1)?));
                snapshot.insert("progress".into(), json!({"stage": "copy", "fraction": 0.5}));
            }
            Action::WrongJob => {
                let other = "job_00000000000000000000000000000000";
                let fallback = "job_11111111111111111111111111111111";
                let actual = snapshot.get("job_id")?.as_str()?;
                let id = JobId::parse(if actual == other { fallback } else { other }).ok()?;
                snapshot.insert("job_id".into(), json!(id));
            }
            Action::Older => {
                snapshot.insert("snapshot_revision".into(), json!(revision.checked_sub(1)?));
            }
            Action::Conflict => {
                snapshot.insert("phase".into(), json!("stopping"));
            }
            _ => return None,
        }
        if matches!(action, Action::Advance) {
            *saved = Some(value.clone());
        }
        Some(value)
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
