//! Test-only scripted worker over in-memory streams. It exercises the codec,
//! legality and supervisor; it is not a provider, a process or cleanup proof.
use super::legality::SessionIdentity;
use super::supervisor::{
    LaunchFailure, LaunchLedger, Launched, StartGateFailed, SupervisedProcess, WorkerLauncher,
};
use crate::store::CoreError;
use crate::store::cleanup::{CleanupEvidence, test_identity};
use crate::store::launch_identity::LaunchRecord;
use crate::worker_protocol::random_id;
use dissect3d_platform::{CleanupFault, WorkerIdentity};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnLoad {
    Loaded,
    #[cfg(windows)]
    LoadedAfterPing,
    LoadedTwice,
    Fail,
    /// `load_failed` with this exact `code`.
    FailWith(&'static str),
    Hang,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnExecute {
    Candidate,
    Fail,
    /// `execution_failed` with this exact `code`.
    FailWith(&'static str),
    Hang,
    /// Close the control channel (crash before a report).
    Exit,
    /// Many progress reports, then a candidate.
    ProgressThenCandidate(u32),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchMode {
    Ok,
    NotStarted,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseBehavior {
    Legacy,
    Complete,
    Early,
    Duplicate,
    LateGarbage,
    AckWithoutRelease,
    WrongGrant,
    WrongSuccessReply,
    OpenAfterAck,
    Denied,
    WrongReply,
    Missing,
    Malformed,
    Hang,
}

#[derive(Clone, Debug)]
pub(crate) struct Behavior {
    pub(crate) session_override: Option<&'static str>,
    pub(crate) configured: bool,
    pub(crate) on_load: OnLoad,
    pub(crate) on_execute: OnExecute,
    pub(crate) pong: bool,
    pub(crate) cancel_ack: bool,
    pub(crate) release: ReleaseBehavior,
    pub(crate) candidate_after_cancel: bool,
    /// Bytes written to diagnostics before the execution report.
    pub(crate) diagnostics: usize,
    /// Exact diagnostic text written before the execution report.
    pub(crate) diagnostic_text: &'static str,
    /// Candidate payload to report instead of the built-in one.
    pub(crate) candidate: Option<Value>,
}
impl Default for Behavior {
    fn default() -> Self {
        Self {
            session_override: None,
            configured: true,
            on_load: OnLoad::Loaded,
            on_execute: OnExecute::Candidate,
            pong: true,
            cancel_ack: true,
            release: ReleaseBehavior::Legacy,
            candidate_after_cancel: false,
            diagnostics: 0,
            diagnostic_text: "",
            candidate: None,
        }
    }
}

/// What the fake observed.
#[derive(Debug, Default)]
pub(crate) struct Record {
    pub(crate) launches: AtomicU32,
    pub(crate) executes: AtomicU32,
    pub(crate) pings: AtomicU32,
    pub(crate) shutdowns: AtomicU32,
    pub(crate) early_release_sent: AtomicU32,
    pub(crate) terminations: AtomicU32,
    pub(crate) gate_opens: AtomicU32,
    pub(crate) gate_abandons: AtomicU32,
    pub(crate) cancels: Mutex<Vec<String>>,
}
impl Record {
    pub(crate) fn count(counter: &AtomicU32) -> u32 {
        counter.load(Ordering::SeqCst)
    }
    pub(crate) fn cancel_reasons(&self) -> Vec<String> {
        self.cancels.lock().unwrap().clone()
    }
}

pub(crate) struct FakeLauncher {
    pub(crate) behavior: Behavior,
    pub(crate) record: Arc<Record>,
    pub(crate) mode: LaunchMode,
    pub(crate) cleanup: Result<(), CleanupFault>,
    pub(crate) managed_installation: bool,
    /// Injected start-gate write failure (not an OS observation).
    pub(crate) gate: Result<(), StartGateFailed>,
}
impl FakeLauncher {
    pub(crate) fn new(behavior: Behavior) -> (Self, Arc<Record>) {
        let record = Arc::new(Record::default());
        (
            Self {
                behavior,
                record: Arc::clone(&record),
                mode: LaunchMode::Ok,
                cleanup: Ok(()),
                managed_installation: false,
                gate: Ok(()),
            },
            record,
        )
    }
}

pub(crate) struct FakeProcess {
    record: Arc<Record>,
    worker: tokio::task::AbortHandle,
    cleanup: Result<(), CleanupFault>,
    identity: WorkerIdentity,
    gate: Result<(), StartGateFailed>,
}
impl SupervisedProcess for FakeProcess {
    fn open_start_gate(&mut self) -> Result<(), StartGateFailed> {
        self.record.gate_opens.fetch_add(1, Ordering::SeqCst);
        self.gate
    }
    fn abandon_start_gate(&mut self) {
        self.record.gate_abandons.fetch_add(1, Ordering::SeqCst);
    }
    fn identity(&self) -> WorkerIdentity {
        self.identity.clone()
    }
    fn terminate_tree(&mut self, _deadline: Instant) -> Result<CleanupEvidence, CleanupFault> {
        self.record.terminations.fetch_add(1, Ordering::SeqCst);
        self.worker.abort();
        let identity = self.identity.clone();
        self.cleanup.map(|()| CleanupEvidence::for_test(identity))
    }
}

/// How the test ledger answers a launch record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerMode {
    Accept,
    Reject,
    /// Block past any launch bound before accepting.
    Stall,
}
/// Test launch ledger: keeps every record and, with `record`, how many
/// executes the fake worker had already received when the record arrived.
pub(crate) struct TestLedger {
    pub(crate) mode: LedgerMode,
    pub(crate) records: Mutex<Vec<LaunchRecord>>,
    pub(crate) executes_before_record: Mutex<Vec<u32>>,
    pub(crate) worker: Option<Arc<Record>>,
}
impl TestLedger {
    pub(crate) fn new(mode: LedgerMode) -> Arc<Self> {
        Self::observing(mode, None)
    }
    pub(crate) fn observing(mode: LedgerMode, worker: Option<Arc<Record>>) -> Arc<Self> {
        Arc::new(Self {
            mode,
            records: Mutex::new(Vec::new()),
            executes_before_record: Mutex::new(Vec::new()),
            worker,
        })
    }
    pub(crate) fn identities(&self) -> Vec<WorkerIdentity> {
        let records = self.records.lock().unwrap();
        records.iter().map(|r| r.identity.clone()).collect()
    }
}
impl LaunchLedger for TestLedger {
    fn record_launch(&self, record: LaunchRecord) -> Result<(), CoreError> {
        if let Some(worker) = &self.worker {
            self.executes_before_record
                .lock()
                .unwrap()
                .push(Record::count(&worker.executes));
        }
        self.records.lock().unwrap().push(record);
        match self.mode {
            LedgerMode::Accept => Ok(()),
            LedgerMode::Reject => Err(CoreError::Conflict),
            LedgerMode::Stall => {
                std::thread::sleep(std::time::Duration::from_secs(3));
                Ok(())
            }
        }
    }
}

impl WorkerLauncher for FakeLauncher {
    type Process = FakeProcess;
    type Reader = ReadHalf<DuplexStream>;
    type Writer = WriteHalf<DuplexStream>;
    type Diagnostics = DuplexStream;
    fn installation_check_budget(&self) -> Option<std::time::Duration> {
        self.managed_installation
            .then(|| std::time::Duration::from_secs(120))
    }
    fn launch(
        self,
        session: &SessionIdentity,
    ) -> Result<Launched<FakeProcess, Self::Reader, Self::Writer, DuplexStream>, LaunchFailure>
    {
        self.record.launches.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            LaunchMode::NotStarted => return Err(LaunchFailure::NotStarted),
            LaunchMode::Uncertain => return Err(LaunchFailure::Uncertain),
            LaunchMode::Ok => {}
        }
        let (engine, worker) = tokio::io::duplex(65_536);
        let (diagnostics, worker_diagnostics) = tokio::io::duplex(65_536);
        let (engine_read, engine_write) = tokio::io::split(engine);
        let task = tokio::runtime::Handle::current().spawn(run(
            self.behavior,
            Arc::clone(&self.record),
            session.clone(),
            worker,
            worker_diagnostics,
        ));
        Ok(Launched {
            process: FakeProcess {
                record: self.record,
                worker: task.abort_handle(),
                cleanup: self.cleanup,
                identity: test_identity(&session.session_id, "fake"),
                gate: self.gate,
            },
            control_from_worker: engine_read,
            control_to_worker: engine_write,
            diagnostics,
            stdout: None,
        })
    }
}

pub(crate) fn line(session: &str, kind: &str, payload: Value, extra: &[(&str, Value)]) -> Vec<u8> {
    let mut object = serde_json::Map::new();
    object.insert("protocol_version".into(), "d3d-worker/1".into());
    object.insert("kind".into(), kind.into());
    object.insert("session_id".into(), session.into());
    object.insert("message_id".into(), random_id("msg_").into());
    object.insert("payload".into(), payload);
    for (key, value) in extra {
        object.insert((*key).into(), value.clone());
    }
    let mut bytes = Value::Object(object).to_string().into_bytes();
    bytes.push(b'\n');
    bytes
}

async fn run(
    behavior: Behavior,
    record: Arc<Record>,
    identity: SessionIdentity,
    control: DuplexStream,
    mut diagnostics: DuplexStream,
) {
    let session = behavior
        .session_override
        .unwrap_or(&identity.session_id)
        .to_owned();
    let scoped = |reply: Option<&str>| {
        let mut extra = vec![
            ("job_id", Value::from(identity.assignment.job_id.clone())),
            ("attempt_id", identity.assignment.attempt_id.clone().into()),
        ];
        if let Some(reply) = reply {
            extra.push(("in_reply_to", reply.into()));
        }
        extra
    };
    let candidate = line(
        &session,
        "candidate",
        behavior.candidate.clone().unwrap_or_else(|| {
            json!({"description_handle": "out:desc", "files": [
                {"relative_name": "mesh.obj", "byte_length": 10, "sha256": "d".repeat(64)}
            ]})
        }),
        &scoped(None),
    );
    let (reader, mut writer) = tokio::io::split(control);
    let mut features = vec!["cooperative_cancel"];
    if behavior.release != ReleaseBehavior::Legacy {
        features.push("release_outcome");
    }
    let hello = json!({
        "worker_build_sha256": "a".repeat(64),
        "adapter_id": "test.mesh-copy",
        "adapter_revision": "fixture-r2",
        "features": features,
    });
    if writer
        .write_all(&line(&session, "hello", hello, &[]))
        .await
        .is_err()
    {
        return;
    }
    let mut lines = BufReader::new(reader).lines();
    #[cfg(windows)]
    let mut pending_loaded = None;
    while let Ok(Some(text)) = lines.next_line().await {
        let Ok(command) = serde_json::from_str::<Value>(&text) else {
            return;
        };
        let id = command["command_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut out = Vec::new();
        match command["kind"].as_str().unwrap_or_default() {
            "configure" if behavior.configured => out.push(line(
                &session,
                "configured",
                json!({"accepted": true}),
                &[("in_reply_to", id.into())],
            )),
            "load" => {
                let loaded = line(
                    &session,
                    "loaded",
                    json!({"grant_id": identity.grant_id, "resolution_sha256": "b".repeat(64)}),
                    &scoped(Some(&id)),
                );
                match behavior.on_load {
                    OnLoad::Loaded => out.push(loaded),
                    #[cfg(windows)]
                    OnLoad::LoadedAfterPing => pending_loaded = Some(loaded),
                    OnLoad::LoadedTwice => out.extend([loaded.clone(), loaded]),
                    OnLoad::Fail => out.push(line(
                        &session,
                        "load_failed",
                        json!({"code": "C:\\models\\weights missing"}),
                        &scoped(Some(&id)),
                    )),
                    OnLoad::FailWith(code) => out.push(line(
                        &session,
                        "load_failed",
                        json!({"code": code}),
                        &scoped(Some(&id)),
                    )),
                    OnLoad::Hang => {}
                }
            }
            "execute" => {
                record.executes.fetch_add(1, Ordering::SeqCst);
                if behavior.diagnostics > 0 {
                    // Blocks unless the supervisor drains diagnostics.
                    let _ = diagnostics
                        .write_all(&vec![b'x'; behavior.diagnostics])
                        .await;
                }
                let _ = diagnostics
                    .write_all(behavior.diagnostic_text.as_bytes())
                    .await;
                match behavior.on_execute {
                    OnExecute::Candidate => {
                        out.push(candidate.clone());
                        if behavior.release == ReleaseBehavior::Early {
                            out.push(line(
                                &session,
                                "released",
                                json!({"grant_id":identity.grant_id}),
                                &scoped(None),
                            ));
                        }
                    }
                    OnExecute::Fail => out.push(line(
                        &session,
                        "execution_failed",
                        json!({"code": "upstream said /home/user/secret"}),
                        &scoped(None),
                    )),
                    OnExecute::FailWith(code) => out.push(line(
                        &session,
                        "execution_failed",
                        json!({"code": code}),
                        &scoped(None),
                    )),
                    OnExecute::Hang => {}
                    OnExecute::Exit => return,
                    OnExecute::ProgressThenCandidate(n) => {
                        for i in 0..n {
                            out.push(line(
                                &session,
                                "progress",
                                json!({"stage": "copy", "fraction": f64::from(i) / f64::from(n)}),
                                &scoped(None),
                            ));
                        }
                        out.push(candidate.clone());
                    }
                }
            }
            "ping" => {
                record.pings.fetch_add(1, Ordering::SeqCst);
                if behavior.pong {
                    out.push(line(
                        &session,
                        "pong",
                        json!({}),
                        &[("in_reply_to", id.into())],
                    ));
                }
                #[cfg(windows)]
                out.extend(pending_loaded.take());
            }
            "cancel" => {
                record
                    .cancels
                    .lock()
                    .unwrap()
                    .push(command["payload"]["reason"].as_str().unwrap_or("").into());
                if behavior.cancel_ack {
                    out.push(line(
                        &session,
                        "cancel_ack",
                        json!({"observed": true}),
                        &scoped(Some(&id)),
                    ));
                }
                if behavior.candidate_after_cancel {
                    out.push(candidate.clone());
                }
            }
            "shutdown" => {
                record.shutdowns.fetch_add(1, Ordering::SeqCst);
                match behavior.release {
                    ReleaseBehavior::Denied | ReleaseBehavior::WrongReply => {
                        let correlation = if behavior.release == ReleaseBehavior::WrongReply {
                            random_id("cmd_")
                        } else {
                            id.clone()
                        };
                        let report = line(
                            &session,
                            "release_failed",
                            json!({"code":"network_denied"}),
                            &scoped(Some(&correlation)),
                        );
                        let _ = writer.write_all(&report).await;
                        return;
                    }
                    ReleaseBehavior::Complete
                    | ReleaseBehavior::Duplicate
                    | ReleaseBehavior::WrongSuccessReply
                    | ReleaseBehavior::OpenAfterAck
                    | ReleaseBehavior::WrongGrant
                    | ReleaseBehavior::LateGarbage
                    | ReleaseBehavior::AckWithoutRelease
                    | ReleaseBehavior::Early => {
                        let grant = if behavior.release == ReleaseBehavior::WrongGrant {
                            random_id("grt_")
                        } else {
                            identity.grant_id.clone()
                        };
                        let reply = if behavior.release == ReleaseBehavior::WrongSuccessReply {
                            random_id("cmd_")
                        } else {
                            id.clone()
                        };
                        let release = line(
                            &session,
                            "released",
                            json!({"grant_id":grant}),
                            &scoped(Some(&reply)),
                        );
                        if !matches!(
                            behavior.release,
                            ReleaseBehavior::Early | ReleaseBehavior::AckWithoutRelease
                        ) {
                            let _ = writer.write_all(&release).await;
                        }
                        let ack = line(
                            &session,
                            "shutdown_ack",
                            json!({"observed":true}),
                            &[("in_reply_to", id.into())],
                        );
                        let _ = writer.write_all(&ack).await;
                        if behavior.release == ReleaseBehavior::OpenAfterAck {
                            std::future::pending::<()>().await;
                        }
                        if behavior.release == ReleaseBehavior::Duplicate {
                            let _ = writer.write_all(&release).await;
                        } else if behavior.release == ReleaseBehavior::LateGarbage {
                            let _ = writer.write_all(b"{partial").await;
                        }
                        return;
                    }
                    ReleaseBehavior::Missing => return,
                    ReleaseBehavior::Malformed => {
                        let _ = writer.write_all(b"{incomplete").await;
                        return;
                    }
                    ReleaseBehavior::Hang => continue,
                    ReleaseBehavior::Legacy => {}
                }
                out.push(line(
                    &session,
                    "shutdown_ack",
                    json!({"observed": true}),
                    &[("in_reply_to", id.into())],
                ));
            }
            _ => {}
        }
        let early = behavior.release == ReleaseBehavior::Early && command["kind"] == "execute";
        for bytes in out {
            if writer.write_all(&bytes).await.is_err() {
                return;
            }
        }
        if early {
            record.early_release_sent.fetch_add(1, Ordering::SeqCst);
        }
    }
}
