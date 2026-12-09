//! Real CLI over pinned HTTPS with scripted preparation and execution replies.
//! The live preparation fixture separately checks engine-owned activation.

use super::cli_results::{CLIENT, INSTALLATION, command_with_peer};
use super::*;
use serde_json::{Value, json};
use std::sync::Mutex;

const SUPPORT: &str = "test.mesh-copy@fixture-r2";
const RUNTIME: &str = "test.cpu@fixture-r2";
const MODEL_ID: &str = "mdl_1111111111111111111111111111111111111111111111111111111111111111";
const RUNTIME_ID: &str = "rtp_2222222222222222222222222222222222222222222222222222222222222222";
const OP: &str = "op_33333333333333333333333333333333";
const INPUT: &str = "inp_11111111111111111111111111111111";
const JOB: &str = "job_22222222222222222222222222222222";
const TASK: &str = "dissect3d.test.mesh-copy";
const REALIZATION: &str = "fixture-realization";

fn capabilities(instance: InstanceId) -> Value {
    let mut info: Value = serde_json::from_slice(info().response.as_ref().unwrap()).unwrap();
    info["installation_id"] = json!(INSTALLATION);
    info["instance_id"] = json!(instance);
    let grants = info["granted_operations"].as_array_mut().unwrap();
    grants.extend([json!("models.prepare"), json!("operation.show_own")]);
    info["preparation"] = json!({
        "contract_version": "prep-1.0",
        "supported_kinds": ["models.prepare", "models.verify", "runtimes.prepare", "runtimes.verify"],
        "supported_provisioners": [],
        "offline_isolation_status": "ready"
    });
    info["discovery"] = json!({
        "version": "1.0",
        "authorization_grant": "engine.info",
        "operations": ["models.list", "models.show", "runtimes.list", "runtimes.show", "tasks.list", "tasks.show"]
    });
    info
}

fn detail(item: Value) -> Value {
    json!({"api_version":"1.0", "catalog_revision":"f".repeat(64), "item":item})
}

fn model(active: bool) -> Value {
    let realization = active.then_some(REALIZATION);
    detail(json!({
        "id": MODEL_ID, "support_ref": SUPPORT, "description": "controlled", "test_only": true,
        "declaration": {}, "schemas": [],
        "observations": [{
            "scope":"selection",
            "selection":{"support_ref":SUPPORT,"task":{"id":TASK,"version":"1.0"},"runtime_ref":RUNTIME,"variant":"fixture"},
            "observed_at_ms":1,
            "evidence":{"status":"unknown","ids":[],"limitations":[]},
            "tested_profiles":[],
            "installation":{"status":if active {"installed"} else {"absent"},"realization":realization},
            "readiness":{"status":if active {"ready"} else {"not_checked"},"freshness":if active {"fresh"} else {"stale"},
                "check_id":null,"configuration_id":null,"checked_at_ms":null,"fingerprint":null,
                "findings":[],"invalidation_reasons":[]},
            "eligibility":{"status":"unknown","blockers":[],"unknowns":[]},
            "execution_authorization":{"status":"allowed","evaluation_required":false,"reasons":[]}
        }]
    }))
}

#[derive(Clone, Copy)]
enum Outcome {
    Activated,
    Failed,
    TimedOut,
    #[cfg(unix)]
    Detached,
    #[cfg(unix)]
    PhaseTwoInterrupted,
    #[cfg(unix)]
    ReconnectInterrupted,
}

impl Outcome {
    fn stall_reconnect(self) -> bool {
        #[cfg(unix)]
        if matches!(self, Self::ReconnectInterrupted) {
            return true;
        }
        false
    }
}

#[cfg(unix)]
async fn interrupt(child: tokio::sync::oneshot::Receiver<u32>) {
    let pid = child.await.unwrap();
    assert!(
        std::process::Command::new("/bin/kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
}

async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    instance: InstanceId,
    outcome: Outcome,
    trace: Arc<Mutex<Vec<&'static str>>>,
    child_id: tokio::sync::oneshot::Receiver<u32>,
    reconnect_started: tokio::sync::oneshot::Receiver<()>,
) -> usize {
    #[cfg(unix)]
    let (mut child_id, mut reconnect_started) = (Some(child_id), Some(reconnect_started));
    #[cfg(not(unix))]
    let _ = (child_id, reconnect_started);
    let info = capabilities(instance);
    let target = json!({"kind":"model","selector":MODEL_ID,"runtime_selector":RUNTIME_ID,"variant":"fixture"});
    let job: Value = serde_json::from_slice(include_bytes!(
        "../../../api/tests/fixtures/execution-snapshot.json"
    ))
    .unwrap();
    let mut active = false;
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = tls.accept(socket).await.unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        let end = loop {
            let n = socket.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buffer[..n]);
            assert!(bytes.len() <= 16_384);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let headers = String::from_utf8(bytes[..end].to_vec())
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.contains(&format!(
            "\r\nauthorization: bearer {CLIENT}.{}\r\n",
            "5a".repeat(32)
        )));
        let length = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length: ")
                    .map(|value| value.parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        assert!(length < 16_384);
        while bytes.len() - end < length {
            let n = socket.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buffer[..n]);
        }
        let line = headers.lines().next().unwrap();
        let mut request = line.split_whitespace();
        let method = request.next().unwrap();
        let path = request.next().unwrap().split('?').next().unwrap();
        #[cfg(unix)]
        if matches!(outcome, Outcome::PhaseTwoInterrupted)
            && (method, path) == ("get", "/v1/info")
            && trace.lock().unwrap().last() == Some(&"model-ready")
        {
            trace.lock().unwrap().push("negotiate");
            interrupt(child_id.take().unwrap()).await;
            return std::future::pending().await;
        }
        let (status, reply, step) = match (method, path) {
            ("get", "/v1/info") => (200, info.clone(), None),
            ("get", "/v1/models/test.mesh-copy%40fixture-r2") => (
                200,
                model(active),
                Some(if active { "model-ready" } else { "model" }),
            ),
            ("get", "/v1/runtimes/test.cpu%40fixture-r2") => (
                200,
                detail(json!({
                    "id":RUNTIME_ID,"runtime_ref":RUNTIME,"description":"controlled","test_only":true,"declaration":{},"observations":[]
                })),
                Some("runtime"),
            ),
            ("post", "/v1/operations") => {
                assert!(headers.contains("\r\nidempotency-key: prep-"));
                let body: Value = serde_json::from_slice(&bytes[end..]).unwrap();
                assert_eq!(body["kind"], "models.prepare");
                assert_eq!(body["target"], target);
                (
                    201,
                    json!({"api_version":"1.0","accepted":true,"operation_id":OP,"target":target,"state":"queued","replayed":false}),
                    Some("prepare"),
                )
            }
            ("get", path) if path == format!("/v1/operations/{OP}") => {
                let (state, phase, error) = match outcome {
                    Outcome::Activated => {
                        active = true;
                        ("succeeded", "activated", None)
                    }
                    Outcome::Failed => ("failed", "failed", Some("integrity_check_failed")),
                    Outcome::TimedOut => ("running", "staging", None),
                    #[cfg(unix)]
                    Outcome::Detached => {
                        trace.lock().unwrap().push("poll");
                        interrupt(child_id.take().unwrap()).await;
                        return std::future::pending().await;
                    }
                    #[cfg(unix)]
                    Outcome::ReconnectInterrupted => {
                        trace.lock().unwrap().push("poll");
                        let body = serde_json::to_vec(&json!({
                            "api_version":"1.0","error":{"code":"engine_recovering","message":"recovering",
                            "correlation_id":"corr_11111111111111111111111111111111","retryable":true}
                        })).unwrap();
                        write_reply(&mut socket, 503, &body).await;
                        reconnect_started.take().unwrap().await.unwrap();
                        trace.lock().unwrap().push("rediscover");
                        interrupt(child_id.take().unwrap()).await;
                        return std::future::pending().await;
                    }
                    #[cfg(unix)]
                    Outcome::PhaseTwoInterrupted => {
                        active = true;
                        ("succeeded", "activated", None)
                    }
                };
                (
                    200,
                    json!({
                        "api_version":"1.0","operation_id":OP,"kind":"models.prepare","target":target,
                        "state":state,"phase":phase,"created_at_ms":1,"updated_at_ms":2,
                        "error":error,"findings":[],"active_realization_id":active.then_some(REALIZATION),"progress":null
                    }),
                    Some("poll"),
                )
            }
            ("post", "/v1/inputs") => {
                assert!(active && headers.contains("\r\ndissect3d-job-contract: we-0.1\r\n"));
                let mut receipt = job["resolved"]["inputs"]["mesh"][0].clone();
                receipt["api_version"] = json!("1.0");
                receipt["complete"] = json!(true);
                receipt["completed_at_ms"] = json!(1);
                receipt["expires_at_ms"] = json!(2);
                assert_eq!(length, 64);
                (201, receipt, Some("input"))
            }
            ("post", "/v1/jobs") => {
                assert!(active && headers.contains("\r\ndissect3d-job-contract: we-0.1\r\n"));
                assert!(headers.contains("\r\nidempotency-key: "));
                let body: Value = serde_json::from_slice(&bytes[end..]).unwrap();
                assert_eq!(body["support_ref"], SUPPORT);
                assert_eq!(body["task"], json!({"id":TASK,"version":"1.0"}));
                assert_eq!(body["runtime_ref"], RUNTIME);
                assert_eq!(body["variant"], "fixture");
                assert_eq!(body["inputs"]["mesh"][0]["input_id"], INPUT);
                (
                    201,
                    json!({"api_version":"1.0","job_contract":"we-0.1","accepted":true,"job_id":JOB,
                    "replayed":false,"acceptance_sequence":1,"snapshot_revision":1,"resolved":job["resolved"],"retry_of":null}),
                    Some("job"),
                )
            }
            ("get", path) if path == format!("/v1/jobs/{JOB}") => {
                (200, job.clone(), Some("job-status"))
            }
            _ => panic!("unexpected request {line}"),
        };
        if let Some(step) = step {
            trace.lock().unwrap().push(step);
        }
        let body = serde_json::to_vec(&reply).unwrap();
        write_reply(&mut socket, status, &body).await;
        if step == Some("job-status") {
            return trace.lock().unwrap().len();
        }
    }
}

async fn write_reply(
    socket: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    status: u16,
    body: &[u8],
) {
    socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    socket.write_all(body).await.unwrap();
}

async fn guided(outcome: Outcome) -> (std::process::Output, Vec<&'static str>) {
    let input_dir = tempfile::tempdir().unwrap();
    let mesh = input_dir.path().join("mesh.obj");
    std::fs::write(&mesh, [b'm'; 64]).unwrap();
    let input = format!("mesh={}", mesh.display());
    let trace = Arc::new(Mutex::new(Vec::new()));
    let events = trace.clone();
    let timeout = if outcome.stall_reconnect() {
        "10000"
    } else {
        "1000"
    };
    let output = command_with_peer(
        &[
            "--json",
            "run",
            "--prepare",
            "--allow-network-prepare",
            "--model",
            SUPPORT,
            "--task",
            TASK,
            "--task-version",
            "1.0",
            "--input",
            &input,
            "--observe-timeout-ms",
            timeout,
            "--connect-timeout-ms",
            "10000",
        ],
        outcome.stall_reconnect(),
        move |listener, tls, instance, child_id, reconnect_started| {
            serve(
                listener,
                tls,
                instance,
                outcome,
                events,
                child_id,
                reconnect_started,
            )
        },
    )
    .await;
    let trace = trace.lock().unwrap().clone();
    (output, trace)
}

#[tokio::test]
async fn guided_run_submits_once_after_activation_and_reports_both_ids() {
    let (output, trace) = guided(Outcome::Activated).await;
    assert_eq!(
        trace,
        [
            "model",
            "runtime",
            "prepare",
            "poll",
            "model-ready",
            "model-ready",
            "input",
            "job",
            "job-status"
        ],
        "{output:?}"
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["cli_output_version"], "1.0");
    assert_eq!(result["operation_id"], OP);
    assert_eq!(result["job_id"], JOB);
    assert_eq!(result["accepted"], true);
}

#[tokio::test]
async fn accepted_preparation_failure_or_timeout_never_posts_inputs_or_jobs() {
    for (outcome, exit, category) in [
        (Outcome::Failed, 19, "operation_failed"),
        (Outcome::TimedOut, 14, "observation_timeout"),
    ] {
        let (output, trace) = guided(outcome).await;
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        assert!(
            trace.starts_with(&["model", "runtime", "prepare", "poll"]),
            "{trace:?}"
        );
        assert!(trace[3..].iter().all(|step| *step == "poll"), "{trace:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["data"]["run_phase"], "preparation");
        assert_eq!(result["error"]["category"], category);
        assert_eq!(result["operation_id"], OP);
        assert_eq!(result["accepted"], false);
        assert!(result.get("job_id").is_none());
        if exit == 14 {
            assert_eq!(result["observation"]["end_reason"], "observation_timeout");
            assert_eq!(result["observation"]["stale"], true);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_during_guided_observation_and_handoff_never_posts_a_job() {
    use std::time::{Duration, Instant};
    for (outcome, event, category) in [
        (Outcome::Detached, "poll", "observation_interrupted"),
        (
            Outcome::ReconnectInterrupted,
            "rediscover",
            "observation_interrupted",
        ),
        (Outcome::PhaseTwoInterrupted, "negotiate", "interrupted"),
    ] {
        let started = Instant::now();
        let (output, trace) = guided(outcome).await;
        assert_eq!(trace.last(), Some(&event), "{output:?}");
        assert_eq!(output.status.code(), Some(18), "{output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "interrupt waited on a held native probe"
        );
        assert!(
            !trace.iter().any(|event| matches!(*event, "input" | "job")),
            "{trace:?}"
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["error"]["category"], category);
        assert_eq!(result["operation_id"], OP);
        assert_eq!(result["accepted"], false);
        assert!(result.get("job_id").is_none());
    }
}
