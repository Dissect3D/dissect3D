//! WE-S21 (WE-005, CT-WORKER §3 as amended by CR-WK-01, user decision
//! 2026-12-01) through real engine processes on macOS, which has no tested
//! owner-death subtree containment: restart may confirm an earlier worker's
//! cleanup only from the guardian's durable `CLEAN` verdict bound to the
//! attempt's recorded session nonce (`guardian_clean_verdict`). A missing
//! verdict leaves a visible cleanup fault whose holds keep conflicting work
//! from dispatching. Expectations come from the contract, not production code.
//! Scenarios (c) FAULT verdict and (d) nonce mismatch are specified in
//! `test-cases.md` and not exercised here. Evidence is the host it ran on.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
#![expect(
    clippy::disallowed_methods,
    reason = "Fault and migration tests open the SQLite file directly to plant or inspect states \
              the store API cannot express; production opens only via store/schema.rs"
)]
use super::execution_routes_tests::{enroll, submit, terminal, wait};
use super::fixture_attempts_tests::worker_launch;
use super::launch_identity::decode;
use super::*;
use crate::execution_fixture::preparation::prepare;
use dissect3d_platform::{ProcessIdentity, RootPurpose, WorkerIdentity, process_matches};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

fn host_binary() -> PathBuf {
    let path = std::env::current_exe()
        .unwrap()
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("examples")
        .join(format!(
            "execution_test_host{}",
            std::env::consts::EXE_SUFFIX
        ));
    assert!(
        path.is_file(),
        "BLOCKED: cargo build -p dissect3d-engine --examples --features test-support"
    );
    path
}

/// The engine host process; killed and reaped on drop so a panicking test
/// never leaves an orphaned host behind.
struct Host(Child);
impl Host {
    /// SIGKILL the host (the fault injection) and reap it.
    fn kill(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A prepared r2 root with one enrolled, execution-authorized client.
fn prepared() -> (tempfile::TempDir, PathBuf, (ClientId, [u8; 32])) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine");
    prepare(&path, &worker_launch()).unwrap();
    let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let identity = store.identity().unwrap();
    let client = enroll(&store, &identity, 0x32);
    drop(store);
    (dir, path, client)
}

/// Start the host and connect once it published its endpoint.
async fn start(path: &Path, (client, secret): &(ClientId, [u8; 32])) -> (Host, Client) {
    let endpoint = path.join("run/endpoint.json");
    let _ = std::fs::remove_file(&endpoint);
    let mut host = Host(
        Command::new(host_binary())
            .arg("--data-root")
            .arg(path)
            .spawn()
            .unwrap(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !endpoint.is_file() {
        assert!(
            host.0.try_wait().unwrap().is_none(),
            "host exited at startup"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "host startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let root = OwnedRoot::open(path, RootPurpose::EngineData).unwrap();
    let discovery = dissect3d_connection::verify_engine(&root, Duration::from_secs(5))
        .unwrap()
        .discovery;
    let api = Client::new(
        ConnectionMaterial::new(
            discovery.base_url,
            discovery.installation_id,
            discovery.instance_id,
            client.clone(),
            discovery.trust_anchor_der,
            discovery.trust_anchor_sha256.try_into().unwrap(),
            SecretToken::new(secret.to_vec()).unwrap(),
        ),
        ClientLimits::default(),
    )
    .unwrap();
    (host, api)
}

/// The recorded launch identity of the job's attempt.
fn recorded(path: &Path, job: &JobId) -> WorkerIdentity {
    let json: String = Connection::open(path.join(DATABASE_NAME))
        .unwrap()
        .query_row(
            "SELECT native_identity_json FROM job_attempts WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    decode(&json).unwrap()
}

/// Whether any recorded member of the worker tree is still alive.
fn alive(identity: &WorkerIdentity) -> bool {
    std::iter::once(&identity.process)
        .chain(identity.guardian.as_ref())
        .any(|member| process_matches(member).unwrap())
}

/// Wait until no recorded member of the tree is alive.
fn gone(identity: &WorkerIdentity) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while alive(identity) {
        assert!(
            std::time::Instant::now() < deadline,
            "a recorded member outlived the bound"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Send a signal to one verified recorded member.
fn signal(member: &ProcessIdentity, name: &str) {
    assert!(
        process_matches(member).unwrap(),
        "member is the recorded one"
    );
    let status = Command::new("kill")
        .args([name, &member.pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// SIGKILL a recorded member if it still matches; a member already gone (or
/// an unreaped zombie awaiting reparenting) is fine, `gone` bounds the rest.
fn kill_if_recorded(member: &ProcessIdentity) {
    if process_matches(member).unwrap_or(false) {
        let _ = Command::new("kill")
            .args(["-KILL", &member.pid.to_string()])
            .status();
    }
}

/// A held real worker is running; return the engine host, API and tree.
async fn held_worker(
    path: &Path,
    client: &(ClientId, [u8; 32]),
    key: &str,
) -> (Host, Client, JobId, WorkerIdentity) {
    let (host, api) = start(path, client).await;
    let (held, _) = submit(
        &api,
        key,
        serde_json::json!({"hold_before_candidate": true}),
    )
    .await;
    wait(&api, &held.job_id, |s| s.summary.phase == "executing").await;
    let tree = recorded(path, &held.job_id);
    assert!(alive(&tree), "the worker runs before the engine dies");
    assert!(
        tree.guardian.is_some(),
        "macOS workers run under a guardian"
    );
    (host, api, held.job_id, tree)
}

/// WE-S21 (a): the guardian finishes its own cleanup after engine death and
/// leaves its CLEAN verdict; restart confirms with `guardian_clean_verdict`,
/// never `owner_death_containment`, and the freed slot runs new work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn macos_restart_confirms_cleanup_only_from_the_guardian_clean_verdict() {
    let (_dir, path, client) = prepared();
    let (mut host, _api, job, tree) = held_worker(&path, &client, "verdict-clean").await;
    host.kill();
    gone(&tree);

    let (mut host, api) = start(&path, &client).await;
    let restarted = api.execution_job(&job).await.unwrap();
    assert_eq!(restarted.summary.state, ExecutionJobState::Interrupted);
    assert_eq!(restarted.summary.cleanup.status, CleanupStatus::Confirmed);
    assert_eq!(
        restarted.summary.cleanup.reason.as_deref(),
        Some("guardian_clean_verdict"),
        "macOS has no tested owner-death containment; only the guardian's verdict confirms"
    );
    let (fresh, _) = submit(&api, "verdict-clean-fresh", serde_json::json!({})).await;
    let done = tokio::time::timeout(
        Duration::from_secs(120),
        wait(&api, &fresh.job_id, terminal),
    )
    .await
    .unwrap();
    assert_eq!(done.summary.state, ExecutionJobState::Succeeded);
    host.kill();
}

/// WE-S21 (b): the guardian is frozen before engine death and then killed, so
/// it never writes a verdict. The guardian leads its own process group
/// (`POSIX_SPAWN_SETPGROUP`); when the engine dies that group is orphaned with
/// a stopped member, so the kernel may already have ended it with SIGHUP (then
/// SIGCONT) before it runs again; either way no verdict is written. Absence of
/// every recorded member is not
/// confirmation on macOS: restart leaves a cleanup fault, and its retained
/// hold keeps the single fixture CPU slot from dispatching fresh work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn macos_restart_without_a_guardian_verdict_keeps_a_cleanup_fault_and_its_holds() {
    let (_dir, path, client) = prepared();
    let (mut host, _api, job, tree) = held_worker(&path, &client, "verdict-missing").await;
    let guardian = tree.guardian.clone().unwrap();
    signal(&guardian, "-STOP");
    host.kill();
    kill_if_recorded(&guardian);
    kill_if_recorded(&tree.process);
    gone(&tree);

    let (mut host, api) = start(&path, &client).await;
    let restarted = api.execution_job(&job).await.unwrap();
    assert_eq!(restarted.summary.state, ExecutionJobState::Interrupted);
    assert_eq!(
        restarted.summary.cleanup.status,
        CleanupStatus::Fault,
        "no durable CLEAN verdict exists, so restart must not confirm cleanup"
    );
    assert_ne!(
        restarted.summary.cleanup.reason.as_deref(),
        Some("owner_death_containment")
    );
    let (fresh, _) = submit(&api, "verdict-missing-fresh", serde_json::json!({})).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let blocked = api.execution_job(&fresh.job_id).await.unwrap();
    assert_eq!(
        blocked.summary.state,
        ExecutionJobState::Queued,
        "the faulted attempt's hold keeps conflicting work from dispatching"
    );
    host.kill();
}
