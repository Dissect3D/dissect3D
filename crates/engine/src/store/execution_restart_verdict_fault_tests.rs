//! WE-S21 (c), (d), (e) (WE-005, CT-WORKER §3 as amended by CR-WK-01;
//! WE-P02.4) through real engine processes on macOS. Every case leaves the
//! earlier attempt `interrupted` with a cleanup fault whose unreleased
//! reservation keeps any conflicting attempt from committing (unique index
//! `resource_reservation_exclusive`):
//! - (c) the guardian saw the held worker fork and recorded `FAULT`;
//! - (d) a well-formed `CLEAN` record names another session nonce;
//! - (e) a live survivor is ended at restart by its verified identity, yet
//!   with no guardian record cleanup is still not confirmed.
//!
//! Each worker carries a run-scoped token in its argv (`--skip <token>`, which
//! matches no test), so the post-checks see only this run's processes. A
//! `WorkerGuard` kills the recorded worker if a case panics before showing it
//! gone. Evidence is the host it ran on (macOS only).
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
#![expect(
    clippy::disallowed_methods,
    reason = "These tests open the SQLite file directly to inspect attempt and reservation rows \
              the store API does not expose; production opens only via store/schema.rs"
)]
use super::execution_restart_tests::{alive, recorded, start};
use super::execution_routes_tests::{enroll, submit, wait};
use super::fixture_attempts_tests::worker_launch;
use super::*;
use crate::execution::recovery::{VERDICT_FAULT, VERDICT_MISMATCH, VERDICT_MISSING};
use crate::execution_fixture::FAULT_ENV;
use crate::execution_fixture::preparation::{WorkerLaunch, prepare};
use dissect3d_platform::{
    GUARDIAN_VERDICT_FILE, GuardianVerdictKind, GuardianVerdictRecord, ProcessIdentity,
    RelativePath, RootPurpose, WorkerIdentity, process_matches,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Instant;

/// Most time from observing the held worker to starting the restarted host
/// in (e). The survivor exits by itself 120 s after its hold and restart
/// reconciliation is bounded by `SURVIVOR_TIMEOUT` (5 s), so within this bound
/// the survivor is certainly still alive when restart looks for it.
const SURVIVOR_LIVE_BOUND: Duration = Duration::from_secs(60);

/// The engine host process; killed and reaped on drop.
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

/// Kills the recorded worker on drop, only while it still matches its
/// recorded identity, so it never signals a reused pid. Disarmed once a case
/// has shown the worker gone.
struct WorkerGuard(Option<ProcessIdentity>);
impl WorkerGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Some(member) = self.0.take() {
            kill_if_recorded(&member);
        }
    }
}

/// A prepared r2 root, its enrolled client and this run's token.
struct Run {
    _dir: tempfile::TempDir,
    path: PathBuf,
    client: (ClientId, [u8; 32]),
    token: String,
}

/// Prepare with the worker launch extended by `--skip <token>` and `env`.
fn prepared_with(case: &str, env: &[(&str, &str)]) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let name = dir.path().file_name().unwrap().to_str().unwrap();
    // The leading dot of the temp name would be a regex wildcard to pgrep.
    let token = format!("we-s21-{case}-{}", name.trim_start_matches('.'));
    let path = dir.path().join("engine");
    let base = worker_launch();
    let mut args = base.args.clone();
    args.extend(["--skip".to_owned(), token.clone()]);
    let mut environment = base.environment.clone();
    environment.extend(env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
    prepare(
        &path,
        &WorkerLaunch {
            args,
            environment,
            ..base
        },
    )
    .unwrap();
    let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let identity = store.identity().unwrap();
    let client = enroll(&store, &identity, 0x33);
    drop(store);
    Run {
        _dir: dir,
        path,
        client,
        token,
    }
}

async fn start_host(run: &Run) -> (Host, Client) {
    let (child, api) = start(&run.path, &run.client).await;
    (Host(child), api)
}

/// Pids `pgrep` lists for `args` (none when it exits 1).
fn pgrep(args: &[&str]) -> Vec<u32> {
    let output = Command::new("pgrep").args(args).output().unwrap();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "pgrep {args:?} failed: {output:?}"
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.trim().parse().unwrap())
        .collect()
}

/// This run's processes: every process whose argv carries the run token.
fn run_processes(token: &str) -> Vec<u32> {
    pgrep(&["-f", token])
}

/// Members of process group `group`.
fn group_members(group: u32) -> Vec<u32> {
    pgrep(&["-g", &group.to_string()])
}

/// Wait (bounded) until `done` holds.
fn wait_for(bound: Duration, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + bound;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait until no recorded member of the tree is alive.
fn gone(identity: &WorkerIdentity) {
    wait_for(
        Duration::from_secs(15),
        "every recorded member gone",
        || !alive(identity),
    );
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

/// SIGKILL a recorded member if it still matches.
fn kill_if_recorded(member: &ProcessIdentity) {
    if process_matches(member).unwrap_or(false) {
        // A member already gone by now is fine; `gone` bounds the rest.
        let _ = Command::new("kill")
            .args(["-KILL", &member.pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn attempt_id(path: &Path, job: &JobId) -> String {
    Connection::open(path.join(DATABASE_NAME))
        .unwrap()
        .query_row(
            "SELECT attempt_id FROM job_attempts WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}

fn held_reservations(path: &Path, attempt: &str) -> i64 {
    Connection::open(path.join(DATABASE_NAME))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM resource_reservations WHERE attempt_id=?1 AND released=0",
            [attempt],
            |r| r.get(0),
        )
        .unwrap()
}

/// A held real worker of this run is executing.
struct Held {
    host: Host,
    job: JobId,
    tree: WorkerIdentity,
    guard: WorkerGuard,
    held_at: Instant,
}

async fn held_worker(run: &Run, key: &str) -> Held {
    let (host, api) = start_host(run).await;
    let (held, _) = submit(
        &api,
        key,
        serde_json::json!({"hold_before_candidate": true}),
    )
    .await;
    wait(&api, &held.job_id, |s| s.summary.phase == "executing").await;
    let held_at = Instant::now();
    let tree = recorded(&run.path, &held.job_id);
    let guard = WorkerGuard(Some(tree.process.clone()));
    assert!(alive(&tree), "the worker runs before the engine dies");
    assert!(
        tree.guardian.is_some(),
        "macOS workers run under a guardian"
    );
    assert!(
        run_processes(&run.token).contains(&tree.process.pid),
        "the run token identifies this run's worker"
    );
    Held {
        host,
        job: held.job_id,
        tree,
        guard,
        held_at,
    }
}

/// The facts every case asserts after restart.
async fn assert_cleanup_fault(api: &Client, run: &Run, held: &Held, reason: &str) {
    let restarted = api.execution_job(&held.job).await.unwrap();
    assert_eq!(restarted.summary.state, ExecutionJobState::Interrupted);
    assert_eq!(
        restarted.summary.cleanup.status,
        CleanupStatus::Fault,
        "restart must not confirm cleanup"
    );
    assert_eq!(restarted.summary.cleanup.reason.as_deref(), Some(reason));
    assert_eq!(
        held_reservations(&run.path, &attempt_id(&run.path, &held.job)),
        1,
        "the faulted attempt keeps its hold, so no conflicting attempt can commit"
    );
    assert!(!alive(&held.tree), "no recorded member is alive");
}

/// WE-S21 (c): the held worker forks a child in its own process group before
/// the engine dies. The guardian kills the group but has seen the fork, so it
/// records `FAULT`; restart keeps a cleanup fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn macos_restart_with_a_fault_verdict_keeps_a_cleanup_fault() {
    let run = prepared_with("c", &[(FAULT_ENV, "fork_while_holding")]);
    let mut held = held_worker(&run, "verdict-fault").await;
    let group = held.tree.process.pid;
    wait_for(
        Duration::from_secs(10),
        "the held worker forked before engine death",
        || group_members(group).len() >= 2,
    );
    held.host.kill();
    gone(&held.tree);
    wait_for(
        Duration::from_secs(15),
        "the worker's process group is empty",
        || group_members(group).is_empty(),
    );
    held.guard.disarm();

    let (_host, api) = start_host(&run).await;
    assert_cleanup_fault(&api, &run, &held, VERDICT_FAULT).await;
    assert_eq!(run_processes(&run.token), Vec::<u32>::new());
}

/// WE-S21 (d): the guardian is frozen and killed before it writes anything;
/// a well-formed `CLEAN` record for the recorded worker but with the last
/// nonce byte flipped is planted. A record for another session never
/// confirms: restart keeps a cleanup fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn macos_restart_with_a_mismatched_clean_verdict_keeps_a_cleanup_fault() {
    let run = prepared_with("d", &[]);
    let mut held = held_worker(&run, "verdict-mismatch").await;
    let guardian = held.tree.guardian.clone().unwrap();
    signal(&guardian, "-STOP");
    held.host.kill();
    kill_if_recorded(&guardian);
    kill_if_recorded(&held.tree.process);
    gone(&held.tree);
    held.guard.disarm();

    let record = format!(
        "execution/attempts/{}/{GUARDIAN_VERDICT_FILE}",
        attempt_id(&run.path, &held.job)
    );
    assert!(
        !run.path.join(&record).exists(),
        "the frozen guardian wrote nothing"
    );
    let mut nonce = held.tree.session_nonce;
    nonce[15] ^= 0x01;
    let bytes = GuardianVerdictRecord {
        session_nonce: nonce,
        worker: held.tree.process.clone(),
        kind: GuardianVerdictKind::Clean,
    }
    .encode()
    .unwrap();
    OwnedRoot::open(&run.path, RootPurpose::EngineData)
        .unwrap()
        .write_atomic(&RelativePath::parse(record.clone()).unwrap(), &bytes)
        .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(run.path.join(&record))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the planted record is private");
    }

    let (_host, api) = start_host(&run).await;
    assert_cleanup_fault(&api, &run, &held, VERDICT_MISMATCH).await;
    assert_eq!(run_processes(&run.token), Vec::<u32>::new());
}

/// WE-S21 (e): the worker ignores control EOF (`survive_control_eof`) and the
/// guardian is frozen, then the engine dies; the orphaned-group SIGHUP ends
/// the frozen guardian (D-1), so no record exists and the worker survives.
/// Restart ends the survivor by its verified identity, and still keeps a
/// cleanup fault: termination is not a guardian verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn macos_restart_terminates_a_live_survivor_and_still_needs_a_clean_verdict() {
    let run = prepared_with("e", &[(FAULT_ENV, "survive_control_eof")]);
    let mut held = held_worker(&run, "verdict-survivor").await;
    let guardian = held.tree.guardian.clone().unwrap();
    signal(&guardian, "-STOP");
    held.host.kill();
    assert!(
        process_matches(&held.tree.process).unwrap(),
        "the worker survives its engine before restart"
    );
    assert!(
        held.held_at.elapsed() < SURVIVOR_LIVE_BOUND,
        "too slow: the survivor could exit by itself before restart reconciles it"
    );

    let (_host, api) = start_host(&run).await;
    assert_cleanup_fault(&api, &run, &held, VERDICT_MISSING).await;
    assert!(
        !process_matches(&held.tree.process).unwrap(),
        "restart ended the survivor by its verified identity"
    );
    assert_eq!(run_processes(&run.token), Vec::<u32>::new());
    held.guard.disarm();
}
