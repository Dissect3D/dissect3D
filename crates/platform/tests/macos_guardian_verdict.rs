//! WE-P02.1 (WE-005, CR-WK-01): the Darwin guardian's durable cleanup
//! verdict through real processes. An "owner" process (this test binary,
//! re-executed) launches a worker under the guardian with a verdict folder
//! inside a test-owned root and is then killed, standing in for engine
//! death. Restart evidence is `reconcile_survivors` followed by
//! `confirm_guardian_verdict`. Native-only: cross-checking compiles this
//! target empty. Evidence is the host it ran on.
#![cfg_attr(
    target_os = "macos",
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers; engineering.md Rule 6 permits unwrap in test setup"
    )
)]
#![cfg(target_os = "macos")]
use dissect3d_platform::{
    OwnedRoot, ProcessIdentity, RelativePath, RootPurpose, VerdictRejection, WorkerCommand,
    WorkerIdentity, WorkerProcess, confirm_guardian_verdict, process_matches, reconcile_survivors,
};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const OWNER_ENV: &str = "D3D_VERDICT_OWNER_ROOT";
const WORKER_ENV: &str = "D3D_VERDICT_WORKER";
const ENTRY_ENV: &str = "D3D_VERDICT_ENTRY";
const ATTEMPT: &str = "attempts/att_0123456789abcdef0123456789abcdef";
const NONCE: [u8; 16] = [0x5a; 16];
/// Harness bound for helper processes that are never stopped otherwise.
const HELPER_LIFETIME: Duration = Duration::from_secs(120);

/// Worker entry: optionally forks a sleeper, records that it is running
/// (after any fork), then holds until killed. A no-op in a normal test run.
#[test]
fn verdict_worker_helper() {
    let Some(mode) = std::env::var_os(WORKER_ENV) else {
        return;
    };
    let sleeper = (mode == "fork").then(|| Command::new("/bin/sleep").arg("60").spawn().unwrap());
    if let Some(entry) = std::env::var_os(ENTRY_ENV) {
        std::fs::write(entry, b"entered").unwrap();
    }
    std::thread::sleep(HELPER_LIFETIME);
    if let Some(mut sleeper) = sleeper {
        let _ = sleeper.kill();
        let _ = sleeper.wait();
    }
}

/// Owner entry: launches the worker with a verdict folder, prints the
/// recorded identity and holds the worker until killed. A no-op otherwise.
#[test]
fn verdict_owner_helper() {
    let Some(root) = std::env::var_os(OWNER_ENV) else {
        return;
    };
    let mode = std::env::var(WORKER_ENV).unwrap();
    let root = OwnedRoot::open(Path::new(&root), RootPurpose::EngineData).unwrap();
    let entry = std::env::var_os(ENTRY_ENV).map(PathBuf::from);
    let worker = launch(Some(&root), &mode, entry.as_deref());
    let identity = worker.identity();
    let guardian = identity.guardian.unwrap();
    println!(
        "IDENTITY {} {} {} {}",
        identity.process.pid, identity.process.start_marker, guardian.pid, guardian.start_marker
    );
    std::thread::sleep(HELPER_LIFETIME);
    drop(worker);
}

fn launch(verdict_root: Option<&OwnedRoot>, mode: &str, entry: Option<&Path>) -> WorkerProcess {
    let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
    command.args = vec![
        "--exact".into(),
        "verdict_worker_helper".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
    ];
    command.guardian = Some(env!("CARGO_BIN_EXE_dissect3d-worker-guardian").into());
    command.environment = vec![(WORKER_ENV.into(), mode.into())];
    if let Some(entry) = entry {
        command
            .environment
            .push((ENTRY_ENV.into(), entry.as_os_str().into()));
    }
    if let Some(root) = verdict_root {
        command
            .guardian_verdict_directory(root, &attempt())
            .unwrap();
    }
    WorkerProcess::launch(command, NONCE).unwrap()
}

fn attempt() -> RelativePath {
    RelativePath::parse(ATTEMPT).unwrap()
}

/// A private root with an empty private attempt folder.
fn root() -> (tempfile::TempDir, PathBuf, OwnedRoot) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("root");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    root.ensure_private_directory(&attempt()).unwrap();
    (dir, path, root)
}

/// The owner process; killed and reaped on drop so a failing test never
/// leaves it behind.
struct Owner(Child);
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Recorded members are SIGKILLed on drop if they still match.
struct Tree(WorkerIdentity);
impl Drop for Tree {
    fn drop(&mut self) {
        for member in members(&self.0) {
            kill_if_recorded(member);
        }
    }
}

fn members(identity: &WorkerIdentity) -> impl Iterator<Item = &ProcessIdentity> {
    std::iter::once(&identity.process).chain(identity.guardian.as_ref())
}

/// Start an owner, read the identity it recorded, and wait until its worker
/// is running (and, in "fork" mode, has forked).
fn owner(root: &Path, mode: &str) -> (Owner, Tree) {
    let entry = root.with_file_name("entry");
    let mut child = Owner(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "verdict_owner_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(OWNER_ENV, root)
            .env(WORKER_ENV, mode)
            .env(ENTRY_ENV, &entry)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            // libtest may print "test <name> ... " on the same line first.
            if let Some((_, rest)) = line.split_once("IDENTITY ") {
                let _ = send.send(rest.to_owned());
                break;
            }
        }
    });
    let line = receive.recv_timeout(Duration::from_secs(20)).unwrap();
    let fields: Vec<&str> = line.split(' ').collect();
    let [pid, marker, guardian_pid, guardian_marker] = fields.as_slice() else {
        panic!("identity line: {line}");
    };
    let identity = WorkerIdentity {
        process: ProcessIdentity {
            pid: pid.parse().unwrap(),
            start_marker: (*marker).into(),
        },
        guardian: Some(ProcessIdentity {
            pid: guardian_pid.parse().unwrap(),
            start_marker: (*guardian_marker).into(),
        }),
        session_nonce: NONCE,
    };
    assert!(members(&identity).all(|m| process_matches(m).unwrap()));
    let tree = Tree(identity);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !entry.exists() {
        assert!(Instant::now() < deadline, "worker never entered");
        std::thread::sleep(Duration::from_millis(5));
    }
    (child, tree)
}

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

fn kill_if_recorded(member: &ProcessIdentity) {
    if process_matches(member).unwrap_or(false) {
        let _ = Command::new("kill")
            .args(["-KILL", &member.pid.to_string()])
            .status();
    }
}

/// Wait on a condition (15 s bound) until no recorded member matches.
fn gone(identity: &WorkerIdentity) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while members(identity).any(|m| process_matches(m).unwrap()) {
        assert!(
            Instant::now() < deadline,
            "a recorded member outlived the bound"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Restart evidence for a gone tree.
fn restart_verdict(
    root: &OwnedRoot,
    identity: &WorkerIdentity,
) -> Result<WorkerIdentity, VerdictRejection> {
    let absent = reconcile_survivors(identity, Duration::from_secs(5)).unwrap();
    assert!(!absent.terminated(), "nothing was left to terminate");
    confirm_guardian_verdict(absent, root, &attempt()).map(|v| v.identity().clone())
}

fn record_path(path: &Path) -> PathBuf {
    path.join(ATTEMPT).join("guardian-verdict")
}

#[test]
fn owner_death_leaves_a_durable_clean_verdict() {
    let (_dir, path, root) = root();
    let (mut owner, tree) = owner(&path, "hold");
    owner.0.kill().unwrap();
    owner.0.wait().unwrap();
    gone(&tree.0);
    assert_eq!(restart_verdict(&root, &tree.0), Ok(tree.0.clone()));
}

#[test]
fn forking_worker_leaves_a_fault_verdict() {
    let (_dir, path, root) = root();
    let (mut owner, tree) = owner(&path, "fork");
    owner.0.kill().unwrap();
    owner.0.wait().unwrap();
    gone(&tree.0);
    assert_eq!(
        restart_verdict(&root, &tree.0),
        Err(VerdictRejection::Fault)
    );
}

#[test]
fn frozen_guardian_killed_after_owner_death_leaves_no_verdict() {
    let (_dir, path, root) = root();
    let (mut owner, tree) = owner(&path, "hold");
    let guardian = tree.0.guardian.clone().unwrap();
    signal(&guardian, "-STOP");
    owner.0.kill().unwrap();
    owner.0.wait().unwrap();
    kill_if_recorded(&guardian);
    kill_if_recorded(&tree.0.process);
    gone(&tree.0);
    assert!(
        !record_path(&path).exists(),
        "a frozen guardian wrote nothing"
    );
    assert_eq!(
        restart_verdict(&root, &tree.0),
        Err(VerdictRejection::Missing)
    );
}

#[test]
fn live_terminate_reports_clean_only_after_the_record_is_durable() {
    let (_dir, path, root) = root();
    let mut worker = launch(Some(&root), "hold", None);
    let tree = Tree(worker.identity());
    worker
        .terminate_tree(Instant::now() + Duration::from_secs(5))
        .unwrap();
    // CLEAN reached this process only after the record was renamed in place.
    let text = std::fs::read_to_string(record_path(&path)).unwrap();
    assert!(text.ends_with("verdict CLEAN\n"), "{text:?}");
    drop(worker);
    gone(&tree.0);
    assert_eq!(restart_verdict(&root, &tree.0), Ok(tree.0.clone()));
}

#[test]
fn launch_without_a_verdict_directory_writes_nothing() {
    let (_dir, path, _root) = root();
    let mut worker = launch(None, "hold", None);
    let tree = Tree(worker.identity());
    worker
        .terminate_tree(Instant::now() + Duration::from_secs(5))
        .unwrap();
    drop(worker);
    gone(&tree.0);
    assert_eq!(std::fs::read_dir(path.join(ATTEMPT)).unwrap().count(), 0);
}
