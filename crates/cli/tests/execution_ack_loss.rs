//! `WE-S15` (E level, `WE-P11.1`): a lost `authorize_execution`
//! acknowledgement after commit is recovered by repeating
//! `auth authorize --execution-access`. The `test-support` execution host
//! withholds exactly one committed authorization reply.
//!
//! Requires `DISSECT3D_TEST_EXECUTION_ENGINE` (`execution_test_host`) and
//! `DISSECT3D_TEST_EXECUTION_TOOL` (`execution_fixture_tool`); the test fails,
//! never skips, when either is missing.
#![expect(
    clippy::unwrap_used,
    reason = "integration test helpers; engineering.md Rule 6 permits unwrap in test setup"
)]

use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MESH: &[u8] = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\n";
const TERMINAL: [&str; 5] = ["succeeded", "partial", "failed", "canceled", "interrupted"];

/// The host is killed and reaped on drop, including on assertion failure.
struct Host(Child);

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn required(name: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(name)
            .unwrap_or_else(|| panic!("{name} must name the built test-support executable")),
    );
    assert!(
        path.is_absolute() && path.is_file(),
        "{name} must be an absolute path to an existing file"
    );
    path
}

/// `execution_fixture_tool prepare` with the worker (and, on Unix, the
/// guardian) built next to it.
fn prepare(tool: &Path, data: &Path) {
    let examples = tool.parent().unwrap();
    let worker = examples.join(format!(
        "execution_fixture_worker{}",
        std::env::consts::EXE_SUFFIX
    ));
    assert!(worker.is_file(), "execution_fixture_worker must be built");
    let mut command = Command::new(tool);
    command
        .arg("prepare")
        .arg("--data-root")
        .arg(data)
        .arg("--worker")
        .arg(&worker);
    if cfg!(unix) {
        let guardian = examples.parent().unwrap().join("dissect3d-worker-guardian");
        assert!(
            guardian.is_file(),
            "dissect3d-worker-guardian must be built"
        );
        command.arg("--guardian").arg(guardian);
    }
    let status = command.status().unwrap();
    assert!(status.success(), "execution fixture preparation failed");
}

fn start_host(engine: &Path, data: &Path) -> Host {
    let mut host = Host(
        Command::new(engine)
            .arg("--data-root")
            .arg(data)
            .arg("--drop-authorization-acks")
            .arg("1")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let endpoint = data.join("run").join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if endpoint.is_file()
            && let Ok(root) = OwnedRoot::open(data, RootPurpose::EngineData)
            && dissect3d_connection::verify_engine(&root, Duration::from_millis(250)).is_ok()
        {
            return host;
        }
        assert!(
            host.0.try_wait().unwrap().is_none(),
            "execution test host exited before readiness"
        );
        assert!(
            Instant::now() < deadline,
            "execution test host readiness deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run one CLI command with `--json`; returns the exit code and envelope.
fn cli(profile: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .args(args)
        .arg("--json")
        .arg("--non-interactive")
        .env("DISSECT3D_CONFIG_FILE", profile)
        .env_remove("DISSECT3D_OUTPUT")
        .output()
        .unwrap();
    let envelope = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{args:?} printed no JSON envelope (exit {:?})",
            output.status.code()
        )
    });
    (output.status.code().unwrap(), envelope)
}

fn cli_ok(profile: &Path, args: &[&str]) -> Value {
    let (code, envelope) = cli(profile, args);
    assert_eq!(code, 0, "{args:?}: {envelope}");
    envelope
}

struct ProfileState(OwnedRoot);

impl ProfileState {
    fn open(profile: &Path) -> Self {
        let mut path = profile.as_os_str().to_os_string();
        path.push(".state");
        Self(OwnedRoot::open(Path::new(&path), RootPurpose::ClientConfig).unwrap())
    }

    fn read(&self, name: &str) -> Vec<u8> {
        self.0
            .read_file(&RelativePath::parse(name).unwrap(), 16_384)
            .unwrap()
    }

    fn pending_authorization(&self) -> Value {
        serde_json::from_slice(&self.read("execution-authorization.json")).unwrap()
    }
}

#[test]
fn lost_authorization_ack_is_recovered_by_repeating_authorize() {
    let engine = required("DISSECT3D_TEST_EXECUTION_ENGINE");
    let tool = required("DISSECT3D_TEST_EXECUTION_TOOL");
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("engine");
    let profile = temp.path().join("client.json");
    let mesh = temp.path().join("tetra.obj");
    std::fs::write(&mesh, MESH).unwrap();

    prepare(&tool, &data);
    let _host = start_host(&engine, &data);
    cli_ok(
        &profile,
        &[
            "config",
            "set",
            "connection.data_root",
            data.to_str().unwrap(),
        ],
    );
    let setup = cli_ok(&profile, &["auth", "setup", "--submission-access"]);
    let client_id = setup["data"]["client_id"].as_str().unwrap().to_owned();

    // An owned record that exists before execution access is granted.
    let mesh_input = format!("mesh={}", mesh.to_str().unwrap());
    let submitted = cli_ok(
        &profile,
        &[
            "jobs",
            "submit",
            "--model",
            "test.mesh-copy@fixture-r2",
            "--runtime",
            "test.cpu@fixture-r2",
            "--variant",
            "fixture",
            "--task",
            "dissect3d.test.mesh-copy",
            "--task-version",
            "1.0",
            "--input",
            &mesh_input,
        ],
    );
    let job_id = submitted["data"]["job_id"].as_str().unwrap().to_owned();
    let (code, refused) = cli(&profile, &["jobs", "cancel", &job_id]);
    assert_eq!(
        code, 4,
        "cancel must need execution access first: {refused}"
    );

    let state = ProfileState::open(&profile);
    let token_before = state.read("credential.json");

    // 1. The committed authorization's reply is lost: exit 19, pending record kept.
    let (code, uncertain) = cli(&profile, &["auth", "authorize", "--execution-access"]);
    assert_eq!(code, 19, "{uncertain}");
    assert_eq!(uncertain["error"]["category"], "setup_uncertain");
    let pending = state.pending_authorization();
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["client_id"], client_id.as_str());
    let authorization_id = pending["authorization_id"].as_str().unwrap().to_owned();

    // 2. The credential token is untouched.
    assert!(
        state.read("credential.json") == token_before,
        "credential bytes changed after the lost acknowledgement"
    );

    // 3. Repeating replays the one committed authorization natively.
    let recovered = cli_ok(&profile, &["auth", "authorize", "--execution-access"]);
    let receipt = &recovered["data"];
    assert_eq!(receipt["client_id"], client_id.as_str());
    assert_eq!(receipt["authorization_id"], authorization_id.as_str());
    assert_eq!(receipt["grant_policy"], "execution-v1");
    assert_eq!(receipt["replayed"], true);

    // 4. The earlier record stays owned by the same client.
    let shown = cli_ok(&profile, &["jobs", "show", &job_id]);
    assert_eq!(shown["data"]["job_id"], job_id.as_str());

    // 5. `jobs.cancel` is now granted.
    cli_ok(&profile, &["jobs", "cancel", &job_id]);

    // 6. A third authorize is idempotent.
    let repeated = cli_ok(&profile, &["auth", "authorize", "--execution-access"]);
    assert_eq!(repeated["data"]["client_id"], client_id.as_str());
    assert_eq!(
        repeated["data"]["authorization_id"],
        authorization_id.as_str()
    );
    assert_eq!(repeated["data"]["grant_policy"], "execution-v1");
    assert_eq!(repeated["data"]["replayed"], true);
    assert_eq!(
        repeated["data"]["granted_operations"],
        receipt["granted_operations"]
    );

    // Let the attempt end before the host is killed, so no worker is orphaned.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let shown = cli_ok(&profile, &["jobs", "show", &job_id]);
        if TERMINAL.iter().any(|t| shown["data"]["state"] == *t) {
            break;
        }
        assert!(Instant::now() < deadline, "job did not end: {shown}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
