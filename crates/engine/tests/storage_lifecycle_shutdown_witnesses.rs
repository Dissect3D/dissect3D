#![cfg(all(unix, feature = "test-support"))]
#![expect(
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration harness drives a real owned engine child and inspects its durable SQLite receipts"
)]

use dissect3d_api::{
    Client, ClientId, ConnectionMaterial, DiscoveryRecord, IdempotencyKey, SecretToken, decode_json,
};
use dissect3d_engine::{CorePolicy, Store};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose};
use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;

const ENGINE: &str = env!("CARGO_BIN_EXE_dissect3d-engine");
const SHUTDOWN_WAIT: Duration = Duration::from_secs(6);

struct Barrier {
    dir: PathBuf,
}

impl Barrier {
    fn new(parent: &Path) -> Self {
        let dir = parent.join("storage-barrier");
        std::fs::create_dir(&dir).expect("create barrier directory");
        Self { dir }
    }

    fn hold(&self) {
        std::fs::write(self.dir.join("hold"), b"hold\n").expect("arm removal barrier");
    }

    fn release_path(&self) -> PathBuf {
        self.dir.join("release")
    }

    fn release(&self) {
        std::fs::write(self.release_path(), b"release\n").expect("release removal barrier");
    }

    fn wait_entered(&self, expected: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let body = std::fs::read_to_string(self.dir.join("entered")).unwrap_or_default();
            if body.trim() == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "removal barrier was not entered as {expected} (last {body:?})"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

struct EngineChild {
    child: Option<Child>,
    discovery: DiscoveryRecord,
    release_path: Option<PathBuf>,
}

impl EngineChild {
    fn spawn(root: &Path, barrier: Option<&Barrier>) -> Self {
        let mut command = Command::new(ENGINE);
        command
            .arg("--data-root")
            .arg(root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(barrier) = barrier {
            command.env("DISSECT3D_TEST_STORAGE_REMOVAL_BARRIER", &barrier.dir);
        }
        let mut child = command.spawn().expect("spawn owned engine child");
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(15);
        let discovery = loop {
            if let Ok(bytes) = std::fs::read(root.join("run/endpoint.json"))
                && let Ok(discovery) = decode_json::<DiscoveryRecord>(&bytes)
                && discovery.process.pid == pid
            {
                break discovery;
            }
            if let Some(status) = child.try_wait().expect("poll engine child") {
                panic!("engine child exited before readiness: {status}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("engine child did not publish readiness");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Self {
            child: Some(child),
            discovery,
            release_path: barrier.map(Barrier::release_path),
        }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("running child").id()
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child
            .as_mut()
            .expect("running child")
            .try_wait()
            .expect("poll engine child")
    }

    fn wait_output(mut self, timeout: Duration) -> Output {
        let mut child = self.child.take().expect("running child");
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll engine child") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("engine child did not exit within {timeout:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_end(&mut stdout);
        }
        let mut stderr = Vec::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_end(&mut stderr);
        }
        Output {
            status,
            stdout,
            stderr,
        }
    }
}

impl Drop for EngineChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(path) = &self.release_path {
                let _ = std::fs::write(path, b"release\n");
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn cli_path() -> PathBuf {
    if let Some(path) = std::env::var_os("DISSECT3D_TEST_CLI") {
        return PathBuf::from(path);
    }
    let current = std::env::current_exe().expect("current test executable");
    let debug = current
        .parent()
        .and_then(Path::parent)
        .expect("target debug directory");
    debug.join(format!("dissect3d{}", std::env::consts::EXE_SUFFIX))
}

fn run_cli(profile: &Path, args: &[&str]) -> Output {
    let cli = cli_path();
    assert!(cli.is_file(), "CLI binary missing at {}", cli.display());
    let mut command = Command::new(cli);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("DISSECT3D_") {
            command.env_remove(key);
        }
    }
    let home = profile.parent().expect("profile parent");
    command
        .args(args)
        .env("DISSECT3D_CONFIG_FILE", profile)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .output()
        .expect("run CLI binary")
}

fn assert_cli_success(output: &Output, label: &str) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{label}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn setup_profile(root: &Path, isolated: &Path) -> PathBuf {
    let profile = isolated.join("profile.json");
    let root = root.to_str().expect("UTF-8 data root");
    for (args, label) in [
        (
            vec![
                "--json",
                "--non-interactive",
                "config",
                "set",
                "connection.data_root",
                root,
            ],
            "config set data_root",
        ),
        (
            vec![
                "--json",
                "--non-interactive",
                "auth",
                "setup",
                "--execution-access",
            ],
            "auth setup",
        ),
        (
            vec![
                "--json",
                "--non-interactive",
                "auth",
                "authorize",
                "--storage-delete-access",
            ],
            "auth authorize storage-delete",
        ),
    ] {
        let output = run_cli(&profile, &args);
        assert_cli_success(&output, label);
    }
    profile
}

fn profile_credential(profile: &Path) -> (ClientId, Vec<u8>) {
    let state = PathBuf::from(format!("{}.state", profile.display()));
    let record: Value = serde_json::from_slice(
        &std::fs::read(state.join("credential.json")).expect("read profile credential"),
    )
    .expect("parse profile credential");
    let client_id = record["client_id"]
        .as_str()
        .expect("credential client_id")
        .to_owned();
    let secret_hex = record["secret_hex"]
        .as_str()
        .expect("credential secret_hex");
    assert_eq!(secret_hex.len(), 64);
    let secret = secret_hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("validated hex secret"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect();
    (ClientId::parse(client_id).expect("client id"), secret)
}

fn http_client(discovery: &DiscoveryRecord, profile: &Path) -> Client {
    let (client_id, secret) = profile_credential(profile);
    let pin: [u8; 32] = discovery
        .trust_anchor_sha256
        .clone()
        .try_into()
        .expect("trust anchor digest");
    Client::new(
        ConnectionMaterial::new(
            discovery.base_url.clone(),
            discovery.installation_id.clone(),
            discovery.instance_id.clone(),
            client_id,
            discovery.trust_anchor_der.clone(),
            pin,
            SecretToken::new(secret).expect("client secret"),
        ),
        Default::default(),
    )
    .expect("trusted API client")
}

async fn upload_input(client: &Client) -> String {
    let bytes = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n".to_vec();
    let length = bytes.len() as u64;
    let (mut writer, reader) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        writer.write_all(&bytes).await.expect("write upload bytes");
    });
    client
        .create_input(reader, length, "application/octet-stream")
        .await
        .expect("capture input")
        .identity
        .input_id
        .as_str()
        .to_owned()
}

fn database(root: &Path) -> Connection {
    Connection::open(root.join("metadata.sqlite3")).expect("open engine SQLite for inspection")
}

fn session_termination(root: &Path, instance_id: &str) -> String {
    database(root)
        .query_row(
            "SELECT termination FROM service_sessions WHERE instance_id=?1",
            [instance_id],
            |row| row.get(0),
        )
        .expect("session termination")
}

fn raw_operation(root: &Path, operation_id: &str) -> (String, String) {
    database(root)
        .query_row(
            "SELECT state, phase FROM core_operations WHERE operation_id=?1",
            [operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("durable operation")
}

fn claim_count(root: &Path) -> i64 {
    database(root)
        .query_row("SELECT count(*) FROM storage_delete_claims", [], |row| {
            row.get(0)
        })
        .expect("deletion claim count")
}

fn lease_is_free(root: &Path) -> bool {
    let owned = OwnedRoot::open(root, RootPurpose::EngineData).expect("reopen engine root");
    AuthorityLease::acquire(&owned).is_ok()
}

fn reopen_store(root: &Path) -> Store {
    let owned = OwnedRoot::open(root, RootPurpose::EngineData).expect("reopen engine root");
    let lease = AuthorityLease::acquire(&owned).expect("acquire released authority");
    Store::open(owned, lease, &CorePolicy::default()).expect("reopen Store under fresh lease")
}

fn assert_shutdown_unconfirmed(output: &Output) {
    assert!(
        !output.status.success(),
        "stalled shutdown must exit non-zero: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("shutdown_unconfirmed"),
        "expected shutdown_unconfirmed on stderr, got {stderr:?}"
    );
}

#[cfg(unix)]
fn send_interrupt(pid: u32) {
    let status = Command::new("kill")
        .arg("-INT")
        .arg(pid.to_string())
        .status()
        .expect("send native interrupt");
    assert!(status.success(), "interrupt delivery failed");
}

async fn prepare_live_deletion(
    directory: &TempDir,
) -> (PathBuf, Barrier, EngineChild, PathBuf, String, String) {
    let root = directory.path().join("engine");
    let isolated = directory.path().join("client");
    std::fs::create_dir(&isolated).expect("client directory");
    let barrier = Barrier::new(directory.path());
    barrier.hold();
    let child = EngineChild::spawn(&root, Some(&barrier));
    let profile = setup_profile(&root, &isolated);
    let client = http_client(&child.discovery, &profile);
    let input_id = upload_input(&client).await;
    let receipt = client
        .delete_input(
            input_id.clone(),
            IdempotencyKey::parse("stalled-live-delete").expect("idempotency key"),
        )
        .await
        .expect("accept live input deletion");
    let operation_id = receipt.operation_id.as_str().to_owned();
    barrier.wait_entered("input", Duration::from_secs(20));
    assert_eq!(claim_count(&root), 1);
    assert!(
        root.join("inputs/data")
            .join(format!("{input_id}.bin"))
            .is_file(),
        "input blob must still exist at the removal barrier"
    );
    assert_eq!(
        raw_operation(&root, &operation_id),
        ("queued".to_owned(), "accepted".to_owned())
    );
    (root, barrier, child, profile, input_id, operation_id)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_live_removal_signal_logs_shutdown_unconfirmed_and_exits_nonzero() {
    let directory = TempDir::new().expect("isolated root");
    let (root, barrier, mut child, _profile, input_id, operation_id) =
        prepare_live_deletion(&directory).await;
    let instance_id = child.discovery.instance_id.as_str().to_owned();
    let pid = child.pid();
    send_interrupt(pid);
    tokio::time::sleep(SHUTDOWN_WAIT).await;
    assert!(
        child.try_wait().is_none(),
        "stalled writer must keep the engine alive past the shared deadline"
    );
    assert!(
        !lease_is_free(&root),
        "authority lease must stay held until native removal quiesces"
    );
    assert_eq!(session_termination(&root, &instance_id), "active");
    assert_eq!(
        raw_operation(&root, &operation_id),
        ("queued".to_owned(), "accepted".to_owned())
    );
    barrier.release();
    let output = child.wait_output(Duration::from_secs(15));
    assert_shutdown_unconfirmed(&output);
    assert_eq!(
        session_termination(&root, &instance_id),
        "active",
        "no late clean commit after the shutdown deadline"
    );
    assert_eq!(
        raw_operation(&root, &operation_id),
        ("succeeded".to_owned(), "delete_committed".to_owned())
    );
    assert_eq!(claim_count(&root), 0);
    assert!(
        !root
            .join("inputs/data")
            .join(format!("{input_id}.bin"))
            .exists(),
        "released native writer finished durable removal"
    );
    assert!(lease_is_free(&root));
    let store = reopen_store(&root);
    assert_eq!(session_termination(&root, &instance_id), "unclean");
    let internal: (String, String) = database(&root)
        .query_row(
            "SELECT state, phase FROM internal_shutdowns WHERE instance_id=?1",
            [&instance_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("signal shutdown record");
    assert_eq!(
        internal,
        ("interrupted".to_owned(), "interrupted".to_owned())
    );
    drop(store);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_recovery_removal_signal_logs_shutdown_unconfirmed_and_exits_nonzero() {
    let directory = TempDir::new().expect("isolated root");
    let root = directory.path().join("engine");
    let isolated = directory.path().join("client");
    std::fs::create_dir(&isolated).expect("client directory");
    let first = EngineChild::spawn(&root, None);
    let profile = setup_profile(&root, &isolated);
    let client = http_client(&first.discovery, &profile);
    let input_id = upload_input(&client).await;
    drop(client);
    let first_output = {
        send_interrupt(first.pid());
        first.wait_output(Duration::from_secs(15))
    };
    assert!(
        first_output.status.success(),
        "clean setup engine must stop cleanly: stderr={}",
        String::from_utf8_lossy(&first_output.stderr)
    );

    let operation_id = "op_abcdef0123456789abcdef0123456789";
    let fingerprint = Sha256::digest(format!("storage-inputs-delete-v1\n{input_id}\n").as_bytes());
    let target_json = serde_json::json!({"kind": "input", "input_id": input_id}).to_string();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    {
        let db = database(&root);
        let instance: String = db
            .query_row(
                "SELECT instance_id FROM service_sessions ORDER BY started_at_ms DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("previous instance");
        let client_id: String = db
            .query_row(
                "SELECT client_id FROM captured_inputs WHERE input_id=?1",
                [&input_id],
                |row| row.get(0),
            )
            .expect("captured input owner");
        db.execute(
            "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
                fingerprint,state,phase,created_at_ms,updated_at_ms,error_code,target_json)
             VALUES(?1,?2,'signal-recovery-interrupted','storage.inputs.delete',?3,?4,
                'queued','accepted',?5,?5,NULL,?6)",
            rusqlite::params![
                operation_id,
                client_id,
                instance,
                fingerprint.as_slice(),
                now,
                target_json
            ],
        )
        .expect("seed interrupted input delete");
        db.execute(
            "UPDATE captured_inputs SET cleanup_state='deleting', deleting_operation_id=?2
             WHERE input_id=?1",
            rusqlite::params![&input_id, operation_id],
        )
        .expect("seed deleting input tombstone");
    }

    let barrier = Barrier::new(directory.path());
    barrier.hold();
    let mut child = EngineChild::spawn(&root, Some(&barrier));
    barrier.wait_entered("input", Duration::from_secs(20));
    let instance_id = child.discovery.instance_id.as_str().to_owned();
    assert_eq!(claim_count(&root), 1);
    assert_eq!(
        raw_operation(&root, operation_id),
        ("interrupted".to_owned(), "interrupted".to_owned()),
        "startup reconciliation interrupts the unfinished operation"
    );
    send_interrupt(child.pid());
    tokio::time::sleep(SHUTDOWN_WAIT).await;
    assert!(
        child.try_wait().is_none(),
        "stalled recovery keeps the lease"
    );
    assert!(!lease_is_free(&root));
    assert_eq!(session_termination(&root, &instance_id), "active");
    assert!(
        root.join("inputs/data")
            .join(format!("{input_id}.bin"))
            .is_file(),
        "fault-free stalled removal still owns the blob at the barrier"
    );
    barrier.release();
    let output = child.wait_output(Duration::from_secs(15));
    assert_shutdown_unconfirmed(&output);
    assert_eq!(session_termination(&root, &instance_id), "active");
    assert_eq!(
        raw_operation(&root, operation_id),
        ("interrupted".to_owned(), "interrupted".to_owned()),
        "later cleanup preserves the interrupted receipt"
    );
    assert_eq!(
        database(&root)
            .query_row(
                "SELECT cleanup_state FROM captured_inputs WHERE input_id=?1",
                [&input_id],
                |row| row.get::<_, String>(0),
            )
            .expect("input tombstone"),
        "deleted"
    );
    assert_eq!(claim_count(&root), 0);
    assert!(
        !root
            .join("inputs/data")
            .join(format!("{input_id}.bin"))
            .exists()
    );
    assert!(lease_is_free(&root));
    let store = reopen_store(&root);
    assert_eq!(session_termination(&root, &instance_id), "unclean");
    drop(store);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_stop_observation_timeout_retains_operation_id_while_exit_unconfirmed() {
    let directory = TempDir::new().expect("isolated root");
    let (root, barrier, mut child, profile, input_id, deletion_operation_id) =
        prepare_live_deletion(&directory).await;
    let instance_id = child.discovery.instance_id.as_str().to_owned();
    let started = Instant::now();
    let output = tokio::task::spawn_blocking({
        let profile = profile.clone();
        move || {
            run_cli(
                &profile,
                &["--json", "--stop-timeout-ms", "1000", "engine", "stop"],
            )
        }
    })
    .await
    .expect("CLI stop task");
    assert_eq!(
        output.status.code(),
        Some(14),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("single JSON envelope");
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["category"], "shutdown_unconfirmed");
    assert_eq!(envelope["accepted"], true);
    let shutdown_operation_id = envelope["operation_id"]
        .as_str()
        .expect("CLI reports the accepted shutdown operation ID")
        .to_owned();
    let db = database(&root);
    let recorded: String = db
        .query_row(
            "SELECT operation_id FROM core_operations
             WHERE kind='engine.shutdown' ORDER BY created_at_ms DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("shutdown operation");
    assert_eq!(shutdown_operation_id, recorded);
    let (state, phase): (String, String) = db
        .query_row(
            "SELECT state, phase FROM core_operations WHERE operation_id=?1",
            [&shutdown_operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("shutdown receipt");
    assert_ne!(
        (state.as_str(), phase.as_str()),
        ("succeeded", "shutdown_committed")
    );
    drop(db);
    assert_eq!(envelope["data"]["process_exit_confirmed"], false);
    assert_eq!(
        envelope["data"]["operation"]["operation_id"],
        shutdown_operation_id
    );

    let remaining = SHUTDOWN_WAIT.saturating_sub(started.elapsed());
    tokio::time::sleep(remaining + Duration::from_millis(500)).await;
    assert!(
        child.try_wait().is_none(),
        "engine keeps authority past its deadline while the deletion writer is held"
    );
    assert!(!lease_is_free(&root));
    assert_eq!(session_termination(&root, &instance_id), "active");
    assert_eq!(
        raw_operation(&root, &deletion_operation_id),
        ("queued".to_owned(), "accepted".to_owned())
    );
    barrier.release();
    let output = child.wait_output(Duration::from_secs(15));
    assert_shutdown_unconfirmed(&output);
    assert_eq!(session_termination(&root, &instance_id), "active");
    assert_eq!(
        raw_operation(&root, &deletion_operation_id),
        ("succeeded".to_owned(), "delete_committed".to_owned()),
        "the accepted deletion still settles after the native writer finishes"
    );
    assert_eq!(claim_count(&root), 0);
    assert!(
        !root
            .join("inputs/data")
            .join(format!("{input_id}.bin"))
            .exists()
    );
    assert!(lease_is_free(&root));
    let store = reopen_store(&root);
    assert_eq!(session_termination(&root, &instance_id), "unclean");
    assert_eq!(
        raw_operation(&root, &shutdown_operation_id),
        ("interrupted".to_owned(), "interrupted".to_owned())
    );
    drop(store);
}
