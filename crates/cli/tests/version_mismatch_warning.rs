//! Check version warnings on connected commands and verify that an invalid
//! `connection.engine_binary` setting prevents fallback to another executable.

#![expect(
    clippy::expect_used,
    reason = "test fixture setup failures must abort the integration test"
)]

use dissect3d_platform::{
    BootstrapEndpoint, BootstrapListener, OwnedRoot, RelativePath, RootPurpose,
    current_process_identity,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

const CLI: &str = env!("CARGO_BIN_EXE_dissect3d");
const INSTALLATION_ID: &str = "ins_0123456789abcdef0123456789abcdef";
const INSTANCE_ID: &str = "eng_0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "cli_0123456789abcdef0123456789abcdef";
const ENROLLMENT_ID: &str = "enr_0123456789abcdef0123456789abcdef";
const SECRET_HEX: &str = "abababababababababababababababababababababababababababababababab";
static MOCK_BOOTSTRAP: Mutex<()> = Mutex::new(());

#[path = "trust_profile/trust_profile_regressions.rs"]
mod trust_profile_regressions;

struct MockEngine {
    _root: TempDir,
    profile_path: std::path::PathBuf,
    info_hits: Arc<AtomicUsize>,
    http_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    bootstrap_handle: Option<std::thread::JoinHandle<()>>,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for MockEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.bootstrap_handle.take() {
            let _ = handle.join();
        }
    }
}

impl MockEngine {
    fn start(engine_version: &'static str) -> Self {
        let engine = Self::start_unpinned(engine_version);
        let confirmation = engine.run_cli(&["--json", "auth", "verify-trust", "--yes"]);
        assert!(
            confirmation.status.success(),
            "trust fixture: {confirmation:?}"
        );
        engine
    }

    fn start_unpinned(engine_version: &'static str) -> Self {
        let serial = MOCK_BOOTSTRAP.lock().unwrap_or_else(|err| err.into_inner());
        let root = TempDir::new().expect("tempdir");
        let data_root_path = root.path().join("engine");
        let engine_root = OwnedRoot::create_private(&data_root_path, RootPurpose::EngineData)
            .expect("create engine root");
        engine_root
            .ensure_private_directory(&RelativePath::parse("run").expect("run relpath"))
            .expect("create run dir");

        // Generate a fresh test authority and server certificate for the loopback address.
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Dissect3D Test CA");
        let ca_key = KeyPair::generate().expect("generate CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
        let ca_der = ca_cert.der().to_vec();
        let ca_sha256: [u8; 32] = Sha256::digest(&ca_der).into();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let leaf_key = KeyPair::generate().expect("generate leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("sign leaf cert");

        let server_config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                CertificateDer::from(ca_der.clone()),
            ],
            PrivateKeyDer::try_from(leaf_key.serialize_der()).expect("leaf private key"),
        )
        .expect("server TLS config");

        let bootstrap =
            BootstrapListener::bind(&engine_root, INSTANCE_ID).expect("bind bootstrap listener");
        let bootstrap_endpoint = match bootstrap.endpoint() {
            BootstrapEndpoint::Unix { path } => dissect3d_api::BootstrapAddress::Unix {
                path: path.to_string_lossy().into_owned(),
            },
            BootstrapEndpoint::WindowsPipe { name } => {
                dissect3d_api::BootstrapAddress::WindowsPipe { name: name.clone() }
            }
        };

        let std_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTPS port");
        std_listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = std_listener.local_addr().expect("local addr").port();

        let process = current_process_identity().expect("current process identity");
        let discovery = json!({
            "discovery_version": "1.0",
            "installation_id": INSTALLATION_ID,
            "instance_id": INSTANCE_ID,
            "base_url": format!("https://127.0.0.1:{port}"),
            "bootstrap_endpoint": bootstrap_endpoint,
            "process": {
                "pid": process.pid,
                "start_marker": process.start_marker,
            },
            "trust_anchor_der": ca_der,
            "trust_anchor_sha256": ca_sha256,
        });
        engine_root
            .write_atomic(
                &RelativePath::parse("run/endpoint.json").expect("endpoint path"),
                &serde_json::to_vec(&discovery).expect("encode discovery"),
            )
            .expect("write endpoint.json");

        // Pre-enroll isolated CLI profile matching the mock engine.
        let profile_path = root.path().join("client.json");
        let config_json = json!({
            "connection": {
                "data_root": data_root_path.to_str().expect("utf8 data root")
            }
        });
        std::fs::write(
            &profile_path,
            serde_json::to_vec(&config_json).expect("encode client.json"),
        )
        .expect("write client.json");
        let state_dir = root.path().join("client.json.state");
        let profile_root = OwnedRoot::create_private(&state_dir, RootPurpose::ClientConfig)
            .expect("create profile state");
        let credential = json!({
            "installation_id": INSTALLATION_ID,
            "instance_id": INSTANCE_ID,
            "client_id": CLIENT_ID,
            "enrollment_id": ENROLLMENT_ID,
            "secret_hex": SECRET_HEX,
            "state": "active",
            "submission_access": false,
            "execution_access": false
        });
        profile_root
            .write_atomic(
                &RelativePath::parse("credential.json").expect("credential path"),
                &serde_json::to_vec(&credential).expect("encode credential"),
            )
            .expect("write credential.json");

        let info_hits = Arc::new(AtomicUsize::new(0));
        let http_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let info_hits_bg = Arc::clone(&info_hits);
        let http_hits_bg = Arc::clone(&http_hits);
        let stop_bg = Arc::clone(&stop);

        // Bootstrap probe responder thread.
        let stop_boot = Arc::clone(&stop);
        let bootstrap_handle = std::thread::spawn(move || {
            while !stop_boot.load(Ordering::SeqCst) {
                if let Ok(mut peer) = bootstrap.accept(Duration::from_millis(50))
                    && peer.read_frame().is_ok()
                {
                    let reply = serde_json::to_vec(&json!({
                        "bootstrap_version": "1.0",
                        "ready": true,
                        "installation_id": INSTALLATION_ID,
                        "instance_id": INSTANCE_ID,
                    }))
                    .expect("encode probe reply");
                    let _ = peer.write_frame(&reply);
                }
            }
        });

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test tokio runtime");
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).expect("tokio tcp listener");
                let acceptor = TlsAcceptor::from(Arc::new(server_config));
                while !stop_bg.load(Ordering::SeqCst) {
                    let accept =
                        tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let info_hits = Arc::clone(&info_hits_bg);
                    let http_hits = Arc::clone(&http_hits_bg);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut buf = [0u8; 4096];
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        if n != 0 {
                            http_hits.fetch_add(1, Ordering::SeqCst);
                        }
                        let request = String::from_utf8_lossy(&buf[..n]);
                        let path = request
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("");
                        let body = if path == "/v1/info" {
                            info_hits.fetch_add(1, Ordering::SeqCst);
                            serde_json::to_vec(&json!({
                                "api_version": "1.0",
                                "engine_version": engine_version,
                                "installation_id": INSTALLATION_ID,
                                "instance_id": INSTANCE_ID,
                                "phase": "ready",
                                "supported_operations": ["engine.info", "auth.status"],
                                "granted_operations": ["engine.info", "auth.status"],
                                "limits": {
                                    "max_json_request_bytes": 65536,
                                    "max_json_response_bytes": 262144,
                                    "max_concurrent_connections": 32,
                                    "request_deadline_ms": 5000
                                },
                                "platform": {
                                    "os": std::env::consts::OS,
                                    "architecture": std::env::consts::ARCH
                                },
                                "required_features": []
                            }))
                            .expect("encode info")
                        } else if path == "/v1/auth/status" {
                            serde_json::to_vec(&json!({
                                "api_version": "1.0",
                                "installation_id": INSTALLATION_ID,
                                "instance_id": INSTANCE_ID,
                                "client_id": CLIENT_ID,
                                "active": true,
                                "granted_operations": ["engine.info", "auth.status"]
                            }))
                            .expect("encode auth status")
                        } else {
                            return;
                        };
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(header.as_bytes()).await;
                        let _ = tls.write_all(&body).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });

        Self {
            _root: root,
            profile_path,
            info_hits,
            http_hits,
            stop,
            handle: Some(handle),
            bootstrap_handle: Some(bootstrap_handle),
            _serial: serial,
        }
    }

    fn run_cli(&self, args: &[&str]) -> Output {
        run_cli(&self.profile_path, args)
    }
}

fn run_cli(profile: &Path, args: &[&str]) -> Output {
    Command::new(CLI)
        .args(args)
        .env("DISSECT3D_CONFIG_FILE", profile)
        .env_remove("DISSECT3D_OUTPUT")
        .output()
        .expect("launch CLI")
}

#[test]
fn version_mismatch_warns_in_json_and_human_stderr_without_extra_info_calls() {
    let engine = MockEngine::start("0.1.99");

    // Version checks must not add an engine info request to an unrelated command.
    let auth_out = engine.run_cli(&["--json", "auth", "status"]);
    assert_eq!(
        auth_out.status.code(),
        Some(0),
        "auth status failed: stdout={} stderr={}",
        String::from_utf8_lossy(&auth_out.stdout),
        String::from_utf8_lossy(&auth_out.stderr)
    );
    let auth_json: Value = serde_json::from_slice(&auth_out.stdout).expect("json envelope");
    assert_eq!(auth_json["ok"], true);
    assert_eq!(auth_json["warnings"], json!([]));
    assert_eq!(engine.info_hits.load(Ordering::SeqCst), 0);

    // JSON output includes the warning once.
    let info_json_out = engine.run_cli(&["--json", "engine", "info"]);
    assert_eq!(info_json_out.status.code(), Some(0));
    let info_json: Value = serde_json::from_slice(&info_json_out.stdout).expect("json envelope");
    assert_eq!(info_json["ok"], true);
    assert_eq!(info_json["data"]["engine_version"], "0.1.99");
    assert_eq!(
        info_json["warnings"],
        json!(["cli_engine_version_mismatch"])
    );
    assert_eq!(engine.info_hits.load(Ordering::SeqCst), 1);

    // Human output sends the warning to stderr.
    let info_human_out = engine.run_cli(&["engine", "info"]);
    assert_eq!(info_human_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&info_human_out.stdout);
    let stderr = String::from_utf8_lossy(&info_human_out.stderr);
    assert!(stdout.contains("0.1.99"), "stdout={stdout}");
    assert!(
        !stdout.contains("cli_engine_version_mismatch"),
        "human stdout must not contain mismatch warning: {stdout}"
    );
    assert!(
        stderr.contains("warning: cli_engine_version_mismatch"),
        "human stderr must contain mismatch warning: {stderr}"
    );

    // A later command failure must preserve the warning.
    let fail_out = engine.run_cli(&["--json", "models", "unload", "--all"]);
    assert_eq!(fail_out.status.code(), Some(5));
    let fail_json: Value = serde_json::from_slice(&fail_out.stdout).expect("json envelope");
    assert_eq!(fail_json["ok"], false);
    assert_eq!(
        fail_json["warnings"],
        json!(["cli_engine_version_mismatch"])
    );
}

#[test]
fn broken_explicit_engine_binary_fails_closed_exit_2_without_fallback() {
    let dir = TempDir::new().expect("tempdir");
    let profile = dir.path().join("client.json");
    let data_root = dir.path().join("engine");
    let missing_engine = dir.path().join("does-not-exist-engine");

    let cfg = json!({
        "connection": {
            "data_root": data_root.to_str().expect("utf8"),
            "engine_binary": missing_engine.to_str().expect("utf8")
        }
    });
    std::fs::write(&profile, serde_json::to_vec(&cfg).expect("encode cfg")).expect("write cfg");

    let output = run_cli(&profile, &["--json", "engine", "start"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "broken explicit engine_binary must fail closed with exit 2: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
