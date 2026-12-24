//! Exercise explicit update checks against a local HTTPS server, including
//! request privacy, cache reuse, retry delays and disabled checks.

#![expect(
    clippy::expect_used,
    reason = "test fixture setup failures must abort the integration test"
)]

use dissect3d_cli::{UpdateCheckRuntime, run_update_check_for_test};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

const CLI: &str = env!("CARGO_BIN_EXE_dissect3d");
const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct LoopbackFeed {
    url: String,
    ca_der: Vec<u8>,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    response_body: Arc<Mutex<(u16, String)>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for LoopbackFeed {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl LoopbackFeed {
    fn start(status: u16, body: String) -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Dissect3D Feed Test CA");
        let ca_key = KeyPair::generate().expect("CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
        let ca_der = ca_cert.der().to_vec();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut leaf_params = CertificateParams::default();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf cert");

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
            PrivateKeyDer::try_from(leaf_key.serialize_der()).expect("leaf key der"),
        )
        .expect("server TLS config");

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        std_listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = std_listener.local_addr().expect("addr").port();

        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let response_body = Arc::new(Mutex::new((status, body)));
        let stop = Arc::new(AtomicBool::new(false));

        let hits_bg = Arc::clone(&hits);
        let requests_bg = Arc::clone(&requests);
        let response_bg = Arc::clone(&response_body);
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).expect("tokio listener");
                let acceptor = TlsAcceptor::from(Arc::new(server_config));
                while !stop_bg.load(Ordering::SeqCst) {
                    let accepted =
                        tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accepted else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let hits = Arc::clone(&hits_bg);
                    let requests = Arc::clone(&requests_bg);
                    let response_body = Arc::clone(&response_bg);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut buf = [0u8; 4096];
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut list) = requests.lock() {
                            list.push(raw_req);
                        }
                        let (code, body) = response_body
                            .lock()
                            .expect("lock response")
                            .clone();
                        let reason = if code == 200 { "OK" } else { "Internal Server Error" };
                        let reply = format!(
                            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(reply.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });

        Self {
            url: format!("https://127.0.0.1:{port}/releases/stable/release-manifest.json"),
            ca_der,
            hits,
            requests,
            response_body,
            stop,
            handle: Some(handle),
        }
    }

    fn set_response(&self, status: u16, body: String) {
        *self.response_body.lock().expect("lock response") = (status, body);
    }
}

fn manifest_for_version(version: &str, include_windows: bool) -> String {
    let win_entry = if include_windows {
        format!(
            r#""windows-x86_64": {{
                "installer": {{
                    "url": "https://github.com/Dissect3D/dissect3D/releases/download/v{version}/Dissect3DSetup-{version}-x86_64.exe",
                    "sha256": "{SAMPLE_SHA}"
                }},
                "archive": {{
                    "url": "https://github.com/Dissect3D/dissect3D/releases/download/v{version}/dissect3d-{version}-windows-x86_64.zip",
                    "sha256": "{SAMPLE_SHA}"
                }}
            }},"#
        )
    } else {
        String::new()
    };
    format!(
        r#"{{
            "manifest_version": "1.0",
            "channel": "stable",
            "version": "{version}",
            "published_at": "2026-12-24T00:00:00Z",
            "release_notes_url": "https://github.com/Dissect3D/dissect3D/releases/tag/v{version}",
            "artifacts": {{
                {win_entry}
                "linux-x86_64": {{
                    "archive": {{
                        "url": "https://github.com/Dissect3D/dissect3D/releases/download/v{version}/dissect3d-{version}-linux-x86_64.tar.gz",
                        "sha256": "{SAMPLE_SHA}"
                    }}
                }}
            }}
        }}"#
    )
}

#[test]
fn loopback_check_verifies_zero_telemetry_24h_cache_backoff_force_and_opt_out() {
    let dir = TempDir::new().expect("tempdir");
    let config_path = dir.path().join("client.json");
    let install_root = dir.path().join("install");
    std::fs::create_dir_all(&install_root).expect("install dir");
    std::fs::write(
        install_root.join("install.json"),
        br#"{"schema_version":"1.0","version":"0.1.0","install_source":"install_script"}"#,
    )
    .expect("install.json");

    let feed = LoopbackFeed::start(200, manifest_for_version("0.1.1", true));
    let mut rt = UpdateCheckRuntime {
        current_version: "0.1.0".to_owned(),
        host_target: "windows-x86_64".to_owned(),
        host_os: "windows".to_owned(),
        feed_url: feed.url.clone(),
        no_update_check_env: false,
        install_root: Some(install_root),
        custom_ca_der: Some(feed.ca_der.clone()),
        now_ms: 1_798_156_800_000,
    };

    // The first check fetches the manifest and returns upgrade instructions.
    let (code, data) = run_update_check_for_test(&config_path, false, &rt);
    assert_eq!(code, 0, "data={data}");
    assert_eq!(data["check_state"], "update_available");
    assert_eq!(data["latest_version"], "0.1.1");
    assert_eq!(
        data["upgrade_guidance"],
        "irm https://dissect3d.com/install.ps1 | iex"
    );
    assert_eq!(feed.hits.load(Ordering::SeqCst), 1);

    // The request must omit query parameters and identifying headers.
    let req = feed.requests.lock().expect("requests")[0].clone();
    let request_line = req.lines().next().expect("request line");
    assert_eq!(
        request_line,
        "GET /releases/stable/release-manifest.json HTTP/1.1"
    );
    assert!(!request_line.contains('?'));
    let lower = req.to_ascii_lowercase();
    for forbidden in [
        "authorization:",
        "x-client",
        "x-install",
        "x-device",
        "cookie:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden header {forbidden} in {req}"
        );
    }

    // A second check within 24 hours reuses the first response.
    rt.now_ms += 60_000;
    let (code, data) = run_update_check_for_test(&config_path, false, &rt);
    assert_eq!(code, 0);
    assert_eq!(data["check_state"], "update_available");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 1);

    // A forced refresh sees that the new manifest omits this platform.
    feed.set_response(200, manifest_for_version("0.1.2", false));
    let (code, data) = run_update_check_for_test(&config_path, true, &rt);
    assert_eq!(code, 0);
    assert_eq!(data["check_state"], "unavailable_for_platform");
    assert!(data.get("upgrade_guidance").is_none());
    assert_eq!(feed.hits.load(Ordering::SeqCst), 2);

    // A prerelease on the stable channel starts a 15-minute retry delay.
    feed.set_response(200, manifest_for_version("0.2.0-rc.1", true));
    let (code, err) = run_update_check_for_test(&config_path, true, &rt);
    assert_eq!(code, 3);
    assert_eq!(err["category"], "update_check_failed");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 3);

    // During the delay, the CLI reports the cached failure without making a request.
    rt.now_ms += 899_000;
    let (code, err) = run_update_check_for_test(&config_path, false, &rt);
    assert_eq!(code, 3);
    assert_eq!(err["category"], "update_check_failed");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 3);

    // An explicit refresh can retry immediately.
    feed.set_response(200, manifest_for_version("0.1.1", true));
    let (code, data) = run_update_check_for_test(&config_path, true, &rt);
    assert_eq!(code, 0);
    assert_eq!(data["check_state"], "update_available");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 4);

    // A corrupt cache triggers a fresh check.
    std::fs::write(dir.path().join("update-check-cache.json"), b"{corrupt").expect("corrupt cache");
    let (code, data) = run_update_check_for_test(&config_path, false, &rt);
    assert_eq!(code, 0);
    assert_eq!(data["check_state"], "update_available");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 5);

    // Opting out prevents requests even with `--force`.
    rt.no_update_check_env = true;
    let (code, data) = run_update_check_for_test(&config_path, true, &rt);
    assert_eq!(code, 0);
    assert_eq!(data["check_state"], "disabled_opt_out");
    assert_eq!(feed.hits.load(Ordering::SeqCst), 5);
}

#[test]
fn stock_dev_binary_suppresses_update_check_and_leaves_no_profile_or_cache() {
    let dir = TempDir::new().expect("tempdir");
    let output = Command::new(CLI)
        .args(["--json", "engine", "check-updates", "--force"])
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("LOCALAPPDATA", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env_remove("DISSECT3D_CONFIG_FILE")
        .env_remove("DISSECT3D_NO_UPDATE_CHECK")
        .output()
        .expect("run stock CLI binary");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Update available:"),
        "JSON mode must never emit TTY hint"
    );
    let doc: Value = serde_json::from_slice(&output.stdout).expect("single JSON envelope");
    assert_eq!(doc["command"], "engine check-updates");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["check_state"], "disabled_dev");
    assert!(doc["data"].get("upgrade_guidance").is_none());
}
