//! CLI download recovery through the real client, a pinned HTTPS peer and
//! the platform's private staging and no-replace installation.
#![expect(clippy::expect_used, reason = "controlled test fixtures must start")]

use dissect3d_platform::{
    BootstrapEndpoint, BootstrapListener, OwnedRoot, RelativePath, RootPurpose,
    current_process_identity,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_rustls::rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivateKeyDer};

const INSTALLATION_ID: &str = "ins_0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "cli_0123456789abcdef0123456789abcdef";
const SECRET_HEX: &str = "abababababababababababababababababababababababababababababababab";
const RESULT_ID: &str = "res_11111111111111111111111111111111";
const ARTIFACT_ID: &str = "art_55555555555555555555555555555555";
const PREFIX_BYTES: usize = 49_152;
const ARTIFACT_BYTES: usize = 320_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Whole,
    Matching,
    FullFallback,
    Legacy,
    NoAdvertisement,
    NoTag,
    WeakTag,
    WrongTag,
    EmptyPrefix,
    CorruptWhole,
    WrongOffset,
    WrongLength,
    WrongTotal,
    WrongResumeTag,
    WrongResumeDigest,
    CorruptSuffix,
    SecondInterruption,
    ResumeDenied,
}

#[derive(Debug, Default)]
struct ArtifactRequest {
    selector: Option<String>,
    range: Option<String>,
    if_range: Option<String>,
}

struct Peer {
    scenario: Scenario,
    instance_id: String,
    manifest: Vec<u8>,
    data: Vec<u8>,
    digest: String,
    requests: Vec<ArtifactRequest>,
}

impl Peer {
    fn new(scenario: Scenario, instance_id: &str) -> Self {
        let data: Vec<u8> = (0..ARTIFACT_BYTES)
            .map(|index| (index % 251) as u8)
            .collect();
        let digest = sha256(&data);
        let mut manifest = serde_json::from_str::<Value>(include_str!(
            "../../api/tests/fixtures/result_publication.json"
        ))
        .expect("manifest fixture")["complete_mesh_copy"]
            .clone();
        manifest["files"][0]["byte_length"] = json!(data.len());
        manifest["files"][0]["sha256"] = json!(digest);
        manifest["provenance"]["resolved"]["inputs"]["mesh"][0]["byte_length"] = json!(data.len());
        manifest["provenance"]["resolved"]["inputs"]["mesh"][0]["sha256"] = json!(digest);
        manifest["provenance"]["input_identities"][0]["byte_length"] = json!(data.len());
        manifest["provenance"]["input_identities"][0]["sha256"] = json!(digest);
        let manifest = serde_json::to_vec(&manifest).expect("encode fixture manifest");
        Self {
            scenario,
            instance_id: instance_id.to_owned(),
            manifest,
            data,
            digest,
            requests: Vec::new(),
        }
    }

    fn serve(&mut self, stream: &mut (impl Read + Write)) -> std::io::Result<()> {
        let mut reader = BufReader::new(&mut *stream);
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let request = line.clone();
        let path = request.split_whitespace().nth(1).unwrap_or_default();
        let mut authorized = false;
        let mut artifact_request = ArtifactRequest::default();
        loop {
            line.clear();
            reader.read_line(&mut line)?;
            if line.trim().is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').expect("HTTP request header");
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "authorization" => {
                    authorized = value == format!("Bearer {CLIENT_ID}.{SECRET_HEX}");
                }
                "dissect3d-artifact-read" => artifact_request.selector = Some(value.to_owned()),
                "range" => artifact_request.range = Some(value.to_owned()),
                "if-range" => artifact_request.if_range = Some(value.to_owned()),
                _ => {}
            }
        }
        assert!(authorized, "expected authenticated fixture request");
        if path == "/v1/info" {
            let operations = ["engine.info", "results.show", "artifacts.read"];
            let info = json!({
                "api_version": "1.0",
                "engine_version": env!("CARGO_PKG_VERSION"),
                "installation_id": INSTALLATION_ID,
                "instance_id": self.instance_id,
                "phase": "ready",
                "supported_operations": operations,
                "granted_operations": operations,
                "limits": {
                    "max_json_request_bytes": 65536,
                    "max_json_response_bytes": 262144,
                    "max_concurrent_connections": 32,
                    "request_deadline_ms": 5000
                },
                "platform": { "os": std::env::consts::OS, "architecture": std::env::consts::ARCH },
                "required_features": [],
                "result_publication": {
                    "contract_version": "rp-0.1",
                    "operations": ["results.show", "artifacts.read"],
                    "limits": { "artifact_bytes": ARTIFACT_BYTES },
                    "required_features": ["result_publication.rp-0.1"]
                }
            });
            return reply_json(stream, info.to_string().as_bytes());
        }
        if path == format!("/v1/results/{RESULT_ID}/manifest") {
            return reply_json(stream, &self.manifest);
        }
        assert_eq!(path, format!("/v1/artifacts/{ARTIFACT_ID}"));
        self.requests.push(artifact_request);
        self.reply_artifact(stream)
    }

    fn reply_artifact(&self, stream: &mut impl Write) -> std::io::Result<()> {
        use Scenario::*;
        if self.scenario == ResumeDenied && self.requests.len() == 2 {
            let body = br#"{"api_version":"1.0","error":{"code":"unauthorized","message":"Access denied","correlation_id":"corr_0123456789abcdef0123456789abcdef","retryable":false}}"#;
            return reply(
                stream,
                "401 Unauthorized",
                "Content-Type: application/json\r\n",
                body.len(),
                body,
            );
        }
        let mut headers = String::from(
            "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"mesh.obj\"\r\n",
        );
        let mut body = self.data.clone();
        let mut status = "200 OK";
        let mut tag = format!("\"{}\"", self.digest);
        let mut digest = self.digest.clone();
        let mut send_bytes = body.len();
        if self.requests.len() == 1 {
            match self.scenario {
                Whole => {}
                CorruptWhole => body[0] ^= 1,
                EmptyPrefix => send_bytes = 0,
                _ => send_bytes = PREFIX_BYTES,
            }
            if self.scenario == WeakTag {
                tag = format!("W/{tag}");
            }
            if self.scenario == WrongTag {
                tag = format!("\"{}\"", "f".repeat(64));
            }
            if matches!(self.scenario, FullFallback) {
                // A corrupt prefix can only yield the right file if it is discarded.
                body[0] ^= 1;
            }
        } else if self.scenario != FullFallback {
            let last = body.len() - 1;
            let first = self.requests[1]
                .range
                .as_deref()
                .and_then(|value| value.strip_prefix("bytes="))
                .and_then(|value| value.split_once('-'))
                .and_then(|(start, _)| start.parse::<usize>().ok())
                .expect("resume byte offset");
            body = body.split_off(first);
            let returned_first = first + usize::from(self.scenario == WrongOffset);
            let total = self.data.len() + usize::from(self.scenario == WrongTotal);
            headers.push_str(&format!(
                "Content-Range: bytes {returned_first}-{last}/{total}\r\n"
            ));
            status = "206 Partial Content";
            match self.scenario {
                WrongLength => body.push(b'!'),
                WrongResumeTag => tag = format!("\"{}\"", "f".repeat(64)),
                WrongResumeDigest => digest = "f".repeat(64),
                CorruptSuffix => body[0] ^= 1,
                _ => {}
            }
            send_bytes = if self.scenario == SecondInterruption {
                PREFIX_BYTES
            } else {
                body.len()
            };
        }
        if !matches!(self.scenario, Legacy | NoAdvertisement) {
            headers.push_str("Accept-Ranges: bytes\r\n");
        }
        if !matches!(self.scenario, Legacy | NoTag) {
            headers.push_str(&format!("ETag: {tag}\r\n"));
        }
        headers.push_str(&format!("X-Content-SHA256: {digest}\r\n"));
        reply(stream, status, &headers, body.len(), &body[..send_bytes])
    }
}

fn reply_json(stream: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    reply(
        stream,
        "200 OK",
        "Content-Type: application/json\r\n",
        body.len(),
        body,
    )
}

fn reply(
    stream: &mut impl Write,
    status: &str,
    headers: &str,
    length: usize,
    bytes: &[u8],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut hex, "{byte:02x}").expect("append digest digit");
    }
    hex
}

fn tls_config() -> (Vec<u8>, ServerConfig) {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "Dissect3D Artifact Download Test CA");
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca.self_signed(&ca_key).expect("authority certificate");
    let mut leaf = CertificateParams::default();
    leaf.subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf
        .signed_by(&leaf_key, &Issuer::from_params(&ca, &ca_key))
        .expect("loopback certificate");
    let tls = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS protocols")
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone(), ca_cert.der().clone()],
        PrivateKeyDer::try_from(leaf_key.serialize_der()).expect("TLS key"),
    )
    .expect("loopback TLS configuration");
    (ca_cert.der().to_vec(), tls)
}

fn write_owned(root: &OwnedRoot, path: &str, value: Value) {
    root.write_atomic(
        &RelativePath::parse(path).expect("private fixture path"),
        &serde_json::to_vec(&value).expect("encode fixture JSON"),
    )
    .expect("write private fixture file");
}

fn check_download(scenario: Scenario, expected_requests: usize, existing: bool) {
    let root = tempfile::tempdir().expect("fixture root");
    let engine_path = root.path().join("engine");
    let engine = OwnedRoot::create_private(&engine_path, RootPurpose::EngineData)
        .expect("private engine root");
    engine
        .ensure_private_directory(&RelativePath::parse("run").expect("run path"))
        .expect("private run directory");
    let mut instance_nonce = [0; 16];
    getrandom::fill(&mut instance_nonce).expect("unique named pipe entropy");
    let instance_id = format!("eng_{:032x}", u128::from_be_bytes(instance_nonce));
    let bootstrap = BootstrapListener::bind(&engine, &instance_id).expect("bootstrap bind");
    let bootstrap_endpoint = match bootstrap.endpoint() {
        BootstrapEndpoint::Unix { path } => dissect3d_api::BootstrapAddress::Unix {
            path: path.to_string_lossy().into_owned(),
        },
        BootstrapEndpoint::WindowsPipe { name } => {
            dissect3d_api::BootstrapAddress::WindowsPipe { name: name.clone() }
        }
    };
    let (ca_der, tls) = tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
    listener
        .set_nonblocking(true)
        .expect("nonblocking loopback listener");
    let address = listener.local_addr().expect("bound loopback address");
    let process = current_process_identity().expect("current process identity");
    let ca_sha256: [u8; 32] = Sha256::digest(&ca_der).into();
    write_owned(
        &engine,
        "run/endpoint.json",
        json!({
            "discovery_version": "1.0",
            "installation_id": INSTALLATION_ID,
            "instance_id": instance_id,
            "base_url": format!("https://{address}"),
            "bootstrap_endpoint": bootstrap_endpoint,
            "process": {"pid": process.pid, "start_marker": process.start_marker},
            "trust_anchor_der": ca_der,
            "trust_anchor_sha256": ca_sha256
        }),
    );
    let profile_file = root.path().join("client.json");
    std::fs::write(
        &profile_file,
        json!({"connection": {"data_root": engine_path}}).to_string(),
    )
    .expect("fixture profile config");
    let profile = OwnedRoot::create_private(
        &root.path().join("client.json.state"),
        RootPurpose::ClientConfig,
    )
    .expect("private fixture profile");
    write_owned(
        &profile,
        "credential.json",
        json!({
            "installation_id": INSTALLATION_ID,
            "instance_id": instance_id,
            "client_id": CLIENT_ID,
            "enrollment_id": "enr_0123456789abcdef0123456789abcdef",
            "secret_hex": SECRET_HEX,
            "state": "active",
            "submission_access": false,
            "execution_access": false
        }),
    );
    let destination = root.path().join("output");
    let artifact_path = destination.join("mesh.obj");
    if existing {
        std::fs::create_dir(&destination).expect("existing destination");
        std::fs::write(&artifact_path, b"existing").expect("existing artifact");
    }

    let stop = AtomicBool::new(false);
    let (output, peer) = std::thread::scope(|scope| {
        let stop_bootstrap = &stop;
        let bootstrap_instance = &instance_id;
        let bootstrap_thread = scope.spawn(move || {
            while !stop_bootstrap.load(Ordering::Relaxed) {
                if let Ok(mut connection) = bootstrap
                    .accept_with_frame_timeout(Duration::from_millis(50), Duration::from_secs(2))
                    && connection.read_frame().is_ok()
                {
                    let payload = json!({
                        "bootstrap_version": "1.0", "ready": true,
                        "installation_id": INSTALLATION_ID, "instance_id": bootstrap_instance
                    })
                    .to_string();
                    connection
                        .write_frame(payload.as_bytes())
                        .expect("bootstrap probe reply");
                }
            }
        });
        let server_thread = scope.spawn(|| {
            let tls = Arc::new(tls);
            let mut peer = Peer::new(scenario, &instance_id);
            while !stop.load(Ordering::Relaxed) {
                let (socket, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("fixture accept error: {error}"),
                };
                socket
                    .set_nonblocking(false)
                    .expect("blocking accepted socket");
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("socket read timeout");
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .expect("socket write timeout");
                let connection =
                    ServerConnection::new(Arc::clone(&tls)).expect("fixture TLS connection");
                let mut stream = StreamOwned::new(connection, socket);
                // The CLI may close after rejecting the response headers.
                let _ = peer.serve(&mut stream);
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
            peer
        });
        let verification = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
            .args([
                "--json",
                "--non-interactive",
                "auth",
                "verify-trust",
                "--yes",
            ])
            .env("DISSECT3D_CONFIG_FILE", &profile_file)
            .env_remove("DISSECT3D_OUTPUT")
            .output();
        let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
            .args([
                "--json",
                "--non-interactive",
                "results",
                "download",
                RESULT_ID,
                "--output",
            ])
            .arg(&destination)
            .env("DISSECT3D_CONFIG_FILE", &profile_file)
            .env_remove("DISSECT3D_OUTPUT")
            .output();
        stop.store(true, Ordering::Relaxed);
        bootstrap_thread.join().expect("bootstrap peer");
        let verified = verification.expect("run native fixture trust verification");
        assert!(verified.status.success(), "trust fixture: {verified:?}");
        (
            output.expect("run CLI"),
            server_thread.join().expect("HTTPS peer"),
        )
    });

    let diagnostics = || {
        format!(
            "{scenario:?}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    let envelope: Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{}", diagnostics()));
    let saved = !existing
        && matches!(
            scenario,
            Scenario::Whole | Scenario::Matching | Scenario::FullFallback
        );
    assert_eq!(
        output.status.code(),
        Some(if saved { 0 } else { 16 }),
        "{}",
        diagnostics()
    );
    assert_eq!(envelope["ok"], saved);
    if scenario == Scenario::ResumeDenied {
        assert_eq!(envelope["error"]["category"], "unauthorized");
    }
    assert_eq!(
        peer.requests.len(),
        expected_requests,
        "{scenario:?}: {:?}",
        peer.requests
    );
    let initial = &peer.requests[0];
    assert_eq!(initial.selector.as_deref(), Some("single-range-v1"));
    assert_eq!(initial.range, None);
    assert_eq!(initial.if_range, None);
    if let Some(resume) = peer.requests.get(1) {
        assert_eq!(resume.selector, initial.selector);
        let bounds = resume
            .range
            .as_deref()
            .and_then(|range| range.strip_prefix("bytes="))
            .and_then(|bounds| bounds.split_once('-'))
            .expect("single resume interval");
        assert!((1..=PREFIX_BYTES).contains(&bounds.0.parse::<usize>().expect("prefix size")));
        assert_eq!(
            bounds.1.parse::<usize>().expect("final byte"),
            ARTIFACT_BYTES - 1
        );
        assert_eq!(resume.if_range, Some(format!("\"{}\"", peer.digest)));
    }
    let entries = std::fs::read_dir(&destination)
        .expect("output directory")
        .count();
    if saved {
        assert_eq!(
            std::fs::read(artifact_path).expect("saved artifact"),
            peer.data
        );
        assert_eq!(
            std::fs::read(destination.join("manifest.json")).expect("saved manifest"),
            peer.manifest
        );
        assert_eq!(entries, 2);
    } else if existing {
        assert_eq!(
            std::fs::read(artifact_path).expect("original file"),
            b"existing"
        );
        assert_eq!(entries, 1);
    } else {
        assert_eq!(
            entries, 0,
            "{scenario:?} left local staging or a partial destination"
        );
    }
}

#[test]
fn whole_read_and_both_recovery_responses_install_exact_bytes() {
    check_download(Scenario::Whole, 1, false);
    check_download(Scenario::Matching, 2, false);
    check_download(Scenario::FullFallback, 2, false);
}

#[test]
fn resume_requires_a_nonempty_prefix_advertisement_and_strong_matching_tag() {
    for scenario in [
        Scenario::Legacy,
        Scenario::NoAdvertisement,
        Scenario::NoTag,
        Scenario::WeakTag,
        Scenario::WrongTag,
        Scenario::EmptyPrefix,
        Scenario::CorruptWhole,
    ] {
        check_download(scenario, 1, false);
    }
}

#[test]
fn invalid_or_interrupted_recovery_leaves_no_partial_output_and_stops() {
    for scenario in [
        Scenario::WrongOffset,
        Scenario::WrongLength,
        Scenario::WrongTotal,
        Scenario::WrongResumeTag,
        Scenario::WrongResumeDigest,
        Scenario::CorruptSuffix,
        Scenario::SecondInterruption,
        Scenario::ResumeDenied,
    ] {
        check_download(scenario, 2, false);
    }
    check_download(Scenario::Matching, 2, true);
}
