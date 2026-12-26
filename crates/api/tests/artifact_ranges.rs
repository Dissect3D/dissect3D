//! Exercise the production API client's artifact streams over pinned HTTPS.
#![cfg(feature = "client")]
#![expect(
    clippy::unwrap_used,
    reason = "invalid TLS fixtures or failed peer exchanges must fail the test"
)]

use dissect3d_api::{
    ArtifactStream, Client, ClientError, ClientId, ClientLimits, ConnectionMaterial, ContentDigest,
    ErrorCode, InstallationId, InstanceId, RESULT_FEATURE, SecretToken,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

const ARTIFACT: &str = "art_0123456789abcdef0123456789abcdef";
const INSTALLATION: &str = "ins_0123456789abcdef0123456789abcdef";
const INSTANCE: &str = "eng_0123456789abcdef0123456789abcdef";
const CLIENT: &str = "cli_0123456789abcdef0123456789abcdef";
const DATA: &[u8] = b"0123456789";

struct Reply {
    status: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn artifact(status: &'static str, body: &[u8], size: usize, digest: &ContentDigest) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type", "application/octet-stream".to_owned()),
                (
                    "Content-Disposition",
                    "attachment; filename=mesh.obj".to_owned(),
                ),
                ("Content-Length", size.to_string()),
                ("X-Content-SHA256", digest.as_str().to_owned()),
                ("Accept-Ranges", "bytes".to_owned()),
                ("ETag", quoted(digest)),
            ],
            body: body.to_vec(),
        }
    }

    fn replace(&mut self, header: &'static str, value: &str) {
        self.headers.retain(|(key, _)| *key != header);
        self.headers.push((header, value.to_owned()));
    }

    fn wire(self) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {}\r\nConnection: close\r\n", self.status);
        for (name, value) in self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut response = head.into_bytes();
        response.extend(self.body);
        response
    }
}

fn digest(data: &[u8]) -> ContentDigest {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        write!(hex, "{byte:02x}").unwrap();
    }
    ContentDigest::parse(hex).unwrap()
}

fn quoted(digest: &ContentDigest) -> String {
    format!("\"{}\"", digest.as_str())
}

fn info() -> Reply {
    let body = serde_json::to_vec(&json!({
        "api_version": "1.0",
        "engine_version": "0.1.0-dev",
        "installation_id": INSTALLATION,
        "instance_id": INSTANCE,
        "phase": "ready",
        "supported_operations": ["engine.info", "artifacts.read"],
        "granted_operations": ["engine.info", "artifacts.read"],
        "required_features": [],
        "limits": {},
        "platform": {"os": "windows", "architecture": "x86_64"},
        "result_publication": {
            "contract_version": "rp-0.1",
            "operations": ["artifacts.read"],
            "limits": {"manifest_bytes_max": 262144},
            "required_features": [RESULT_FEATURE]
        }
    }))
    .unwrap();
    Reply {
        status: "200 OK",
        headers: vec![
            ("Content-Type", "application/json".to_owned()),
            ("Content-Length", body.len().to_string()),
        ],
        body,
    }
}

async fn peer(replies: Vec<Reply>) -> (Client, JoinHandle<Vec<String>>) {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "Dissect3D Artifact Range Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_der = ca.self_signed(&ca_key).unwrap().der().to_vec();
    let mut leaf = CertificateParams::default();
    leaf.subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf
        .signed_by(&leaf_key, &Issuer::from_params(&ca, &ca_key))
        .unwrap();
    let tls = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone()],
        PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let pin = Sha256::digest(&ca_der).into();
    let material = ConnectionMaterial::new(
        format!("https://{address}"),
        InstallationId::parse(INSTALLATION).unwrap(),
        InstanceId::parse(INSTANCE).unwrap(),
        ClientId::parse(CLIENT).unwrap(),
        ca_der,
        pin,
        SecretToken::new(vec![0xab; 32]).unwrap(),
    );
    let client = Client::new(material, ClientLimits::default()).unwrap();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            for (path, response) in [
                ("/v1/info".to_owned(), info()),
                (format!("/v1/artifacts/{ARTIFACT}"), reply),
            ] {
                let (connection, _) = listener.accept().await.unwrap();
                let mut connection = acceptor.accept(connection).await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let len = connection.read(&mut chunk).await.unwrap();
                    assert!(len > 0);
                    request.extend_from_slice(&chunk[..len]);
                    assert!(request.len() < 8192);
                }
                let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                assert!(request.starts_with(&format!("get {path} http/1.1\r\n")));
                assert!(request.contains(&format!(
                    "\r\nauthorization: bearer {CLIENT}.{}\r\n",
                    "ab".repeat(32)
                )));
                if path != "/v1/info" {
                    requests.push(request);
                }
                // A client can close early after refusing malformed headers.
                let _ = connection.write_all(&response.wire()).await;
                let _ = connection.shutdown().await;
            }
        }
        requests
    });
    (client, server)
}

async fn bytes(mut stream: ArtifactStream) -> Vec<u8> {
    let mut received = Vec::new();
    while let Some(chunk) = stream.next_chunk().await.unwrap() {
        assert!(chunk.len() <= 65_536);
        received.extend(chunk);
    }
    assert!(stream.next_chunk().await.unwrap().is_none());
    received
}

#[tokio::test]
async fn clipped_interval_streams_above_control_limit_with_whole_identity() {
    let data = vec![0x51; 300_000];
    let sha256 = digest(&data);
    let first = data.len() - 262_145;
    let mut reply = Reply::artifact("206 Partial Content", &data[first..], 262_145, &sha256);
    reply.replace("Content-Range", &format!("bytes {first}-299999/300000"));
    let (client, server) = peer(vec![reply]).await;
    let stream = client
        .artifact_range(
            ARTIFACT,
            first as u64..=u64::MAX,
            data.len() as u64,
            &sha256,
            Some(&sha256),
        )
        .await
        .unwrap();
    assert!(stream.is_partial());
    assert_eq!(stream.sha256(), &sha256);
    assert_eq!(stream.content_length(), 262_145);
    assert_eq!(bytes(stream).await, data[first..]);
    let requests = server.await.unwrap();
    assert!(requests[0].contains("\r\ndissect3d-artifact-read: single-range-v1\r\n"));
    assert!(requests[0].contains(&format!("\r\nrange: bytes={first}-{}\r\n", u64::MAX)));
    assert!(requests[0].contains(&format!("\r\nif-range: {}\r\n", quoted(&sha256))));
}

#[tokio::test]
async fn whole_methods_preserve_legacy_and_distinguish_full_fallback() {
    let sha256 = digest(DATA);
    let stale = digest(b"earlier object");
    let mut legacy = Reply::artifact("200 OK", DATA, DATA.len(), &sha256);
    legacy
        .headers
        .retain(|(name, _)| !matches!(*name, "Accept-Ranges" | "ETag"));
    let (client, server) = peer(vec![
        Reply::artifact("200 OK", DATA, DATA.len(), &sha256),
        legacy,
        Reply::artifact("200 OK", DATA, DATA.len(), &sha256),
    ])
    .await;
    assert_eq!(
        bytes(client.artifact(ARTIFACT, 10).await.unwrap()).await,
        DATA
    );
    let legacy = client
        .artifact_with_range_support(ARTIFACT, 10)
        .await
        .unwrap();
    assert!(!legacy.is_partial());
    assert!(!legacy.supports_ranges());
    assert_eq!(bytes(legacy).await, DATA);
    let fallback = client
        .artifact_range(ARTIFACT, 3..=9, 10, &sha256, Some(&stale))
        .await
        .unwrap();
    assert!(!fallback.is_partial());
    assert_eq!(bytes(fallback).await, DATA);
    let requests = server.await.unwrap();
    assert!(!requests[0].contains("dissect3d-artifact-read:"));
    assert!(requests[1].contains("\r\ndissect3d-artifact-read: single-range-v1\r\n"));
    assert!(!requests[1].contains("\r\nrange:"));
    assert!(requests[2].contains(&format!("\r\nif-range: {}\r\n", quoted(&stale))));
}

#[tokio::test]
async fn malformed_interval_metadata_is_rejected_before_body_delivery() {
    let sha256 = digest(DATA);
    let bad_digest = digest(b"unrelated object");
    let mut replies = Vec::new();
    for (name, value) in [
        ("Content-Range", "bytes 4-9/10".to_owned()),
        ("Content-Range", "bytes 3-8/10".to_owned()),
        ("Content-Range", "bytes 3-9/11".to_owned()),
        ("Content-Range", "bytes 3-9/*".to_owned()),
        ("Content-Length", "6".to_owned()),
        ("Content-Encoding", "gzip".to_owned()),
        ("Content-Type", "multipart/byteranges".to_owned()),
        ("X-Content-SHA256", bad_digest.as_str().to_owned()),
        ("ETag", quoted(&bad_digest)),
        ("ETag", format!("W/{}", quoted(&sha256))),
    ] {
        let mut reply = Reply::artifact("206 Partial Content", &DATA[3..], 7, &sha256);
        reply.replace("Content-Range", "bytes 3-9/10");
        reply.replace(name, &value);
        replies.push(reply);
    }
    let mut duplicate = Reply::artifact("206 Partial Content", &DATA[3..], 7, &sha256);
    duplicate
        .headers
        .push(("Content-Range", "bytes 3-9/10".to_owned()));
    duplicate
        .headers
        .push(("Content-Range", "bytes 3-9/10".to_owned()));
    replies.push(duplicate);
    let mut misleading_whole = Reply::artifact("200 OK", DATA, 10, &sha256);
    misleading_whole.replace("Content-Range", "bytes 3-9/10");
    replies.push(misleading_whole);
    let count = replies.len();
    let (client, server) = peer(replies).await;
    for index in 0..count {
        let stream = client
            .artifact_range(ARTIFACT, 3..=9, 10, &sha256, None)
            .await;
        assert!(
            matches!(stream, Err(ClientError::InvalidResponse)),
            "case {index}"
        );
    }
    let requests = server.await.unwrap();
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("\r\nif-range:"))
    );
}

#[tokio::test]
async fn premature_eof_and_complete_body_digest_mismatch_are_distinct() {
    let sha256 = digest(DATA);
    let mut truncated_interval = Reply::artifact("206 Partial Content", &DATA[3..5], 7, &sha256);
    truncated_interval.replace("Content-Range", "bytes 3-9/10");
    let (client, server) = peer(vec![
        Reply::artifact("200 OK", &DATA[..3], 10, &sha256),
        truncated_interval,
        Reply::artifact("200 OK", b"9876543210", 10, &sha256),
    ])
    .await;
    let whole = client
        .artifact_with_range_support(ARTIFACT, 10)
        .await
        .unwrap();
    assert!(whole.supports_ranges());
    let partial = client
        .artifact_range(ARTIFACT, 3..=9, 10, &sha256, Some(&sha256))
        .await
        .unwrap();
    let wrong = client
        .artifact_range(ARTIFACT, 3..=9, 10, &sha256, Some(&sha256))
        .await
        .unwrap();
    for (mut stream, expected) in [
        (whole, ClientError::Transport),
        (partial, ClientError::Transport),
        (wrong, ClientError::InvalidResponse),
    ] {
        loop {
            match stream.next_chunk().await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("invalid stream reported success"),
                Err(error) => {
                    assert_eq!(error, expected);
                    assert_eq!(stream.next_chunk().await, Err(expected));
                    break;
                }
            }
        }
    }
    assert_eq!(server.await.unwrap().len(), 3);
}

#[tokio::test]
async fn range_preserves_typed_engine_refusals() {
    let cases = [
        ("401 Unauthorized", ErrorCode::Unauthorized),
        ("404 Not Found", ErrorCode::NotFound),
        ("410 Gone", ErrorCode::DataDeleted),
        ("410 Gone", ErrorCode::ArtifactUnavailable),
        ("503 Service Unavailable", ErrorCode::StorageIntegrityFault),
    ];
    let replies = cases
        .iter()
        .map(|(status, code)| {
            let body = serde_json::to_vec(&json!({
                "api_version": "1.0",
                "error": {
                    "code": code,
                    "message": "Request refused",
                    "retryable": false,
                    "correlation_id": "corr_0123456789abcdef0123456789abcdef"
                }
            }))
            .unwrap();
            Reply {
                status,
                headers: vec![("Content-Length", body.len().to_string())],
                body,
            }
        })
        .collect();
    let sha256 = digest(DATA);
    let (client, server) = peer(replies).await;
    for (_, code) in cases {
        let stream = client
            .artifact_range(ARTIFACT, 3..=9, 10, &sha256, Some(&sha256))
            .await;
        assert!(matches!(stream, Err(ClientError::Rejected(found)) if found == code));
    }
    assert_eq!(server.await.unwrap().len(), cases.len());
}
