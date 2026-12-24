//! T-01 capability gate: the shared API client must verify a compatible
//! `sl-0.1` `storage_lifecycle` capability that advertises the requested
//! delete kind before any destructive `POST /v1/operations`.
//!
//! A counting loopback HTTPS server serves only `/v1/info` (and, for the
//! supported control, the expected operation POST), so the recorded request
//! lines show exactly whether the shared client sent a mutation request.
#![expect(
    clippy::expect_used,
    reason = "invalid fixtures or failed setup must fail the integration test"
)]

use dissect3d_api::{
    Client, ClientError, ClientId, ClientLimits, ConnectionMaterial, ErrorCode, IdempotencyKey,
    InstallationId, InstanceId, SecretToken,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

const INSTALLATION_ID: &str = "ins_0123456789abcdef0123456789abcdef";
const INSTANCE_ID: &str = "eng_0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "cli_0123456789abcdef0123456789abcdef";
const RESULT_ID: &str = "res_0123456789abcdef0123456789abcdef";
const INPUT_ID: &str = "inp_0123456789abcdef0123456789abcdef";

fn test_tls_acceptor() -> (Vec<u8>, TlsAcceptor) {
    let ca_key = KeyPair::generate().expect("test CA key");
    let mut ca_parameters = CertificateParams::default();
    ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_certificate = ca_parameters
        .self_signed(&ca_key)
        .expect("test CA certificate");
    let issuer = Issuer::from_ca_cert_der(ca_certificate.der(), ca_key).expect("test issuer");

    let leaf_key = KeyPair::generate().expect("test TLS key");
    let mut leaf_parameters =
        CertificateParams::new(vec![Ipv4Addr::LOCALHOST.to_string()]).expect("loopback SAN");
    leaf_parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_parameters
        .signed_by(&leaf_key, &issuer)
        .expect("signed test TLS certificate");
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(leaf.der().to_vec())], private_key)
        .expect("TLS server config");
    (
        ca_certificate.der().to_vec(),
        TlsAcceptor::from(Arc::new(config)),
    )
}

fn info_body(capability: Option<Value>) -> Value {
    let mut body = json!({
        "api_version": "1.0",
        "engine_version": "test",
        "installation_id": INSTALLATION_ID,
        "instance_id": INSTANCE_ID,
        "phase": "ready",
        "supported_operations": ["engine.info"],
        "granted_operations": ["engine.info", "results.delete", "inputs.delete"],
        "required_features": [],
        "limits": {},
        "platform": {"os": "test", "architecture": "test"}
    });
    if let Some(capability) = capability {
        body["storage_lifecycle"] = capability;
    }
    body
}

fn receipt_body() -> Value {
    json!({
        "api_version": "1.0",
        "operation_id": "op_0123456789abcdef0123456789abcdef",
        "kind": "results.delete",
        "target": {"kind": "result", "result_id": RESULT_ID},
        "state": "queued",
        "phase": "accepted",
        "accepted": true,
        "replayed": false,
        "created_at_ms": 1_700_000_000_000_u64,
        "updated_at_ms": 1_700_000_000_000_u64
    })
}

type Recorded = Arc<Mutex<Vec<String>>>;

/// Start a loopback HTTPS server that serves `info` on `GET /v1/info`,
/// `receipt` on `POST /v1/operations`, and records every request line.
async fn start_engine(info: Value) -> (Client, Recorded, oneshot::Sender<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind test HTTPS server");
    let address = listener.local_addr().expect("test server address");
    let (ca_der, acceptor) = test_tls_acceptor();
    let requests: Recorded = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let info_bytes = serde_json::to_vec(&info).expect("encode info response");
    let receipt_bytes = serde_json::to_vec(&receipt_body()).expect("encode receipt response");
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((stream, _)) = accepted else {
                break;
            };
            let acceptor = acceptor.clone();
            let info_bytes = info_bytes.clone();
            let receipt_bytes = receipt_bytes.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let Ok(count) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if count == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..count]);
                    if request.len() > 16_384 {
                        return;
                    }
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                log.lock().expect("request log").push(line.clone());
                let (status, body) = if line.starts_with("GET /v1/info ") {
                    ("200 OK", &info_bytes)
                } else if line.starts_with("POST /v1/operations ") {
                    ("201 Created", &receipt_bytes)
                } else {
                    ("404 Not Found", &Vec::new())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    let client = Client::new(
        ConnectionMaterial::new(
            format!("https://127.0.0.1:{}/", address.port()),
            InstallationId::parse(INSTALLATION_ID.to_owned()).expect("installation ID"),
            InstanceId::parse(INSTANCE_ID.to_owned()).expect("instance ID"),
            ClientId::parse(CLIENT_ID.to_owned()).expect("client ID"),
            ca_der.clone(),
            Sha256::digest(&ca_der).into(),
            SecretToken::new(vec![0x5a; 32]).expect("secret"),
        ),
        ClientLimits::default(),
    )
    .expect("trusted API client");
    (client, requests, stop_tx)
}

fn recorded(requests: &Recorded) -> Vec<String> {
    requests.lock().expect("request log").clone()
}

fn key() -> IdempotencyKey {
    IdempotencyKey::parse("storage-lifecycle-gate").expect("idempotency key")
}

#[tokio::test]
async fn missing_capability_blocks_result_and_input_delete_posts() {
    for input in [false, true] {
        let (client, requests, stop) = start_engine(info_body(None)).await;
        let result = if input {
            client
                .delete_input(INPUT_ID.to_owned(), key())
                .await
                .map(|_| ())
        } else {
            client
                .delete_result(RESULT_ID.to_owned(), key())
                .await
                .map(|_| ())
        };
        assert_eq!(
            result,
            Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
        );
        let sent = recorded(&requests);
        assert_eq!(sent, vec!["GET /v1/info HTTP/1.1"], "input={input}");
        let _ = stop.send(());
    }
}

#[tokio::test]
async fn incompatible_capability_version_blocks_delete_posts() {
    let capability = json!({
        "contract_version": "sl-2.0",
        "supported_kinds": ["results.delete", "storage.inputs.delete"]
    });
    let (client, requests, stop) = start_engine(info_body(Some(capability))).await;
    let result = client
        .delete_result(RESULT_ID.to_owned(), key())
        .await
        .map(|_| ());
    assert_eq!(
        result,
        Err(ClientError::Rejected(ErrorCode::IncompatibleContract))
    );
    assert_eq!(recorded(&requests), vec!["GET /v1/info HTTP/1.1"]);
    let _ = stop.send(());
}

#[tokio::test]
async fn capability_missing_the_requested_kind_blocks_delete_posts() {
    // `storage.inputs.delete` only: a result delete must not POST.
    let inputs_only = json!({
        "contract_version": "sl-0.1",
        "supported_kinds": ["storage.inputs.delete"]
    });
    let (client, requests, stop) = start_engine(info_body(Some(inputs_only))).await;
    let result = client
        .delete_result(RESULT_ID.to_owned(), key())
        .await
        .map(|_| ());
    assert_eq!(
        result,
        Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
    );
    assert_eq!(recorded(&requests), vec!["GET /v1/info HTTP/1.1"]);
    let _ = stop.send(());

    // `results.delete` only: an input delete must not POST.
    let results_only = json!({
        "contract_version": "sl-0.1",
        "supported_kinds": ["results.delete"]
    });
    let (client, requests, stop) = start_engine(info_body(Some(results_only))).await;
    let result = client
        .delete_input(INPUT_ID.to_owned(), key())
        .await
        .map(|_| ());
    assert_eq!(
        result,
        Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
    );
    assert_eq!(recorded(&requests), vec!["GET /v1/info HTTP/1.1"]);
    let _ = stop.send(());
}

#[tokio::test]
async fn supported_sl_0_1_capability_gates_and_posts_the_result_delete() {
    let capability = json!({
        "contract_version": "sl-0.1",
        "supported_kinds": ["results.delete", "storage.inputs.delete"]
    });
    let (client, requests, stop) = start_engine(info_body(Some(capability))).await;
    let receipt = client
        .delete_result(RESULT_ID.to_owned(), key())
        .await
        .expect("advertised capability posts the delete");
    assert_eq!(receipt.kind, "results.delete");
    assert_eq!(receipt.phase, "accepted");
    let sent = recorded(&requests);
    assert_eq!(
        sent,
        vec!["GET /v1/info HTTP/1.1", "POST /v1/operations HTTP/1.1"]
    );
    let _ = stop.send(());
}
