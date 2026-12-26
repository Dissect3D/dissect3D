use super::*;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn};
use futures_util::StreamExt;

const SELECTOR: &str = "dissect3d-artifact-read";
const PROFILE: &str = "single-range-v1";
const SHA256: &str = "x-content-sha256";

fn seed(host: &TestHost, bytes: &[u8]) -> SeededResult {
    seed_committed_result(
        &host.path,
        host.root(),
        SeedSpec {
            client_id: CLIENT_A,
            acceptance_seq: 1,
            pub_seq: 1,
            n: 7,
            artifact_bytes: bytes.to_vec(),
            override_features: None,
            override_version: None,
        },
    )
}

fn seed_chunked(host: &TestHost, bytes: &[u8]) -> SeededResult {
    let seeded = seed(host, bytes);
    let mut manifest: Value =
        serde_json::from_str(include_str!("../../../api/tests/fixtures/part-set-v1.json")).unwrap();
    manifest["result_id"] = json!(seeded.result_id);
    manifest["job_id"] = json!(seeded.job_id);
    manifest["attempt_id"] = json!(seeded.attempt_id);
    manifest["publication_id"] = json!(seeded.publication_id);
    manifest["files"][0]["artifact_id"] = json!(seeded.artifact_id);
    manifest["files"][0]["filename"] = json!("mesh.obj");
    manifest["files"][0]["media_type"] = json!("application/octet-stream");
    manifest["files"][0]["byte_length"] = json!(bytes.len());
    manifest["files"][0]["sha256"] = json!(super::super::hex_sha256(&Sha256::digest(bytes).into()));
    manifest["components"][0]["artifact_ids"][0] = json!(seeded.artifact_id);
    let manifest = serde_json::to_vec(&manifest).unwrap();
    dissect3d_api::decode_part_set_manifest(&manifest).unwrap();
    std::fs::write(
        host.path
            .join("results/objects")
            .join(&seeded.publication_id),
        &manifest,
    )
    .unwrap();
    let db = rusqlite::Connection::open(host.path.join("metadata.sqlite3")).unwrap();
    db.execute(
        "UPDATE result_files SET byte_length=?1,sha256=?2 WHERE object_name=?3",
        rusqlite::params![
            manifest.len() as i64,
            Sha256::digest(&manifest).as_slice(),
            seeded.publication_id,
        ],
    )
    .unwrap();
    seeded
}

fn request_range(
    http: &reqwest::Client,
    base_url: &str,
    artifact_id: &str,
    range: &str,
) -> reqwest::RequestBuilder {
    http.get(format!("{base_url}/v1/artifacts/{artifact_id}"))
        .header(SELECTOR, PROFILE)
        .header(header::RANGE, range)
        .timeout(Duration::from_secs(8))
}

#[tokio::test]
async fn unsatisfiable_interval_requires_verified_owner_access() {
    let host = TestHost::start().await;
    host.enroll_execution(CLIENT_A, "enr_11111111111111111111111111111111", SECRET_A);
    host.enroll_execution(CLIENT_B, "enr_22222222222222222222222222222222", SECRET_B);
    let data = b"committed bytes";
    let seeded = seed(&host, data);
    let http = host.raw_http();
    let request = || {
        request_range(
            &http,
            &host.base_url,
            &seeded.artifact_id,
            "bytes=184467440737095516161-",
        )
    };
    let owner = TestHost::bearer(CLIENT_A, SECRET_A);
    let denied = request()
        .header(header::AUTHORIZATION, TestHost::bearer(CLIENT_B, SECRET_B))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    for name in ["content-range", "accept-ranges", "etag", SHA256] {
        assert!(!denied.headers().contains_key(name));
    }
    let response = request()
        .header(header::AUTHORIZATION, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes */15");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response.headers().contains_key(header::ETAG));
    assert!(!response.headers().contains_key(SHA256));

    let stale_validator = request()
        .header(header::AUTHORIZATION, &owner)
        .header(header::IF_RANGE, "\"stale\"")
        .send()
        .await
        .unwrap();
    assert_eq!(stale_validator.status(), StatusCode::OK);
    assert_eq!(stale_validator.bytes().await.unwrap().as_ref(), data);

    for malformed in [
        "bytes=184467440737095516161-184467440737095516160",
        "bytes=+1-2",
        "bytes=1 -2",
    ] {
        let response = request_range(&http, &host.base_url, &seeded.artifact_id, malformed)
            .header(header::AUTHORIZATION, &owner)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{malformed}");
    }
    let manifest_uri = format!("{}/v1/results/{}/manifest", host.base_url, seeded.result_id);
    let response = http
        .get(manifest_uri)
        .header(header::AUTHORIZATION, &owner)
        .header(SELECTOR, PROFILE)
        .header(header::RANGE, "bytes=0-1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let path = host.path.join("results/objects").join(&seeded.artifact_id);
    std::fs::write(&path, b"tampered bytes!").unwrap();
    let damaged = request()
        .header(header::AUTHORIZATION, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(damaged.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!damaged.headers().contains_key(header::CONTENT_RANGE));
}

#[tokio::test]
async fn tls_partial_delivery_checks_revocation_at_verified_chunk_boundary() {
    let host = TestHost::start().await;
    host.enroll_execution(CLIENT_A, "enr_11111111111111111111111111111111", SECRET_A);
    let chunk = super::super::ARTIFACT_STREAM_CHUNK_BYTES;
    let data: Vec<u8> = (0..(chunk * 17 + 17)).map(|i| (i % 251) as u8).collect();
    let seeded = seed_chunked(&host, &data);
    let start = chunk * 2 - 13;
    let end = start + 262_145;
    let range = format!("bytes={start}-{}", end - 1);
    let owner = TestHost::bearer(CLIENT_A, SECRET_A);
    let http = host.raw_http();

    // The start lies inside the second on-disk chunk, and the interval
    // crosses several witness boundaries and the control response cap.
    let complete = request_range(&http, &host.base_url, &seeded.artifact_id, &range)
        .header(header::AUTHORIZATION, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(complete.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(complete.headers()[header::CONTENT_LENGTH], "262145");
    assert_eq!(
        complete.headers()[header::CONTENT_RANGE],
        format!("bytes {start}-{}/{}", end - 1, data.len())
    );
    assert_eq!(complete.bytes().await.unwrap().as_ref(), &data[start..end]);

    let mut server = HttpServer::bind(host.root(), host.store().clone(), CorePolicy::default())
        .await
        .unwrap();
    server.publication_recovery = None;
    let gate_url = server.base_url();
    let (pending_tx, pending_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let gate = Arc::new(tokio::sync::Mutex::new(Some((pending_tx, resume_rx))));
    server.router = server
        .router
        .layer(from_fn(move |request: Request, next: Next| {
            let gate = gate.clone();
            async move {
                let response = next.run(request).await;
                if response.status() != StatusCode::PARTIAL_CONTENT {
                    return response;
                }
                let (pending, resume) = gate.lock().await.take().unwrap();
                let (parts, body) = response.into_parts();
                let mut stream = body.into_data_stream();
                let first = stream.next().await.unwrap().unwrap();
                let first_len = first.len();
                let remaining = futures_util::stream::once(async move {
                    pending.send(first_len).unwrap();
                    resume.await.unwrap();
                    stream
                })
                .flatten();
                let stream = futures_util::stream::once(async move { Ok(first) }).chain(remaining);
                axum::response::Response::from_parts(parts, Body::from_stream(stream))
            }
        }));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let listener = tokio::spawn(server.run(shutdown_rx));
    let mut partial = request_range(&http, &gate_url, &seeded.artifact_id, &range)
        .header(header::AUTHORIZATION, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    let mut delivered = partial.chunk().await.unwrap().unwrap().to_vec();
    let offered = tokio::time::timeout(Duration::from_secs(3), pending_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered, 13);
    assert!(
        offered < end - start,
        "response must still have pending server bytes"
    );
    host.client(CLIENT_A, SECRET_A).revoke_self().await.unwrap();
    resume_tx.send(()).unwrap();
    loop {
        match partial.chunk().await {
            Ok(Some(bytes)) => delivered.extend_from_slice(&bytes),
            Ok(None) => panic!("revocation completed the advertised interval"),
            Err(_) => break,
        }
    }
    assert_eq!(delivered, data[start..start + offered]);
    let denied = request_range(&http, &gate_url, &seeded.artifact_id, &range)
        .header(header::AUTHORIZATION, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key(header::CONTENT_RANGE));
    shutdown_tx.send(()).unwrap();
    listener.await.unwrap().unwrap();
}
