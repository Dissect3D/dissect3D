//! FEAT-07a T-08 through the public engine API: a normal host (no explicit
//! execution host, so no resource management) refuses `models.unload` with
//! `503 operation_unavailable` after strict decoding, while every other
//! operation kind keeps the unchanged `engine.shutdown` path.
//!
//! The execution host's unload lifecycle is covered in-process by the
//! engine's `unload_routes_tests` and `unload_service_tests`, and outside-in
//! by `S-05`, `S-07` and `S-08`.
use dissect3d_api::{ClientId, EnrollmentId, TokenDigest};
use dissect3d_engine::{CorePolicy, HttpServer, Store, VerifiedEnrollment};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_normal_host_refuses_unload_and_keeps_the_shutdown_path() {
    let parent = tempfile::TempDir::new().expect("temporary parent");
    let root_path = parent.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).expect("root");
    let lease = AuthorityLease::acquire(&root).expect("authority");
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).expect("store"));
    let identity = store.identity().expect("identity");
    let client = "cli_4444444444444444444444444444aaaa";
    let secret = [44_u8; 32];
    store
        .enroll(VerifiedEnrollment::new(
            current_owner_identity().expect("owner"),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            EnrollmentId::parse("enr_4444444444444444444444444444aaaa").expect("enrollment"),
            ClientId::parse(client).expect("client"),
            TokenDigest::new(Sha256::digest(secret).into()),
        ))
        .expect("credential");
    let tls_root = OwnedRoot::open(&root_path, RootPurpose::EngineData).expect("TLS root");
    let server = HttpServer::bind(&tls_root, store, CorePolicy::default())
        .await
        .expect("listener");
    let base_url = server.base_url();
    let ca_der = server.trust_anchor().0.to_vec();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.run(stopped));
    let http = reqwest::Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(&ca_der).expect("anchor")])
        .no_proxy()
        .build()
        .expect("HTTPS client");
    let bearer = format!("Bearer {client}.{}", "2c".repeat(32));
    let post = |key: &'static str, body: &'static str| {
        http.post(format!("{base_url}/v1/operations"))
            .header(reqwest::header::AUTHORIZATION, bearer.clone())
            .header("Idempotency-Key", key)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
    };
    let unload = r#"{"api_version":"1.0","kind":"models.unload","target":{"kind":"all_loaded"},
        "options":{},"required_features":[]}"#;
    let cases = [
        // No resource management on this host.
        (unload, 503, "operation_unavailable"),
        // Duplicate keys are refused before any kind is acted on.
        (
            r#"{"kind":"models.unload","kind":"engine.shutdown"}"#,
            400,
            "invalid_request",
        ),
        // Another kind keeps the unchanged `engine.shutdown` answer.
        (
            r#"{"api_version":"1.0","kind":"models.load","target":{"kind":"engine",
            "instance_id":"eng_00000000000000000000000000000000"},"options":{},
            "required_features":[]}"#,
            503,
            "operation_unavailable",
        ),
    ];
    for (index, (body, status, code)) in cases.into_iter().enumerate() {
        let key = ["k-0", "k-1", "k-2"][index];
        let response = post(key, body).await.expect("response");
        assert_eq!(response.status().as_u16(), status, "case {index}");
        let error: serde_json::Value = response.json().await.expect("error body");
        assert_eq!(error["error"]["code"], code, "case {index}");
    }
    let _ = stop.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(15), task).await;
}
