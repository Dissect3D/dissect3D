//! FEAT-08a T-03 over the normal engine's public HTTPS surface: the
//! preparation capability, creator-private listing, deferred FEAT-08b kinds,
//! grant refusal and credential redaction. The normal catalog is empty, so no
//! operation is accepted here; durable acceptance is covered in-crate.
use dissect3d_api::{ClientId, EnrollmentId, TokenDigest};
use dissect3d_engine::{CorePolicy, HttpServer, Store, VerifiedEnrollment};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::oneshot;

const CLIENT: &str = "cli_51515151515151515151515151515151";
const CANARY: &str = "d3d_canary_upstream_secret_987654";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn normal_engine_advertises_preparation_and_refuses_without_accepting() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let path = parent.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).expect("root");
    let lease = AuthorityLease::acquire(&root).expect("authority");
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).expect("store"));
    let identity = store.identity().expect("identity");
    let secret = [0x51_u8; 32];
    store
        .enroll(VerifiedEnrollment::new(
            current_owner_identity().expect("owner"),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            EnrollmentId::parse("enr_51515151515151515151515151515151").expect("enrollment"),
            ClientId::parse(CLIENT).expect("client"),
            TokenDigest::new(Sha256::digest(secret).into()),
        ))
        .expect("enrolled core client");
    let tls_root = OwnedRoot::open(&path, RootPurpose::EngineData).expect("TLS root");
    let server = HttpServer::bind(&tls_root, store.clone(), CorePolicy::default())
        .await
        .expect("listener");
    let base = server.base_url();
    let http = reqwest::Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(server.trust_anchor().0).expect("CA")])
        .no_proxy()
        .build()
        .expect("client");
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.run(stopped));
    let bearer = format!("Bearer {CLIENT}.{}", "51".repeat(32));
    let get = |path: String| {
        let request = http
            .get(format!("{base}{path}"))
            .header("Authorization", &bearer);
        async move {
            let response = request.send().await.expect("response");
            let status = response.status().as_u16();
            (
                status,
                response.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    let post = |key: &str, body: Value| {
        let request = http
            .post(format!("{base}/v1/operations"))
            .header("Authorization", &bearer)
            .header("Idempotency-Key", key)
            .header("Content-Type", "application/json")
            .header(
                dissect3d_api::ACQUISITION_AUTH_HEADER,
                json!({"provider_id":"huggingface","secret":CANARY}).to_string(),
            )
            .body(body.to_string());
        async move {
            let response = request.send().await.expect("response");
            let status = response.status().as_u16();
            let text = response.text().await.expect("body");
            assert!(!text.contains(CANARY), "credential echoed");
            (
                status,
                serde_json::from_str::<Value>(&text).unwrap_or(Value::Null),
            )
        }
    };

    let (status, info) = get("/v1/info".to_owned()).await;
    assert_eq!(status, 200);
    assert_eq!(info["preparation"]["contract_version"], "prep-1.0");
    let (status, page) = get("/v1/operations".to_owned()).await;
    assert_eq!((status, page["items"].clone()), (200, json!([])));

    let body = |kind: &str| {
        json!({"api_version":"1.0","kind":kind,"target":{"kind":"model","selector":"partcrafter@0.1.0"},
            "options":{},"required_features":[]})
    };
    let (status, error) = post("prep", body("models.prepare")).await;
    assert_eq!(
        (status, error["error"]["code"].clone()),
        (403, json!("forbidden"))
    );
    for kind in ["models.update", "runtimes.remove"] {
        let (status, error) = post("deferred", body(kind)).await;
        assert_eq!(
            (status, error["error"]["code"].clone()),
            (503, json!("operation_unavailable"))
        );
    }
    let (_, page) = get("/v1/operations".to_owned()).await;
    assert_eq!(page["items"], json!([]));
    let _ = stop.send(());
    let _ = task.await;
    for entry in std::fs::read_dir(&path).expect("root listing") {
        let file = entry.expect("entry").path();
        if file.is_file() {
            let bytes = match std::fs::read(&file) {
                // The live authority lease locks its range against readers.
                Err(error)
                    if cfg!(windows)
                        && error.raw_os_error() == Some(33)
                        && file.file_name() == Some("authority.lock".as_ref()) =>
                {
                    continue;
                }
                read => read.expect("file"),
            };
            assert!(!bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
        }
    }
}
