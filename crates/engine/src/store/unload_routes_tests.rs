//! FEAT-07a T-08 `models.unload` over real HTTPS on the explicit execution
//! host (prepared r2 package, controller holding idle workers, contained r2
//! worker): grant, decoding, idempotency, creator privacy, active-execution
//! protection and idle release. A normal host answers `operation_unavailable`.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::execution_routes_tests::{enroll, submit, terminal, wait};
use super::fixture_attempts_tests::worker_launch;
use super::*;
use crate::execution::controller::{
    ExecutionDependencies, ExecutionLimits, ExecutionTestHolds, start_with_resources,
};
use crate::execution::loaded::LoadedWorkers;
use crate::execution_fixture::attempts::FixtureAttempts;
use crate::execution_fixture::preparation::{load, prepare};
use crate::http::HttpServer;
use dissect3d_platform::RootPurpose;
use serde_json::{Value, json};
use tokio::sync::oneshot;

const SUPPORT: &str = "test.mesh-copy@fixture-r2";

struct Host {
    _dir: tempfile::TempDir,
    base_url: String,
    ca_der: Vec<u8>,
    ca_sha256: [u8; 32],
    identity: StoreIdentity,
    clients: [(ClientId, [u8; 32]); 2],
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), crate::http::HttpError>>,
}

impl Host {
    /// Two execution clients; the first is also resource-authorized.
    async fn start(execution: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine");
        prepare(&path, &worker_launch()).unwrap();
        let open = || Arc::new(OwnedRoot::open(&path, RootPurpose::EngineData).unwrap());
        let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
        let lease = AuthorityLease::acquire(&root).unwrap();
        let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
        let identity = store.identity().unwrap();
        let clients = [
            enroll(&store, &identity, 0x31),
            enroll(&store, &identity, 0x32),
        ];
        let (client, secret) = &clients[0];
        store
            .authorize_resource_management(reauthorization::VerifiedAuthorization {
                owner: current_owner_identity().unwrap(),
                installation_id: identity.installation_id.clone(),
                instance_id: identity.instance_id.clone(),
                client_id: client.clone(),
                token_digest: TokenDigest::new(Sha256::digest(secret).into()),
                authorization_id: "aut_3333333333333333333333333333aaaa".into(),
            })
            .unwrap();
        let mut fixture = load(&open()).unwrap();
        let catalog = Arc::new(std::mem::replace(
            &mut fixture.catalog,
            crate::support::Catalog::empty(),
        ));
        let readiness = fixture.readiness.clone();
        let server = if execution {
            let attempts_root = open();
            let handle = start_with_resources(
                ExecutionDependencies {
                    store: store.clone(),
                    root: Arc::clone(&attempts_root),
                    source: Arc::new(FixtureAttempts::new(fixture, attempts_root)),
                    limits: ExecutionLimits::CONTROLLED,
                },
                ExecutionTestHolds::default(),
                Arc::new(LoadedWorkers::holding_idle()),
                None,
            );
            HttpServer::bind_with_execution(
                &open(),
                store.clone(),
                CorePolicy::default(),
                catalog,
                readiness,
                Arc::new(handle),
            )
            .await
        } else {
            HttpServer::bind_with_prepared_catalog(
                &open(),
                store.clone(),
                CorePolicy::default(),
                catalog,
                readiness,
            )
            .await
        }
        .unwrap();
        let base_url = server.base_url();
        let (ca_der, ca_sha256) = server.trust_anchor();
        let (ca_der, ca_sha256) = (ca_der.to_vec(), *ca_sha256);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.run(stopped));
        Self {
            _dir: dir,
            base_url,
            ca_der,
            ca_sha256,
            identity,
            clients,
            stop: Some(stop),
            task,
        }
    }

    fn client(&self, n: usize) -> Client {
        let (client, secret) = &self.clients[n];
        Client::new(
            ConnectionMaterial::new(
                self.base_url.clone(),
                self.identity.installation_id.clone(),
                self.identity.instance_id.clone(),
                client.clone(),
                self.ca_der.clone(),
                self.ca_sha256,
                SecretToken::new(secret.to_vec()).unwrap(),
            ),
            ClientLimits::default(),
        )
        .unwrap()
    }

    async fn raw(
        &self,
        n: u8,
        method: reqwest::Method,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let http = reqwest::Client::builder()
            .https_only(true)
            .tls_certs_only([reqwest::Certificate::from_der(&self.ca_der).unwrap()])
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let hex = format!("{n:02x}");
        let bearer = format!("Bearer cli_{}.{}", hex.repeat(16), hex.repeat(32));
        let mut request = http
            .request(method, format!("{}{path}", self.base_url))
            .header(reqwest::header::AUTHORIZATION, bearer);
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn unload(&self, n: u8, key: &str, target: Value) -> (u16, Value) {
        let body = json!({
            "api_version": "1.0",
            "kind": "models.unload",
            "target": target,
            "options": {},
            "required_features": [],
        });
        self.raw(
            n,
            reqwest::Method::POST,
            "/v1/operations",
            Some(key),
            Some(body),
        )
        .await
    }

    async fn operation(&self, n: u8, id: &str) -> (u16, Value) {
        self.raw(
            n,
            reqwest::Method::GET,
            &format!("/v1/operations/{id}"),
            None,
            None,
        )
        .await
    }

    async fn settled(&self, id: &str) -> Value {
        for _ in 0..400 {
            let (status, snapshot) = self.operation(0x31, id).await;
            assert_eq!(status, 200, "{snapshot}");
            if !matches!(snapshot["state"].as_str(), Some("queued" | "running")) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the unload never settled");
    }

    async fn loaded_models(&self) -> usize {
        let (status, page) = self
            .raw(
                0x31,
                reqwest::Method::GET,
                "/v1/models?loaded=true",
                None,
                None,
            )
            .await;
        assert_eq!(status, 200, "{page}");
        page["items"].as_array().unwrap().len()
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let _ = tokio::time::timeout(Duration::from_secs(15), self.task).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unload_needs_its_grant_decodes_strictly_and_is_idempotent_and_private() {
    let host = Host::start(true).await;
    let all = json!({"kind": "all_loaded"});
    // An execution-only credential (it holds `engine.shutdown`) lacks the grant.
    let (status, error) = host.unload(0x32, "u-a", all.clone()).await;
    assert_eq!(
        (status, error["error"]["code"].as_str()),
        (403, Some("forbidden"))
    );

    let (status, receipt) = host.unload(0x31, "u-b", all.clone()).await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(receipt["target"], all);
    assert_eq!(
        (receipt["accepted"].as_bool(), receipt["replayed"].as_bool()),
        (Some(true), Some(false))
    );
    let id = receipt["operation_id"].as_str().unwrap().to_owned();
    let snapshot = host.settled(&id).await;
    assert_eq!(snapshot["kind"], "models.unload");
    assert_eq!(snapshot["target"], all);
    assert_eq!(
        (snapshot["state"].as_str(), snapshot["phase"].as_str()),
        (Some("succeeded"), Some("already_unloaded"))
    );
    assert_eq!(snapshot["error"], Value::Null);

    let (status, replay) = host.unload(0x31, "u-b", all.clone()).await;
    assert_eq!(
        (
            status,
            replay["operation_id"].as_str(),
            replay["replayed"].as_bool()
        ),
        (200, Some(id.as_str()), Some(true))
    );
    let (status, error) = host
        .unload(0x31, "u-b", json!({"kind": "model", "selector": SUPPORT}))
        .await;
    assert_eq!(
        (status, error["error"]["code"].as_str()),
        (409, Some("idempotency_conflict"))
    );
    let (status, error) = host
        .unload(
            0x31,
            "u-c",
            json!({"kind": "model", "selector": "nonexistent.model@r0"}),
        )
        .await;
    assert_eq!(
        (status, error["error"]["code"].as_str()),
        (404, Some("not_found"))
    );
    for body in [
        json!({"api_version": "1.0", "kind": "models.unload", "target": all, "options": {"force": true}, "required_features": []}),
        json!({"api_version": "1.0", "kind": "models.unload", "target": {"kind": "all_loaded", "x": 1}, "options": {}, "required_features": []}),
    ] {
        let (status, error) = host
            .raw(
                0x31,
                reqwest::Method::POST,
                "/v1/operations",
                Some("u-d"),
                Some(body),
            )
            .await;
        assert_eq!(
            (status, error["error"]["code"].as_str()),
            (400, Some("invalid_request"))
        );
    }
    // Creator-private.
    let (status, _) = host.operation(0x32, &id).await;
    assert_eq!(status, 404);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executing_job_is_protected_and_an_idle_worker_is_released() {
    let host = Host::start(true).await;
    let client = host.client(0);
    let model = json!({"kind": "model", "selector": SUPPORT});
    let (held, _) = submit(&client, "job-held", json!({"hold_before_candidate": true})).await;
    wait(&client, &held.job_id, |s| s.summary.phase == "executing").await;
    let (status, error) = host.unload(0x31, "u-busy", model.clone()).await;
    assert_eq!(
        (status, error["error"]["code"].as_str()),
        (409, Some("active_execution_protected"))
    );
    assert_eq!(error["error"]["details"]["active_attempt_count"], 1);
    let snapshot = client.execution_job(&held.job_id).await.unwrap();
    assert_eq!(snapshot.summary.state, ExecutionJobState::Running);
    assert!(!snapshot.summary.cancellation.requested);
    client.cancel_execution_job(&held.job_id).await.unwrap();
    wait(&client, &held.job_id, terminal).await;

    // A successful attempt stays loaded and idle until unloaded.
    let (done, _) = submit(&client, "job-done", json!({})).await;
    let finished = wait(&client, &done.job_id, terminal).await;
    assert_eq!(finished.summary.state, ExecutionJobState::Succeeded);
    assert_eq!(host.loaded_models().await, 1);
    let (status, receipt) = host.unload(0x31, "u-idle", model.clone()).await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(receipt["target"], model);
    let snapshot = host
        .settled(receipt["operation_id"].as_str().unwrap())
        .await;
    assert_eq!(
        (snapshot["state"].as_str(), snapshot["phase"].as_str()),
        (Some("succeeded"), Some("unload_committed"))
    );
    assert_eq!(host.loaded_models().await, 0);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_without_resource_management_does_not_offer_unload() {
    let host = Host::start(false).await;
    let (status, error) = host
        .unload(0x31, "u-none", json!({"kind": "all_loaded"}))
        .await;
    assert_eq!(
        (status, error["error"]["code"].as_str()),
        (503, Some("operation_unavailable"))
    );
    host.stop().await;
}
