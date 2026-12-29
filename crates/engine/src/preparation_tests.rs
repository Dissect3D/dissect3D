//! Preparation routes over loopback HTTPS cover durable acceptance, idempotent
//! replay, creator-private listing, admission and acquisition credentials.
use super::gate::{
    AccessPrerequisite, HostAccelerator, HostArch, HostFacts, HostOs, ProfileFacts, ProfileTarget,
    TargetAccelerator,
};
use super::*;
use crate::credentials::{ScopeBundle, VerifiedEnrollment};
use crate::http::HttpServer;
use crate::policy::CorePolicy;
use crate::store::{StoreIdentity, reauthorization::VerifiedAuthorization};
use dissect3d_api::{ClientId, EnrollmentId, TokenDigest};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

const MODEL: &str = "test.mesh-copy@fixture-r1";
const RUNTIME: &str = "test.cpu@fixture-r1";
/// Captured from the engine that still wrote the retired offline revisions.
const PRIOR_V2_READINESS: &str =
    include_str!("../tests/fixtures/preparation/readiness_v2_prior.jsonl");
const CANARY: &str = "d3d_canary_upstream_secret_987654";

fn windows_host() -> HostFacts {
    HostFacts {
        hardware_class: None,
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some("552.12".to_owned()),
        },
    }
}

fn cuda_profile(tested: bool, access: AccessPrerequisite) -> ProfileFacts {
    ProfileFacts {
        target: Some(ProfileTarget {
            accelerator: TargetAccelerator::NvidiaCuda,
            os: HostOs::Windows,
            arch: HostArch::X86_64,
            min_driver_version: None,
        }),
        mps_assessment_permits: false,
        known_incompatibility: false,
        declaration_valid: true,
        access,
        tested_support: tested,
    }
}

struct Host {
    dir: tempfile::TempDir,
    base_url: String,
    ca_der: Vec<u8>,
    store: Arc<Store>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<Result<(), crate::http::HttpError>>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        #[cfg(unix)]
        make_fixture_installations_removable(&self.dir.path().join("engine/installations"));
    }
}

#[cfg(unix)]
fn make_fixture_installations_removable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.is_dir() {
        return;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(path).unwrap() {
        make_fixture_installations_removable(&entry.unwrap().path());
    }
}

fn enroll(store: &Store, identity: &StoreIdentity, n: u8, scopes: &[ScopeBundle]) {
    let secret = [n; 32];
    let digest = TokenDigest::new(Sha256::digest(secret).into());
    let hex = format!("{n:02x}").repeat(16);
    let client = ClientId::parse(format!("cli_{hex}")).unwrap();
    store
        .enroll(VerifiedEnrollment::new_submission_access(
            current_owner_identity().unwrap(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            EnrollmentId::parse(format!("enr_{hex}")).unwrap(),
            client.clone(),
            digest.clone(),
        ))
        .unwrap();
    if !scopes.is_empty() {
        store
            .authorize_scopes(
                VerifiedAuthorization {
                    owner: current_owner_identity().unwrap(),
                    installation_id: identity.installation_id.clone(),
                    instance_id: identity.instance_id.clone(),
                    client_id: client,
                    token_digest: digest,
                    authorization_id: format!("aut_{hex}"),
                },
                scopes,
            )
            .unwrap();
    }
}

fn enroll_preparation_clients(store: &Store) {
    let identity = store.identity().unwrap();
    enroll(store, &identity, 0x41, &[ScopeBundle::Preparation]);
    enroll(
        store,
        &identity,
        0x42,
        &[ScopeBundle::Preparation, ScopeBundle::Qualification],
    );
    enroll(store, &identity, 0x43, &[]);
    enroll(store, &identity, 0x44, &[ScopeBundle::Preparation]);
}

impl Host {
    /// Clients 0x41 (preparation), 0x42 (preparation + qualification),
    /// 0x43 (core only) and 0x44 (preparation, a second creator).
    async fn start(host: HostFacts, profile: Option<ProfileFacts>) -> Self {
        Self::start_composed(host, profile, crate::support::fixture_catalog(), None).await
    }

    async fn start_composed(
        host: HostFacts,
        profile: Option<ProfileFacts>,
        catalog: Catalog,
        provider: Option<url::Url>,
    ) -> Self {
        Self::start_composed_source(HostSource::Fixed(host), profile, catalog, provider).await
    }

    async fn start_composed_source(
        host: HostSource,
        profile: Option<ProfileFacts>,
        catalog: Catalog,
        provider: Option<url::Url>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine");
        let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
        let lease = AuthorityLease::acquire(&root).unwrap();
        let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
        enroll_preparation_clients(&store);
        Self::serve(dir, store, host, profile, catalog, provider).await
    }

    /// Stop the engine, let `edit` change the closed database, and open it again.
    async fn reopen(
        mut self,
        host: HostFacts,
        profile: Option<ProfileFacts>,
        catalog: Catalog,
        provider: Option<url::Url>,
        edit: impl FnOnce(&std::path::Path),
    ) -> Self {
        self.stop.take().unwrap().send(()).unwrap();
        self.task.take().unwrap().await.unwrap().unwrap();
        let path = self.dir.path().join("engine");
        // Moving the folder out keeps the unix cleanup in `drop` away from it.
        let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
        assert_eq!(Arc::strong_count(&self.store), 1, "the Store stays open");
        drop(self);
        edit(&path.join("metadata.sqlite3"));
        let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
        let lease = AuthorityLease::acquire(&root).unwrap();
        let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
        Self::serve(
            dir,
            store,
            HostSource::Fixed(host),
            profile,
            catalog,
            provider,
        )
        .await
    }

    async fn serve(
        dir: tempfile::TempDir,
        store: Arc<Store>,
        host: HostSource,
        profile: Option<ProfileFacts>,
        catalog: Catalog,
        provider: Option<url::Url>,
    ) -> Self {
        let path = dir.path().join("engine");
        let server =
            bind_preparation_host(&path, store.clone(), host, profile, catalog, provider).await;
        let base_url = server.base_url();
        let ca_der = server.trust_anchor().0.to_vec();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.run(stopped));
        Self {
            dir,
            base_url,
            ca_der,
            store,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn raw(
        &self,
        n: u8,
        method: reqwest::Method,
        path: &str,
        key: Option<&str>,
        body: Option<String>,
        acquisition: Option<String>,
    ) -> (u16, String) {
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
        if let Some(value) = acquisition {
            request = request.header(dissect3d_api::ACQUISITION_AUTH_HEADER, value);
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn prepare(
        &self,
        n: u8,
        key: &str,
        kind: &str,
        target: Value,
        options: Value,
        acquisition: Option<String>,
    ) -> (u16, Value) {
        let body = json!({
            "api_version": "1.0", "kind": kind, "target": target,
            "options": options, "required_features": [],
        });
        let (status, text) = self
            .raw(
                n,
                reqwest::Method::POST,
                "/v1/operations",
                Some(key),
                Some(body.to_string()),
                acquisition,
            )
            .await;
        assert!(!text.contains(CANARY), "response leaked the credential");
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn get(&self, n: u8, path: &str) -> (u16, Value) {
        let (status, text) = self
            .raw(n, reqwest::Method::GET, path, None, None, None)
            .await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

async fn bind_preparation_host(
    path: &std::path::Path,
    store: Arc<Store>,
    host: HostSource,
    profile: Option<ProfileFacts>,
    catalog: Catalog,
    provider: Option<url::Url>,
) -> HttpServer {
    let tls_root = OwnedRoot::open(path, RootPurpose::EngineData).unwrap();
    HttpServer::bind_composed(
        &tls_root,
        store,
        CorePolicy::default(),
        Arc::new(catalog),
        ResourceMonitor::disabled(),
        Box::new(move |store, catalog, _| {
            let mut service = PreparationService::new(store, catalog, host);
            if let Some(provider) = provider {
                service = service.with_fixture_realizer(provider);
            }
            match profile {
                Some(facts) => service.with_profile_override(facts),
                None => service,
            }
        }),
    )
    .await
    .unwrap()
}

fn model() -> Value {
    json!({"kind": "model", "selector": MODEL})
}

fn credential(provider: &str, secret: &str) -> String {
    json!({"provider_id": provider, "secret": secret}).to_string()
}

fn code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn info_advertises_preparation_and_durable_prepare_replays_by_key() {
    let gated = AccessPrerequisite::TokenRequired {
        provider_id: "huggingface".to_owned(),
    };
    let host = Host::start(windows_host(), Some(cuda_profile(true, gated))).await;
    let (status, info) = host.get(0x41, "/v1/info").await;
    assert_eq!(status, 200);
    assert_eq!(info["preparation"]["contract_version"], "prep-1.0");
    assert_eq!(
        info["preparation"]["supported_kinds"],
        json!([
            "models.prepare",
            "models.verify",
            "runtimes.prepare",
            "runtimes.verify"
        ])
    );
    assert!(
        info["granted_operations"]
            .as_array()
            .unwrap()
            .contains(&json!("models.prepare"))
    );

    // A declared token prerequisite needs the matching provider credential.
    let (status, body) = host
        .prepare(0x41, "prep-1", "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!(
        (status, code(&body)),
        (409, "acquisition_prerequisite_missing")
    );
    let (status, first) = host
        .prepare(
            0x41,
            "prep-1",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{first}");
    assert_eq!(first["state"], "queued");
    assert_eq!(first["replayed"], false);
    assert_eq!(first["target"]["kind"], "model");
    let id = first["operation_id"].as_str().unwrap().to_owned();

    // Credential rotation preserves exact replay. Changed consent conflicts.
    let (status, replay) = host
        .prepare(
            0x41,
            "prep-1",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", "rotated-token")),
        )
        .await;
    assert_eq!((status, replay["replayed"].clone()), (200, json!(true)));
    assert_eq!(replay["operation_id"], id.as_str());
    let (status, conflict) = host
        .prepare(
            0x41,
            "prep-1",
            "models.prepare",
            model(),
            json!({"evaluation_consent": true}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!((status, code(&conflict)), (409, "idempotency_conflict"));
    let runtime = json!({"kind": "model", "selector": MODEL, "runtime_selector": RUNTIME});
    let (status, explicit) = host
        .prepare(
            0x41,
            "prep-1",
            "models.prepare",
            runtime,
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    // The explicit default runtime resolves to the same immutable target.
    assert_eq!((status, explicit["operation_id"].clone()), (200, json!(id)));

    let (status, snapshot) = host.get(0x41, &format!("/v1/operations/{id}")).await;
    assert_eq!(status, 200);
    assert_eq!(snapshot["kind"], "models.prepare");
    assert_eq!(snapshot["phase"], "accepted");
    assert_eq!(snapshot["active_realization_id"], Value::Null);
    // Creator privacy: another client sees neither the snapshot nor the row.
    let (status, _) = host.get(0x44, &format!("/v1/operations/{id}")).await;
    assert_eq!(status, 404);

    // The credential reached neither SQLite nor its sidecars.
    for entry in std::fs::read_dir(host.dir.path().join("engine")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = match std::fs::read(&path) {
                // The live authority lease locks its range against readers.
                Err(error)
                    if cfg!(windows)
                        && error.raw_os_error() == Some(33)
                        && path.file_name() == Some("authority.lock".as_ref()) =>
                {
                    continue;
                }
                read => read.unwrap(),
            };
            assert!(
                !bytes
                    .windows(CANARY.len())
                    .any(|window| window == CANARY.as_bytes()),
                "{path:?} contains the credential"
            );
        }
    }
    drop(host.store.clone());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_list_is_paginated_creator_private_and_strict() {
    let host = Host::start(
        windows_host(),
        Some(cuda_profile(true, AccessPrerequisite::None)),
    )
    .await;
    for (key, kind, target) in [
        ("list-1", "models.prepare", model()),
        ("list-2", "models.verify", model()),
        (
            "list-3",
            "runtimes.prepare",
            json!({"kind":"runtime","selector":RUNTIME}),
        ),
    ] {
        let (status, body) = host.prepare(0x41, key, kind, target, json!({}), None).await;
        assert_eq!(status, 201, "{body}");
    }
    let (status, page) = host.get(0x41, "/v1/operations?limit=2").await;
    assert_eq!(status, 200);
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let (status, rest) = host
        .get(0x41, &format!("/v1/operations?limit=2&cursor={cursor}"))
        .await;
    assert_eq!(status, 200);
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert_eq!(rest["next_cursor"], Value::Null);
    let (_, filtered) = host.get(0x41, "/v1/operations?kind=models.verify").await;
    assert_eq!(filtered["items"][0]["kind"], "models.verify");
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);
    let (_, queued) = host.get(0x41, "/v1/operations?state=queued").await;
    assert_eq!(queued["items"].as_array().unwrap().len(), 3);
    let (_, other) = host.get(0x44, "/v1/operations").await;
    assert_eq!(other["items"], json!([]));
    for bad in [
        "/v1/operations?limit=0",
        "/v1/operations?limit=101",
        "/v1/operations?limit=x",
        "/v1/operations?state=done",
        "/v1/operations?unknown=1",
        "/v1/operations?limit=1&limit=2",
        "/v1/operations?cursor=not-a-cursor",
    ] {
        let (status, body) = host.get(0x41, bad).await;
        assert_eq!((status, code(&body)), (400, "invalid_request"), "{bad}");
    }
    // A cursor is bound to its creator and filters.
    let (status, _) = host
        .get(0x44, &format!("/v1/operations?limit=2&cursor={cursor}"))
        .await;
    assert_eq!(status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_shapes_grants_deferred_kinds_and_credential_edge_fail_closed() {
    let host = Host::start(
        windows_host(),
        Some(cuda_profile(true, AccessPrerequisite::None)),
    )
    .await;
    let (status, body) = host
        .prepare(0x43, "core", "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!((status, code(&body)), (403, "forbidden"));
    let (status, body) = host
        .prepare(
            0x41,
            "opt",
            "models.prepare",
            model(),
            json!({"secret": CANARY}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (400, "invalid_request"));
    let (status, body) = host
        .prepare(
            0x41,
            "mismatch",
            "runtimes.prepare",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (400, "invalid_request"));
    let (status, body) = host
        .prepare(
            0x41,
            "missing",
            "models.prepare",
            json!({"kind":"model","selector":"absent@r1"}),
            json!({}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (404, "not_found"));
    let (status, body) = host
        .prepare(
            0x41,
            "variant",
            "models.prepare",
            json!({"kind":"model","selector":MODEL,"variant":"absent"}),
            json!({}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (422, "invalid_input"));
    for kind in DEFERRED_KINDS {
        let (status, body) = host
            .prepare(0x41, "deferred", kind, model(), json!({}), None)
            .await;
        assert_eq!(
            (status, code(&body)),
            (503, "operation_unavailable"),
            "{kind}"
        );
    }
    // Verification never carries a credential; malformed headers fail.
    let (status, body) = host
        .prepare(
            0x41,
            "verify-cred",
            "models.verify",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!((status, code(&body)), (400, "invalid_request"));
    for bad in [
        format!("{{\"provider_id\":\"hf\",\"secret\":\"{CANARY}\",\"extra\":1}}"),
        format!("{{\"provider_id\":\"HF\",\"secret\":\"{CANARY}\"}}"),
        "{\"provider_id\":\"hf\",\"secret\":\"\"}".to_owned(),
        credential("hf", &"x".repeat(4100)),
        "not json".to_owned(),
    ] {
        let (status, body) = host
            .prepare(
                0x41,
                "bad-cred",
                "models.prepare",
                model(),
                json!({}),
                Some(bad),
            )
            .await;
        assert_eq!((status, code(&body)), (400, "invalid_request"));
    }
    // No operation was durably accepted by any refused request.
    let (_, page) = host.get(0x41, "/v1/operations").await;
    assert_eq!(page["items"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_tiers_reach_the_route_before_any_durable_acceptance() {
    // Untested profile on an eligible target.
    let host = Host::start(
        windows_host(),
        Some(cuda_profile(false, AccessPrerequisite::None)),
    )
    .await;
    let (status, body) = host
        .prepare(
            0x41,
            "q-a",
            "models.prepare",
            model(),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (403, "forbidden"));
    let (status, body) = host
        .prepare(0x42, "q-b", "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!((status, code(&body)), (409, "evaluation_consent_required"));
    let (_, page) = host.get(0x42, "/v1/operations").await;
    assert_eq!(page["items"], json!([]));
    let (status, body) = host
        .prepare(
            0x42,
            "q-d",
            "models.prepare",
            model(),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{body}");
    drop(host);

    // An out-of-scope host refuses even with consent and the grant.
    let linux = Host::start(
        HostFacts {
            hardware_class: None,
            os: HostOs::Linux,
            ..windows_host()
        },
        Some(cuda_profile(true, AccessPrerequisite::None)),
    )
    .await;
    let (status, body) = linux
        .prepare(
            0x42,
            "linux",
            "models.prepare",
            model(),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (409, "incompatible_profile"));
    drop(linux);

    // Real declarations without a realization are CPU-only profiles.
    let undeclared = Host::start(windows_host(), None).await;
    let (status, body) = undeclared
        .prepare(
            0x42,
            "cpu",
            "runtimes.prepare",
            json!({"kind":"runtime","selector":RUNTIME}),
            json!({"evaluation_consent": true}),
            None,
        )
        .await;
    assert_eq!((status, code(&body)), (409, "incompatible_profile"));
}

#[test]
fn job_admission_gates_only_production_selections() {
    let dir = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let identity = store.identity().unwrap();
    let mut catalog = crate::support::fixture_catalog();
    let request: dissect3d_api::JobRequest = serde_json::from_value(json!({
        "api_version": "1.0", "support_ref": MODEL,
        "task": {"id": "dissect3d.test.mesh-copy", "version": "1.0"},
        "inputs": {}, "parameters": {}, "required_features": [], "evaluation_consent": false,
    }))
    .unwrap();
    let context = AuthContext {
        installation_id: identity.installation_id.clone(),
        client_id: ClientId::parse(format!("cli_{}", "45".repeat(16))).unwrap(),
        granted_operations: vec!["jobs.submit".to_owned()],
    };
    let fixture = PreparationService::new(
        store.clone(),
        Arc::new(catalog.clone()),
        HostSource::Fixed(HostFacts {
            hardware_class: None,
            os: HostOs::Linux,
            ..windows_host()
        }),
    );
    // Test-only fixtures keep their own admission path.
    assert_eq!(fixture.admit_job(&context, &request), Ok(None));
    for model in catalog.models.values_mut() {
        model.test_only = false;
    }
    let catalog = Arc::new(catalog);
    let linux = PreparationService::new(
        store.clone(),
        catalog.clone(),
        HostSource::Fixed(HostFacts {
            hardware_class: None,
            os: HostOs::Linux,
            ..windows_host()
        }),
    );
    assert_eq!(
        linux.admit_job(&context, &request),
        Err(ErrorCode::IncompatibleProfile)
    );
    let untested = PreparationService::new(store, catalog, HostSource::Fixed(windows_host()))
        .with_profile_override(cuda_profile(false, AccessPrerequisite::None));
    assert_eq!(
        untested.admit_job(&context, &request),
        Err(ErrorCode::Forbidden)
    );
}

#[tokio::test]
async fn preparation_replay_uses_durable_binding_after_host_eligibility_changes() {
    let host = Host::start(
        windows_host(),
        Some(cuda_profile(true, AccessPrerequisite::None)),
    )
    .await;
    let store = host.store.clone();
    let context = store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();
    let request = || {
        dissect3d_api::decode_json::<PreparationOperationRequest>(
            &serde_json::to_vec(&json!({
                "api_version": "1.0", "kind": "models.prepare", "target": model(),
                "options": {}, "required_features": [],
            }))
            .unwrap(),
        )
        .unwrap()
    };
    let key = || IdempotencyKey::parse("replay-after-host-change").unwrap();
    let profile = cuda_profile(false, AccessPrerequisite::None);
    let catalog = Arc::new(crate::support::fixture_catalog());
    let ready = PreparationService::new(
        store.clone(),
        catalog.clone(),
        HostSource::Fixed(windows_host()),
    )
    .with_profile_override(cuda_profile(true, AccessPrerequisite::None));
    let initial = ready
        .submit(context.clone(), key(), request(), None)
        .await
        .unwrap();
    let now_ineligible = PreparationService::new(store, catalog, HostSource::Fixed(windows_host()))
        .with_profile_override(profile);
    let replay = now_ineligible
        .submit(context.clone(), key(), request(), None)
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, initial.operation_id);
    let mut changed = request();
    changed.options.evaluation_consent = Some(true);
    assert!(matches!(
        now_ineligible
            .submit(context.clone(), key(), changed, None)
            .await,
        Err(SubmitError::IdempotencyConflict)
    ));

    assert!(matches!(
        now_ineligible
            .submit(
                context,
                IdempotencyKey::parse("new-on-unready-host").unwrap(),
                request(),
                None
            )
            .await,
        Err(SubmitError::Gate(_))
    ));
}

#[tokio::test]
async fn verify_admission_accepts_unprepared_profiles_for_compatibility_findings() {
    let host = Host::start(
        HostFacts {
            hardware_class: None,
            os: HostOs::Linux,
            arch: HostArch::X86_64,
            accelerator: HostAccelerator::CpuOnly,
        },
        Some(cuda_profile(false, AccessPrerequisite::None)),
    )
    .await;
    for (kind, target) in [
        ("models.verify", model()),
        (
            "runtimes.verify",
            json!({"kind": "runtime", "selector": RUNTIME}),
        ),
    ] {
        let (forbidden, _) = host
            .prepare(0x43, kind, kind, target.clone(), json!({}), None)
            .await;
        assert_eq!(forbidden, 403, "{kind} still requires its verify grant");
        let (status, receipt) = host
            .prepare(0x41, kind, kind, target, json!({}), None)
            .await;
        assert_eq!(status, 201, "{kind}: {receipt}");
        assert_eq!(receipt["accepted"], true);
    }
}

#[path = "preparation/activation_tests.rs"]
mod activation_tests;

#[path = "preparation/discovery_authority_regressions.rs"]
mod discovery_authority_regressions;

#[path = "preparation/license_regressions.rs"]
mod license_regressions;

#[path = "preparation/evidence_and_readiness_scenarios.rs"]
mod evidence_and_readiness_scenarios;
