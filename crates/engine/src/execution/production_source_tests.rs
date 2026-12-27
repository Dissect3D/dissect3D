use super::*;
use crate::credentials::{ScopeBundle, VerifiedEnrollment};
use crate::execution::controller::{ExecutionDependencies, ExecutionLimits, start_prepared};
use crate::preparation::HostSource;
use crate::preparation::gate::{
    AccessPrerequisite, HostAccelerator, HostArch, HostFacts, HostOs, ProfileFacts, ProfileTarget,
    TargetAccelerator,
};
use crate::store::reauthorization::VerifiedAuthorization;
use crate::support::declarations::{AssetClosure, AssetFileSpec, RealizationDescriptor};
use crate::support::{ControlledPackage, DiscoveryLimits};
use crate::{CorePolicy, HttpServer};
use base64::Engine as _;
use dissect3d_api::{ClientId, EnrollmentId, JOB_CONTRACT, JOB_CONTRACT_HEADER, TokenDigest};
use dissect3d_platform::{AuthorityLease, RootPurpose, current_owner_identity};
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{Value, json};
use std::io::{Cursor, Write};
use tokio::sync::oneshot;

#[path = "observation_capture.rs"]
mod observation_capture;
#[path = "offline_removal_regressions.rs"]
mod offline_removal_regressions;
#[path = "production_observation_regressions.rs"]
mod production_observation_regressions;
#[path = "queued_dispatch_scenarios.rs"]
mod queued_dispatch_scenarios;
#[path = "production_source_regressions.rs"]
mod regressions;

const MODEL: &str = "ref.image-part-count@1.0";
const RUNTIME: &str = "test.python-cpu@1.0";
const VARIANT: &str = "cpu-ref";
const WEIGHTS: &[u8] = b"verified local asset";
const PIN: &str = "0123456789012345678901234567890123456789";

#[path = "qualification_provenance_tests.rs"]
mod qualification_provenance_tests;
#[path = "whole_mesh_composition_tests.rs"]
mod whole_mesh_composition_tests;
#[path = "whole_mesh_recovery_tests.rs"]
mod whole_mesh_recovery_tests;

#[test]
fn managed_worker_environment_has_only_private_paths_and_offline_controls() {
    let env =
        offline_environment(Path::new("home"), Path::new("site"), Path::new("scratch")).unwrap();
    let names: Vec<_> = env.iter().map(|(name, _)| name.to_string_lossy()).collect();
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "HF_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "PATH",
    ] {
        assert!(!names.iter().any(|item| item.eq_ignore_ascii_case(name)));
    }
    for name in [
        "HF_HUB_OFFLINE",
        "TRANSFORMERS_OFFLINE",
        "DISSECT3D_OFFLINE_MODE",
        "DISSECT3D_NETWORK_DENIED",
        "DISSECT3D_DISALLOW_UNDECLARED_FALLBACK",
    ] {
        assert!(env.iter().any(|(key, value)| key == name && value == "1"));
    }
    assert!(
        env.iter()
            .any(|(key, value)| key == "PYTORCH_ENABLE_MPS_FALLBACK" && value == "0")
    );
}

#[test]
fn prepared_profile_honors_discrete_requirements_and_python_310() {
    let declaration = dissect3d_api::decode_json(br#"{"resources":{"vram_bytes":8192}}"#).unwrap();
    assert_eq!(discrete_requirement(&declaration, "cuda:0"), Some(8192));
    assert_eq!(discrete_requirement(&declaration, "mps:0"), None);
    assert!(vram_is_insufficient(Some(8192), Some(8191), 0));
    assert!(!vram_is_insufficient(Some(8192), Some(8192), 0));
    assert!(!vram_is_insufficient(None, Some(1), 0));
    assert!(supports_host_python("3.10.12"));
    assert!(supports_host_python("3.11.9"));
    assert!(!supports_host_python("3.9.21"));
    assert!(!supports_host_python("4.0.0"));
}

#[derive(Clone, Copy)]
enum Case {
    Quiet,
    QuietWithStdoutMarker,
    Missing,
    ReleaseDenied,
    ExecuteDenied,
    PreHello,
}

#[tokio::test]
async fn normal_empty_catalog_advertises_preparation_without_dispatch() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let store_root = OwnedRoot::open(root.path(), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&store_root).unwrap();
    let store = Arc::new(Store::open(store_root, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let server = HttpServer::bind(&root, store, CorePolicy::default())
        .await
        .unwrap();
    let http = Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(server.trust_anchor().0).unwrap()])
        .no_proxy()
        .build()
        .unwrap();
    let client = TestClient {
        http,
        base: server.base_url(),
        bearer,
    };
    let (shutdown, stop) = oneshot::channel();
    let task = tokio::spawn(server.run(stop));
    let info = client.get("/v1/info").await;
    assert_eq!(info["preparation"].as_object().unwrap().len(), 3);
    assert_eq!(info["submission"]["dispatch_enabled"], false);
    assert_eq!(client.get("/v1/models").await["items"], json!([]));
    assert_eq!(client.get("/v1/runtimes").await["items"], json!([]));
    assert!(!root.path().join("execution").join("attempts").exists());
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

impl Case {
    fn source(self, adapter: &[u8]) -> Vec<u8> {
        let extra = match self {
            Self::Quiet | Self::QuietWithStdoutMarker => {
                r#"
Reference = Adapter
class Adapter(Reference):
    def load(self, resolution, resources, context):
        from pathlib import Path
        paths = resolution['asset_files']['fixture-weights']
        assert Path(paths[0]).read_bytes() == b'verified local asset'
        assert os.environ['HF_HUB_OFFLINE'] == '1'
        assert os.environ['TRANSFORMERS_OFFLINE'] == '1'
        assert os.environ['DISSECT3D_OFFLINE_MODE'] == '1'
        assert os.environ['DISSECT3D_NETWORK_DENIED'] == '1'
        assert os.environ['DISSECT3D_DISALLOW_UNDECLARED_FALLBACK'] == '1'
        assert os.environ['PYTORCH_ENABLE_MPS_FALLBACK'] == '0'
        assert not {'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','HF_TOKEN'}.intersection(os.environ)
        return super().load(resolution, resources, context)
"#
            }
            Self::Missing => {
                r#"
Reference = Adapter
class Adapter(Reference):
    def load(self, resolution, resources, context):
        from pathlib import Path
        try:
            Path(resolution['asset_files']['fixture-weights'][0]).with_name('missing.bin').read_bytes()
        except FileNotFoundError as exc:
            raise OfflineDependencyMissingError('controlled missing local file') from exc
"#
            }
            Self::ReleaseDenied => {
                r#"
Reference = Adapter
class Adapter(Reference):
    def release(self, context):
        try:
            socket.create_connection(('127.0.0.1', 9), timeout=1).close()
        except Exception:
            pass
        return {'released': True}
"#
            }
            Self::PreHello => "\nimport d3d_missing_prehello_test_module\n",
            Self::ExecuteDenied => {
                r#"
Reference = Adapter
class Adapter(Reference):
    def execute(self, attempt, context):
        common_fault('outbound_network_connect', context)
        return super().execute(attempt, context)
"#
            }
        };
        let stdout = if matches!(self, Self::QuietWithStdoutMarker) {
            r#"
os.write(1, b'dissect3d-offline-guard {"hf_hub_offline":true,"transformers_offline":true,"offline_mode":true,"network_denied":true,"intercepted":1}\n')
"#
        } else {
            ""
        };
        [adapter, extra.as_bytes(), stdout.as_bytes()].concat()
    }
}

fn source_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn wheel(case: Case) -> (Vec<u8>, String) {
    build_wheel(case, None)
}

fn build_wheel(case: Case, visible_device: Option<&str>) -> (Vec<u8>, String) {
    let repo = source_root();
    let adapter =
        std::fs::read(repo.join("adapters/reference/image-part-count/ref_image_part_count.py"))
            .unwrap();
    let adapter = case.source(&adapter);
    build_adapter_wheel("ref_image_part_count", &adapter, visible_device)
}

fn build_adapter_wheel(
    module: &str,
    adapter: &[u8],
    visible_device: Option<&str>,
) -> (Vec<u8>, String) {
    let repo = source_root();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file(format!("{module}.py"), options).unwrap();
    writer.write_all(adapter).unwrap();
    for name in HOST_FILES {
        let file = format!("{HOST_PACKAGE}/{name}");
        writer.start_file(&file, options).unwrap();
        let mut bytes = std::fs::read(repo.join(file)).unwrap();
        if let Some(device) = visible_device.filter(|_| name == "__main__.py") {
            // Substitute only native CUDA observation. The host still reads
            // the start gate and compares the observed identity itself.
            let source = String::from_utf8(bytes).unwrap();
            let call = "source_handle=args.adapter_source_handle)";
            assert_eq!(source.matches(call).count(), 1);
            bytes = source
                .replace(call, &format!("visible_uuid=lambda: '{device}', {call}"))
                .into_bytes();
        }
        writer.write_all(&bytes).unwrap();
    }
    (
        writer.finish().unwrap().into_inner(),
        hex(&Sha256::digest(adapter)),
    )
}

const INTERPRETER: &str = "native-python.zip";
const WHEEL: &str = "controlled_host-1.0-py3-none-any.whl";

fn controlled_catalog(
    base: &url::Url,
    version: &str,
    archive: &[u8],
    wheel: &[u8],
    adapter: &str,
) -> Catalog {
    controlled_catalog_for(
        base,
        version,
        archive,
        wheel,
        adapter,
        ("image-part-count", MODEL),
    )
}

fn controlled_catalog_for(
    base: &url::Url,
    version: &str,
    archive: &[u8],
    wheel: &[u8],
    adapter: &str,
    (package, model_ref): (&str, &str),
) -> Catalog {
    let package = source_root().join("adapters/reference").join(package);
    let docs = [
        "schemas/input.json",
        "schemas/parameters.json",
        "schemas/output.json",
        "runtime.json",
        "support.json",
    ];
    let mut catalog = Catalog::load_controlled_packages(
        vec![ControlledPackage {
            index_bytes: std::fs::read(package.join("index.json")).unwrap(),
            document_bytes: docs
                .iter()
                .map(|name| std::fs::read(package.join(name)).unwrap())
                .collect(),
        }],
        DiscoveryLimits::default(),
    )
    .unwrap();
    let model = catalog.models.get_mut(model_ref).unwrap();
    model.test_only = false;
    let mut support = serde_json::to_value(&model.declaration).unwrap();
    support["test_only"] = false.into();
    support["adapter"]["sha256"] = adapter.into();
    model.declaration = dissect3d_api::decode_json(&serde_json::to_vec(&support).unwrap()).unwrap();
    model.asset_closures.push(AssetClosure {
        asset_id: "fixture-weights".into(),
        role: "weights".into(),
        provider_id: "huggingface".into(),
        source_repo: "controlled/assets".into(),
        immutable_revision: Some(PIN.into()),
        mutable_ref: None,
        files: vec![AssetFileSpec {
            relative_path: RelativePath::parse("weights.bin").unwrap(),
            sha256: Some(hex(&Sha256::digest(WEIGHTS))),
            byte_length: WEIGHTS.len() as u64,
        }],
        license_id: "MIT".into(),
        access_prerequisite: crate::support::declarations::AccessPrerequisite::None,
    });
    let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
    runtime.test_only = false;
    let (architecture, target) = if cfg!(windows) {
        (
            "x86_64-pc-windows-msvc",
            json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}),
        )
    } else {
        (
            "aarch64-apple-darwin",
            json!({"kind":"apple_mps","os":"macos","arch":"aarch64"}),
        )
    };
    let interpreter_digest = hex(&Sha256::digest(archive));
    let component = |role, filename: &str, bytes: &[u8]| {
        json!({
            "role":role, "name":role, "provider_id":"fixture",
            "source_uri":base.join(filename).unwrap().as_str(), "filename":filename,
            "version":"1.0", "sha256":hex(&Sha256::digest(bytes)),
            "byte_length":bytes.len(), "license_id":"MIT", "provenance":"controlled native runtime"
        })
    };
    let abi = format!("cp3{}", version.split('.').nth(1).unwrap());
    let realization: RealizationDescriptor = serde_json::from_value(json!({
        "kind":"hybrid",
        "python_spec":{"version":version,"abi":abi,"architecture":architecture,"sha256":interpreter_digest},
        "components":[component("interpreter_archive", INTERPRETER, archive),component("wheel", WHEEL, wheel)],
        "accelerator_target":target,
        "verify_probes":[{"kind":"python_version","exact":version},{"kind":"adapter_host_handshake"}]
    })).unwrap();
    runtime.declaration["interpreter"]["version"] = json!(realization.python_spec.version).into();
    runtime.declaration["interpreter"]["sha256"] = json!(realization.python_spec.sha256).into();
    runtime.realization = Some(realization);
    catalog
}

fn test_host() -> (HostFacts, ProfileFacts) {
    let (os, arch, accelerator, target) = if cfg!(windows) {
        (
            HostOs::Windows,
            HostArch::X86_64,
            HostAccelerator::NvidiaCuda {
                driver_version: Some("999.0".into()),
            },
            TargetAccelerator::NvidiaCuda,
        )
    } else {
        (
            HostOs::Macos,
            HostArch::Aarch64,
            HostAccelerator::AppleMps,
            TargetAccelerator::AppleMps,
        )
    };
    (
        HostFacts {
            hardware_class: None,
            os,
            arch,
            accelerator,
        },
        ProfileFacts {
            target: Some(ProfileTarget {
                accelerator: target,
                os,
                arch,
                min_driver_version: None,
            }),
            mps_assessment_permits: true,
            known_incompatibility: false,
            declaration_valid: true,
            access: AccessPrerequisite::None,
            tested_support: true,
        },
    )
}

struct TestClient {
    http: Client,
    base: String,
    bearer: String,
}

impl TestClient {
    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.bearer)
            .header(JOB_CONTRACT_HEADER, JOB_CONTRACT)
    }

    async fn get(&self, path: &str) -> Value {
        let response = self.request(Method::GET, path).send().await.unwrap();
        json_response(response, StatusCode::OK).await
    }

    async fn post(&self, path: &str, key: &str, body: Value, status: StatusCode) -> Value {
        let response = self
            .request(Method::POST, path)
            .header("Idempotency-Key", key)
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        json_response(response, status).await
    }
}

async fn json_response(response: Response, expected: StatusCode) -> Value {
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, expected, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn enroll(store: &Store) -> String {
    enroll_with(store, 0x33, &[ScopeBundle::Preparation])
}

fn enroll_with(store: &Store, seed: u8, bundles: &[ScopeBundle]) -> String {
    let identity = store.identity().unwrap();
    let owner = current_owner_identity().unwrap();
    let client = ClientId::parse(format!("cli_{}", hex(&[seed; 16]))).unwrap();
    let token = [seed; 32];
    let digest = TokenDigest::new(Sha256::digest(token).into());
    store
        .enroll(VerifiedEnrollment::new_submission_access(
            owner.clone(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            EnrollmentId::parse(format!("enr_{}", hex(&[seed; 16]))).unwrap(),
            client.clone(),
            digest.clone(),
        ))
        .unwrap();
    let authorization = |offset| VerifiedAuthorization {
        owner: owner.clone(),
        installation_id: identity.installation_id.clone(),
        instance_id: identity.instance_id.clone(),
        client_id: client.clone(),
        token_digest: digest.clone(),
        authorization_id: format!("aut_{}", hex(&[seed + offset; 16])),
    };
    store.authorize_execution(authorization(1)).unwrap();
    if !bundles.is_empty() {
        store.authorize_scopes(authorization(2), bundles).unwrap();
    }
    format!("{}.{}", client.as_str(), hex(&token))
}

async fn settled(client: &TestClient, path: &str, transient: &[&str]) -> Value {
    tokio::time::timeout(Duration::from_secs(150), async {
        loop {
            let snapshot = client.get(path).await;
            if !transient.contains(&snapshot["state"].as_str().unwrap()) {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("operation did not settle")
}

async fn prepare_model(client: &TestClient, kind: &str, key: &str) -> Value {
    let receipt = client
        .post(
            "/v1/operations",
            key,
            model_operation(kind),
            StatusCode::CREATED,
        )
        .await;
    settled_operation(client, &receipt).await
}

fn model_operation(kind: &str) -> Value {
    json!({
        "api_version":"1.0", "kind":kind,
        "target":{"kind":"model","selector":MODEL,"runtime_selector":RUNTIME,"variant":VARIANT},
        "options":{}, "required_features":[],
    })
}

async fn settled_operation(client: &TestClient, receipt: &Value) -> Value {
    settled(
        client,
        &format!(
            "/v1/operations/{}",
            receipt["operation_id"].as_str().unwrap()
        ),
        &["queued", "running"],
    )
    .await
}

struct Booted {
    _temp: Option<tempfile::TempDir>,
    data_root: PathBuf,
    origin: ControlledOrigin,
    service: RunningProvider,
}

struct ControlledOrigin {
    catalog: Arc<Catalog>,
    endpoint: url::Url,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ControlledOrigin {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct RunningProvider {
    ca_der: Vec<u8>,
    client: TestClient,
    handle: Arc<super::super::controller::ExecutionHandle>,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<Result<(), crate::HttpError>>,
}

impl RunningProvider {
    async fn finish(self) {
        let _ = self.stop.send(());
        let outcome = self
            .handle
            .shutdown(Instant::now() + Duration::from_secs(8))
            .await;
        assert_eq!(outcome, super::super::controller::ShutdownOutcome::Clean);
        self.server.await.unwrap().unwrap();
    }
}

fn fixture_interpreter() -> (String, Vec<u8>) {
    let (version, archive) = fixture_interpreter_config();
    (version, std::fs::read(archive).unwrap())
}

fn fixture_interpreter_config() -> (String, OsString) {
    let archive = std::env::var_os("DISSECT3D_MANAGED_PYTHON_ARCHIVE")
        .or_else(|| std::env::var_os("DISSECT3D_S09_PYTHON_ARCHIVE"))
        .expect("set DISSECT3D_MANAGED_PYTHON_ARCHIVE to a CPython fixture archive");
    let version = std::env::var("DISSECT3D_MANAGED_PYTHON_VERSION")
        .or_else(|_| std::env::var("DISSECT3D_S09_PYTHON_VERSION"))
        .expect("set DISSECT3D_MANAGED_PYTHON_VERSION to the archive's exact CPython version");
    (version, archive)
}

async fn start_origin(case: Case, (version, interpreter): (String, Vec<u8>)) -> ControlledOrigin {
    let (wheel, adapter_digest) = wheel(case);
    start_origin_with(
        (version, interpreter),
        wheel,
        |base, version, archive, wheel| {
            controlled_catalog(base, version, archive, wheel, &adapter_digest)
        },
    )
    .await
}

async fn start_origin_with(
    (version, interpreter): (String, Vec<u8>),
    wheel: Vec<u8>,
    catalog: impl FnOnce(&url::Url, &str, &[u8], &[u8]) -> Catalog,
) -> ControlledOrigin {
    use axum::http::Uri;
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = url::Url::parse(&format!(
        "http://{}/",
        upstream_listener.local_addr().unwrap()
    ))
    .unwrap();
    let catalog = Arc::new(catalog(&endpoint, &version, &interpreter, &wheel));
    let server = tokio::spawn(async move {
        let router = axum::Router::new().fallback(move |uri: Uri| {
            let found = match uri.path().strip_prefix('/') {
                Some(INTERPRETER) => Some(interpreter.clone()),
                Some(WHEEL) => Some(wheel.clone()),
                Some(path) if path == format!("controlled/assets/resolve/{PIN}/weights.bin") => {
                    Some(WEIGHTS.to_vec())
                }
                _ => None,
            };
            async move {
                found.map_or((StatusCode::NOT_FOUND, Vec::new()), |bytes| {
                    (StatusCode::OK, bytes)
                })
            }
        });
        axum::serve(upstream_listener, router).await.unwrap();
    });
    ControlledOrigin {
        catalog,
        endpoint,
        server,
    }
}

async fn boot(case: Case, existing: Option<PathBuf>) -> Booted {
    let interpreter = if existing.is_none() {
        fixture_interpreter()
    } else {
        ("3.11.9".into(), Vec::new())
    };
    let origin = start_origin(case, interpreter).await;
    let (temp, path, owned) = if let Some(path) = existing {
        assert!(path.is_absolute());
        let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
        (None, path, root)
    } else {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("engine");
        let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
        (Some(temp), path, root)
    };
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let bearer = temp.as_ref().map_or_else(String::new, |_| enroll(&store));
    let service = start_provider(store, &origin, bearer, None, None).await;
    Booted {
        _temp: temp,
        data_root: path,
        origin,
        service,
    }
}

async fn start_provider(
    store: Arc<Store>,
    origin: &ControlledOrigin,
    bearer: String,
    held: Option<Arc<std::sync::atomic::AtomicBool>>,
    before_prepare: Option<regressions::PrepareHook>,
) -> RunningProvider {
    start_provider_with_local_set(store, origin, bearer, held, before_prepare, None).await
}

async fn start_provider_with_local_set(
    store: Arc<Store>,
    origin: &ControlledOrigin,
    bearer: String,
    held: Option<Arc<std::sync::atomic::AtomicBool>>,
    before_prepare: Option<regressions::PrepareHook>,
    local_set: Option<Arc<dissect3d_platform::DeploymentDir>>,
) -> RunningProvider {
    let catalog = origin.catalog.clone();
    let resources = ResourceMonitor::disabled();
    let (host, profile) = test_host();
    let service = PreparationService::new(store.clone(), catalog.clone(), HostSource::Fixed(host))
        .with_profile_override(profile);
    let preparation = Arc::new(match local_set {
        Some(set) => service.with_local_fixture_realizer(origin.endpoint.clone(), set),
        None => service.with_fixture_realizer(origin.endpoint.clone()),
    });
    let loaded = Arc::new(LoadedWorkers::default());
    let root = store.preparation_root();
    let mut source = ProductionAttemptSource::new(
        store.clone(),
        catalog.clone(),
        preparation.clone(),
        resources.clone(),
        loaded.clone(),
    );
    source.controlled_cpu = true;
    #[cfg(unix)]
    {
        source.guardian = Some(
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("dissect3d-worker-guardian"),
        );
    }
    let dependencies = ExecutionDependencies {
        store: store.clone(),
        root: root.clone(),
        source: Arc::new(source),
        limits: ExecutionLimits::CONTROLLED,
    };
    let handle = Arc::new(match held {
        Some(held) => start_prepared(
            ExecutionDependencies {
                source: Arc::new(regressions::HeldSource {
                    inner: dependencies.source,
                    held,
                    before_prepare,
                }),
                store: dependencies.store,
                root: dependencies.root,
                limits: dependencies.limits,
            },
            loaded,
            resources.clone(),
        ),
        None => start_prepared(dependencies, loaded, resources.clone()),
    });
    running_provider(store, catalog, resources, preparation, handle, bearer).await
}

async fn running_provider(
    store: Arc<Store>,
    catalog: Arc<Catalog>,
    resources: Arc<ResourceMonitor>,
    preparation: Arc<PreparationService>,
    handle: Arc<super::super::controller::ExecutionHandle>,
    bearer: String,
) -> RunningProvider {
    let root = store.preparation_root();
    let service = HttpServer::bind_catalog_execution(
        &root,
        store.clone(),
        CorePolicy::default(),
        catalog,
        resources,
        preparation,
        Some(handle.clone()),
    )
    .await
    .unwrap();
    let ca_der = service.trust_anchor().0.to_vec();
    let http = Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(&ca_der).unwrap()])
        .no_proxy()
        .build()
        .unwrap();
    let client = TestClient {
        http,
        base: service.base_url(),
        bearer,
    };
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(service.run(stopped));
    RunningProvider {
        ca_der,
        client,
        handle,
        stop,
        server,
    }
}

async fn submit_body(client: &TestClient) -> Value {
    let pixels = base64::engine::general_purpose::STANDARD.decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg=="
    ).unwrap();
    let image = client
        .request(Method::POST, "/v1/inputs")
        .header("Content-Type", "image/png")
        .body(pixels)
        .send()
        .await
        .unwrap();
    let image = json_response(image, StatusCode::CREATED).await;
    json!({
        "api_version":"1.0", "support_ref":MODEL, "task":{"id":"ref.image-to-parts-count", "version":"1.0"},
        "inputs":{"image":[{"input_id":image["input_id"]}]}, "parameters":{"num_parts":2},
        "required_features":["job_execution.we-0.1"], "evaluation_consent":false,
    })
}

async fn run_case(case: Case) {
    let booted = boot(case, None).await;
    let client = &booted.service.client;
    let request = submit_body(client).await;
    let unprepared = client
        .post(
            "/v1/jobs",
            "before-prepare",
            request.clone(),
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(unprepared["error"]["code"], "not_prepared", "{unprepared}");
    let active = prepare_model(client, "models.prepare", "prepare-model").await;
    assert_eq!(active["phase"], "activated", "{active}");
    booted.origin.server.abort();
    let discovery = format!("/v1/models/{MODEL}");
    let before = client.get(&discovery).await;
    let receipt = client
        .post("/v1/jobs", "prepared-attempt", request, StatusCode::CREATED)
        .await;
    let job = receipt["job_id"].as_str().unwrap();
    let path = format!("/v1/jobs/{job}");
    let terminal = settled(client, &path, &["queued", "running", "cancel_requested"]).await;
    assert_eq!(terminal["cleanup"]["status"], "confirmed", "{terminal}");
    let after = client.get(&discovery).await;
    match case {
        Case::Quiet | Case::QuietWithStdoutMarker => {
            assert_eq!(terminal["state"], "succeeded", "{terminal}");
            let result = terminal["result_ids"][0].as_str().unwrap();
            let manifest = client.get(&format!("/v1/results/{result}/manifest")).await;
            assert_eq!(manifest["job_id"], job);
            assert_eq!(manifest["attempt_id"], terminal["attempt_id"]);
            let files = manifest["files"].as_array().unwrap();
            assert_eq!(files.len(), 2);
            for file in files {
                let artifact = file["artifact_id"].as_str().unwrap();
                let response = client
                    .request(Method::GET, &format!("/v1/artifacts/{artifact}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let bytes = response.bytes().await.unwrap();
                assert_eq!(file["sha256"], hex(&Sha256::digest(&bytes)));
                assert_eq!(file["byte_length"], bytes.len() as u64);
            }
            let retry = client
                .post(
                    &format!("{path}/retry"),
                    "quiet-retry",
                    json!({"api_version":"1.0","required_features":[]}),
                    StatusCode::CREATED,
                )
                .await;
            assert_eq!(retry["retry_of"], job);
        }
        _ => {
            let outcome = match case {
                Case::Missing => "offline_dependency_missing",
                Case::ReleaseDenied | Case::ExecuteDenied => "network_denied",
                Case::PreHello => "worker_failed",
                Case::Quiet | Case::QuietWithStdoutMarker => unreachable!(),
            };
            assert_eq!(terminal["state"], "failed", "{terminal}");
            assert_eq!(terminal["outcome"]["code"], outcome, "{terminal}");
            assert_eq!(
                terminal["outcome"]["retryable"],
                matches!(case, Case::PreHello)
            );
            assert_eq!(terminal["result_ids"], json!([]));
            assert_eq!(client.get("/v1/results").await["items"], json!([]));
            assert_eq!(before["item"]["evidence"], after["item"]["evidence"]);
            if matches!(case, Case::Missing) {
                let readiness = &after["item"]["observations"][0]["readiness"];
                assert_eq!(readiness["status"], "invalid", "{after}");
                assert_eq!(readiness["freshness"], "invalidated");
                assert_eq!(readiness["invalidation_reasons"][0]["code"], outcome);
                let verified = prepare_model(client, "models.verify", "restore-readiness").await;
                assert_eq!(verified["phase"], "verified", "{verified}");
            } else {
                assert_eq!(
                    after["item"]["observations"][0]["readiness"],
                    before["item"]["observations"][0]["readiness"]
                );
            }
            if !matches!(case, Case::PreHello) {
                let refusal = client
                    .post(
                        &format!("{path}/retry"),
                        "offline-retry",
                        json!({"api_version":"1.0","required_features":[]}),
                        StatusCode::CONFLICT,
                    )
                    .await;
                assert_eq!(
                    refusal["error"]["code"], "retry_prerequisite_unavailable",
                    "{refusal}"
                );
                assert_eq!(refusal["error"]["retryable"], false);
            }
        }
    }
    booted.service.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn s09a_production_prepared_job_downloads_verified_bytes() {
    run_case(Case::Quiet).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn s09b_assigned_offline_dependency_invalidates_and_refuses_retry() {
    run_case(Case::Missing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn s09c_release_denial_discards_candidate_without_invalidation() {
    run_case(Case::ReleaseDenied).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn s09_prehello_remains_worker_failed() {
    run_case(Case::PreHello).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn s09_execute_denial_remains_typed() {
    run_case(Case::ExecuteDenied).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "launched by the protected production-provider HTTPS witness"]
async fn production_prepared_provider() {
    let requested = std::env::var("DISSECT3D_S09_CASE").unwrap();
    let (case, existing) = match requested.as_str() {
        "quiet" => (Case::Quiet, None),
        "missing" => (Case::Missing, None),
        "release_denied" => (Case::ReleaseDenied, None),
        "execute_denied" => (Case::ExecuteDenied, None),
        "prehello" => (Case::PreHello, None),
        "replay" => (
            Case::Quiet,
            Some(PathBuf::from(
                std::env::var_os("DISSECT3D_S09_EXISTING_ROOT").unwrap(),
            )),
        ),
        _ => panic!("unknown managed observation scenario"),
    };
    let replay = existing.is_some();
    let provider = boot(case, existing).await;
    let manifest = PathBuf::from(std::env::var_os("DISSECT3D_S09_MANIFEST").unwrap());
    assert!(manifest.is_absolute());
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(manifest)
        .unwrap();
    serde_json::to_writer(
        &mut output,
        &json!({
            "base_url": provider.service.client.base,
            "ca_der_base64": base64::engine::general_purpose::STANDARD.encode(&provider.service.ca_der),
            "data_root":provider.data_root,
            "bearer": (!replay).then_some(&provider.service.client.bearer),
            "support_ref": MODEL, "runtime_ref": RUNTIME, "variant": VARIANT,
            "task": { "id": "ref.image-to-parts-count", "version": "1.0" }
        }),
    )
    .unwrap();
    output.sync_all().unwrap();
    drop(output);
    let (closed, eof) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = std::io::stdin().read(&mut [0]);
        let _ = closed.send(());
    });
    tokio::time::timeout(Duration::from_secs(240), eof)
        .await
        .unwrap()
        .unwrap();
    provider.origin.server.abort();
    provider.service.finish().await;
}

#[path = "managed_resolution_scenarios.rs"]
mod managed_resolution_scenarios;
