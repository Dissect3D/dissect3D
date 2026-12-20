//! Runs queued managed dispatch scenarios using the engine, Store and worker.

use super::*;
use crate::domain::preparation::{
    ReadinessRecord, ReadinessStatus, ResolvedPreparationTarget, StoredReadinessScope,
};
use crate::domain::resources::ResourcePolicy;
use crate::resources::ProbeConfig;
use crate::store::execution::DispatchRequest;
use crate::store::preparation::{OperationUpdate, VerificationSettlement};
use dissect3d_api::{
    ErrorCode, IdempotencyKey, PreparationOperationKind as Kind,
    PreparationOperationPhase as Phase, ProbeStatus,
};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

const DEVICE: &str = "GPU-00000000-0000-4000-8000-000000000001";
const REPLACEMENT: &str = "GPU-00000000-0000-4000-8000-000000000002";
const TASK: &str = "ref.image-to-parts-count";
const OTHER_TASK: &str = "ref.other-image-to-parts-count";
const JOB_KEY: &str = "queued-original-job";
const HELD: &str = "held_by_test";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Authority {
    ExactTask,
    TaskFree,
    OtherTask,
}

fn hardware_class() -> Value {
    json!({
        "accelerator_kind":"nvidia_cuda","os":"windows","os_build":"19045.6466",
        "arch":"x86_64","driver_version":"552.0","pci_vendor_id":"0x10de",
        "pci_device_id":"0x2684","pci_subsystem_id":"0x168010de"
    })
}

fn catalog(
    base: &url::Url,
    version: &str,
    archive: &[u8],
    wheel: &[u8],
    adapter: &str,
    authority: Authority,
) -> Catalog {
    let mut catalog = controlled_catalog(base, version, archive, wheel, adapter);
    let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
    let realization = runtime.realization.as_mut().unwrap();
    realization.accelerator_target =
        serde_json::from_value(json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}))
            .unwrap();
    let model = catalog.models.get_mut(MODEL).unwrap();
    let mut support = serde_json::to_value(&model.declaration).unwrap();
    let evidence_task = if authority == Authority::OtherTask {
        let mut other_task = support["tasks"][0].clone();
        other_task["task"]["id"] = json!(OTHER_TASK);
        support["tasks"].as_array_mut().unwrap().push(other_task);
        support["variants"][0]["task_keys"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":OTHER_TASK,"version":"1.0"}));
        OTHER_TASK
    } else {
        TASK
    };
    if authority != Authority::TaskFree {
        support["tested_profiles"] = json!([{
            "id":"controlled", "task":{"id":evidence_task,"version":"1.0"},
            "runtime_ref":RUNTIME,"variant":VARIANT,"platform":"windows-x86_64-nvidia_cuda",
            "evidence_ids":["conformance-1-0"]
        }]);
    }
    let support_bytes = serde_json::to_vec(&support).unwrap();
    model.document_sha256 = hex(&Sha256::digest(&support_bytes));
    model.declaration = dissect3d_api::decode_json(&support_bytes).unwrap();
    let mut receipt: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    for (key, value) in [
        ("support_ref", json!(MODEL)),
        ("runtime_ref", json!(RUNTIME)),
        ("support_doc_sha256", json!(model.document_sha256)),
        ("runtime_doc_sha256", json!(runtime.document_sha256)),
        ("task_id", json!(evidence_task)),
        ("variant", json!(VARIANT)),
        (
            "conformance_kit_version",
            json!(crate::support::evidence::ACTIVE_CONFORMANCE_KIT_VERSION),
        ),
        ("host_scope", hardware_class()),
        ("asset_digests", json!([hex(&Sha256::digest(WEIGHTS))])),
        (
            "runtime_component_digests",
            json!([hex(&Sha256::digest(archive)), hex(&Sha256::digest(wheel))]),
        ),
        (
            "adapter",
            json!({
                "id":support["adapter"]["id"],"revision":support["adapter"]["revision"],
                "interface_version":support["adapter"]["interface_version"],"sha256":adapter
            }),
        ),
    ] {
        receipt[key] = value;
    }
    if authority != Authority::TaskFree {
        catalog.attach_controlled_evidence(serde_json::to_vec(&receipt).unwrap());
    }
    catalog
}

async fn resources(device: &Arc<AtomicU8>) -> Arc<ResourceMonitor> {
    let device = device.clone();
    let probe = ProbeConfig::ScriptedNative(Arc::new(move || {
        let report = match device.load(Ordering::Acquire) {
            mode @ (0 | 1) => json!({
                "report":{"probe_version":"1.0","status":"ok","devices":[{
                    "device_id":"cuda:0","accelerator_kind":"cuda","name":"Controlled CUDA",
                    "driver_or_os_version":"552.0","memory_model":"discrete_vram",
                    "physical_device_id":if mode == 0 { DEVICE } else { REPLACEMENT },
                    "memory":{"total_bytes":17179869184_u64,"driver_free_bytes":8589934592_u64}
                }]},
                "hardware_classes":{"cuda:0":hardware_class()}
            }),
            _ => json!({
                "report":{"probe_version":"1.0","status":"no_supported_accelerator","devices":[]}
            }),
        };
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(0),
            stdout: serde_json::to_vec(&report).unwrap(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_confirmed: true,
        })
    }));
    // The fixture orders a verification between selection and dispatch.
    // Keep its resource sample valid across that deliberate pause.
    let monitor = Arc::new(ResourceMonitor::new(
        probe,
        ResourcePolicy {
            probe_timeout_ms: 30_000,
            reclamation_timeout_ms: 30_000,
            ..ResourcePolicy::default()
        },
    ));
    monitor.refresh().await;
    monitor
}

/// An acknowledgement from a real boundary followed by a bounded release.
/// Verification is committed by the test only after the acknowledgement.
struct Gate {
    reached: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

struct GateControl {
    reached: oneshot::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

impl Gate {
    fn new() -> (Mutex<Option<Self>>, GateControl) {
        let (reached, entered) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        (
            Mutex::new(Some(Self {
                reached,
                release: wait,
            })),
            GateControl {
                reached: entered,
                release,
            },
        )
    }

    fn pause(slot: &Mutex<Option<Self>>) {
        let gate = slot.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.reached.send(()).unwrap();
            gate.release.recv_timeout(Duration::from_secs(45)).unwrap();
        }
    }
}

impl GateControl {
    async fn reached(&mut self) {
        tokio::time::timeout(Duration::from_secs(30), &mut self.reached)
            .await
            .expect("fixture did not reach its ordered boundary")
            .unwrap();
    }

    fn release(self) {
        self.release.send(()).unwrap();
    }
}

#[derive(Default)]
struct Gates {
    before_bind: Mutex<Option<Gate>>,
    after_bind: Mutex<Option<Gate>>,
    damage_input: bool,
}

struct Source {
    live: Arc<ProductionAttemptSource>,
    held: Arc<AtomicBool>,
    gates: Arc<Gates>,
}

impl AttemptSource for Source {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, job: &QueuedCandidate) -> Eligibility {
        self.live.eligibility(job)
    }

    fn dispatch_host(&self) -> Option<HostSource> {
        self.live.dispatch_host()
    }

    fn queued_eligibility(&self, job: &QueuedCandidate) -> QueueEligibility {
        self.live.queued_eligibility(job)
    }

    fn dispatch_eligibility(&self, job: &QueuedCandidate, clock: &ShutdownClock) -> Eligibility {
        if self.held.load(Ordering::Acquire) {
            return Eligibility::Blocked(HELD);
        }
        self.live.dispatch_eligibility(job, clock)
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        if self.gates.damage_input {
            regressions::change_captured_input(&self.live, record);
        }
        let prepared = self.live.prepare(record)?;
        Gate::pause(&self.gates.after_bind);
        Ok(prepared)
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    origin: ControlledOrigin,
    root: PathBuf,
    held: Arc<AtomicBool>,
    device: Arc<AtomicU8>,
    gates: Arc<Gates>,
}

struct Provider {
    running: RunningProvider,
    source: Arc<ProductionAttemptSource>,
    binds: Arc<AtomicUsize>,
}

impl Fixture {
    async fn new(case: Case, gates: Gates) -> Self {
        Self::with_authority(case, Authority::ExactTask, gates).await
    }

    async fn with_authority(case: Case, authority: Authority, gates: Gates) -> Self {
        let interpreter = fixture_interpreter();
        eprintln!(
            "CPython fixture version {} (SHA-256 {})",
            interpreter.0,
            hex(&Sha256::digest(&interpreter.1))
        );
        let (wheel, adapter) = build_wheel(case, Some(DEVICE));
        let origin = start_origin_with(interpreter, wheel, |base, version, archive, wheel| {
            catalog(base, version, archive, wheel, &adapter, authority)
        })
        .await;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("engine");
        OwnedRoot::create_private(&root, RootPurpose::EngineData).unwrap();
        Self {
            _temp: temp,
            origin,
            root,
            held: Arc::new(AtomicBool::new(true)),
            device: Arc::new(AtomicU8::new(0)),
            gates: Arc::new(gates),
        }
    }

    async fn store(&self) -> Arc<Store> {
        let owned = OwnedRoot::open(&self.root, RootPurpose::EngineData).unwrap();
        let lease = regressions::open_lease(&owned).await;
        Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap())
    }

    async fn start(&self, store: Arc<Store>, bearer: String) -> Provider {
        self.start_with_catalog(store, bearer, self.origin.catalog.clone())
            .await
    }

    async fn start_with_catalog(
        &self,
        store: Arc<Store>,
        bearer: String,
        catalog: Arc<Catalog>,
    ) -> Provider {
        let resources = resources(&self.device).await;
        let host = HostSource::ControlledLive(resources.clone(), HostOs::Windows, HostArch::X86_64);
        let preparation = Arc::new(
            PreparationService::new(store.clone(), catalog.clone(), host)
                .with_fixture_realizer(self.origin.endpoint.clone()),
        );
        let loaded = Arc::new(LoadedWorkers::default());
        let mut source = ProductionAttemptSource::new(
            store.clone(),
            catalog.clone(),
            preparation.clone(),
            resources.clone(),
            loaded.clone(),
        );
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
        let gates = self.gates.clone();
        let binds = Arc::new(AtomicUsize::new(0));
        let bind_count = binds.clone();
        source.before_bind = Some(Arc::new(move || {
            bind_count.fetch_add(1, Ordering::Release);
            Gate::pause(&gates.before_bind);
        }));
        let source = Arc::new(source);
        let handle = Arc::new(start_prepared(
            ExecutionDependencies {
                root: store.preparation_root(),
                store: store.clone(),
                source: Arc::new(Source {
                    live: source.clone(),
                    held: self.held.clone(),
                    gates: self.gates.clone(),
                }),
                limits: ExecutionLimits::CONTROLLED,
            },
            loaded,
            resources.clone(),
        ));
        let running =
            running_provider(store, catalog, resources, preparation, handle, bearer).await;
        Provider {
            running,
            source,
            binds,
        }
    }

    fn release(&self, provider: &Provider) {
        self.held.store(false, Ordering::Release);
        provider.running.handle.wake();
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "read-only observation of the disposable fixture Store"
    )]
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(
            self.root.join("metadata.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "plant one adversarial historical fact in a closed disposable Store"
    )]
    async fn contradict_history(&self, statement: &str, values: &[&str]) {
        let owned = OwnedRoot::open(&self.root, RootPurpose::EngineData).unwrap();
        let _lease = regressions::open_lease(&owned).await;
        let db = rusqlite::Connection::open(self.root.join("metadata.sqlite3")).unwrap();
        assert_eq!(
            db.execute(statement, rusqlite::params_from_iter(values))
                .unwrap(),
            1
        );
    }
}

struct Job {
    body: Value,
    receipt: Value,
    path: String,
    queued: Value,
}

async fn verify(client: &TestClient, key: &str) -> Value {
    let operation = prepare_model(client, "models.verify", key).await;
    assert_eq!(operation["phase"], "verified", "{operation}");
    operation
}

async fn ready(client: &TestClient) -> Value {
    let readiness = client.get(&format!("/v1/models/{MODEL}")).await;
    readiness["item"]["observations"][0]["readiness"].clone()
}

async fn queue(client: &TestClient) -> Job {
    let body = submit_body(client).await;
    let receipt = client
        .post("/v1/jobs", JOB_KEY, body.clone(), StatusCode::CREATED)
        .await;
    let path = format!("/v1/jobs/{}", receipt["job_id"].as_str().unwrap());
    let queued = await_queued(client, &path, HELD).await;
    assert_eq!(queued["resolved"], receipt["resolved"]);
    assert!(queued["attempt_id"].is_null(), "{queued}");
    Job {
        body,
        receipt,
        path,
        queued,
    }
}

async fn await_queued(client: &TestClient, path: &str, blocker: &str) -> Value {
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            poll.tick().await;
            let snapshot = client.get(path).await;
            assert_eq!(snapshot["state"], "queued", "{snapshot}");
            if snapshot["blockers"] == json!([blocker]) {
                break snapshot;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("queued job did not report {blocker}"))
}

async fn setup(provider: &Provider) -> (Value, Value, Job) {
    let client = &provider.running.client;
    let prepared = prepare_model(client, "models.prepare", "queued-prepare").await;
    assert_eq!(prepared["phase"], "activated", "{prepared}");
    let first = verify(client, "queued-first-verify").await;
    let readiness = ready(client).await;
    assert_eq!(readiness["status"], "ready");
    assert_eq!(readiness["freshness"], "fresh");
    let job = queue(client).await;
    assert_eq!(
        job.receipt["resolved"]["readiness"]["check_id"],
        readiness["check_id"]
    );
    (first, readiness, job)
}

fn equal_fields(expected: &Value, current: &Value, fields: &[&str]) {
    for field in fields {
        assert_eq!(
            current[*field], expected[*field],
            "changed {field}: {current}"
        );
    }
}

async fn replay(client: &TestClient, job: &Job) {
    let replay = client
        .post("/v1/jobs", JOB_KEY, job.body.clone(), StatusCode::OK)
        .await;
    assert_eq!(replay["replayed"], true);
    equal_fields(
        &job.receipt,
        &replay,
        &["job_id", "acceptance_sequence", "resolved"],
    );
}

#[derive(Debug, PartialEq, Eq)]
struct Counts {
    attempts: i64,
    launches: i64,
    allocations: i64,
    live_allocations: i64,
    reservations: i64,
    live_reservations: i64,
    results: i64,
}

fn counts(fixture: &Fixture) -> Counts {
    fixture
        .db()
        .query_row(
            "SELECT (SELECT count(*) FROM job_attempts),
                (SELECT count(*) FROM job_attempts WHERE native_identity_json IS NOT NULL),
                (SELECT count(*) FROM accelerator_allocations),
                (SELECT count(*) FROM accelerator_allocations WHERE state='held'),
                (SELECT count(*) FROM resource_reservations),
                (SELECT count(*) FROM resource_reservations WHERE released=0),
                (SELECT count(*) FROM results)",
            [],
            |row| {
                Ok(Counts {
                    attempts: row.get(0)?,
                    launches: row.get(1)?,
                    allocations: row.get(2)?,
                    live_allocations: row.get(3)?,
                    reservations: row.get(4)?,
                    live_reservations: row.get(5)?,
                    results: row.get(6)?,
                })
            },
        )
        .unwrap()
}

fn no_execution(fixture: &Fixture) {
    assert_eq!(
        counts(fixture),
        Counts {
            attempts: 0,
            launches: 0,
            allocations: 0,
            live_allocations: 0,
            reservations: 0,
            live_reservations: 0,
            results: 0,
        }
    );
}

fn finished(fixture: &Fixture, launches: i64, results: i64) {
    assert_eq!(
        counts(fixture),
        Counts {
            attempts: 1,
            launches,
            allocations: 1,
            live_allocations: 0,
            reservations: 1,
            live_reservations: 0,
            results,
        }
    );
}

async fn equivalent(client: &TestClient, old: &Value) -> (Value, Value) {
    let verified = verify(client, "queued-equivalent-verify").await;
    let latest = ready(client).await;
    assert_ne!(latest["check_id"], old["check_id"]);
    equal_fields(
        old,
        &latest,
        &["configuration_id", "fingerprint", "status", "freshness"],
    );
    (verified, latest)
}

fn scope(provider: &Provider, readiness: &Value) -> StoredReadinessScope {
    let record = provider
        .source
        .store
        .query_latest_readiness(readiness["configuration_id"].as_str().unwrap().into())
        .unwrap()
        .unwrap();
    assert_eq!(record.check_id, readiness["check_id"].as_str().unwrap());
    let scope = record.scope.unwrap();
    assert!(matches!(scope, StoredReadinessScope::V2(_)));
    scope
}

async fn terminal(client: &TestClient, job: &Job, state: &str, code: Option<&str>, results: usize) {
    let snapshot = settled(client, &job.path, &["queued", "running"]).await;
    assert_eq!(snapshot["state"], state, "{snapshot}");
    if let Some(code) = code {
        assert_eq!(snapshot["outcome"]["code"], code, "{snapshot}");
    }
    assert_eq!(snapshot["cleanup"]["status"], "confirmed");
    assert_eq!(snapshot["result_ids"].as_array().unwrap().len(), results);
    assert_eq!(snapshot["resolved"], job.receipt["resolved"]);
}

async fn held_restart() {
    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let before = store.identity().unwrap();
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer.clone()).await;
    let (first, original, job) = setup(&provider).await;
    let client = &provider.running.client;
    let original_scope = scope(&provider, &original);
    let (second, latest) = equivalent(client, &original).await;
    assert_eq!(scope(&provider, &latest), original_scope);
    assert_ne!(first["operation_id"], second["operation_id"]);
    replay(client, &job).await;
    no_execution(&fixture);
    drop(provider.source);
    provider.running.finish().await;

    let store = fixture.store().await;
    let restarted = store.identity().unwrap();
    assert_eq!(restarted.installation_id, before.installation_id);
    assert_ne!(restarted.instance_id, before.instance_id);
    let provider = fixture.start(store, bearer).await;
    let client = &provider.running.client;
    let reopened = await_queued(client, &job.path, HELD).await;
    equal_fields(
        &job.queued,
        &reopened,
        &[
            "resolved",
            "acceptance_sequence",
            "snapshot_revision",
            "attempt_id",
        ],
    );
    let listed = client.get("/v1/jobs?limit=1").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    equal_fields(
        &reopened,
        &listed["items"][0],
        &[
            "job_id",
            "acceptance_sequence",
            "state",
            "attempt_id",
            "blockers",
        ],
    );
    for operation in [first, second] {
        let path = format!(
            "/v1/operations/{}",
            operation["operation_id"].as_str().unwrap()
        );
        equal_fields(
            &operation,
            &client.get(&path).await,
            &["operation_id", "state", "phase"],
        );
    }
    assert_eq!(ready(client).await, latest);
    assert_eq!(scope(&provider, &latest), original_scope);
    let candidates = provider.source.store.queued_candidates(0, 2).unwrap();
    assert_eq!(candidates.len(), 1);
    assert!(matches!(
        provider.source.eligibility(&candidates[0]),
        Eligibility::Ready { .. }
    ));
    let selected = select(&provider).await;
    assert_eq!(
        selected.witness.selected_check_id,
        latest["check_id"].as_str().unwrap()
    );
    replay(client, &job).await;
    no_execution(&fixture);
    fixture.release(&provider);
    terminal(client, &job, "succeeded", None, 1).await;
    replay(client, &job).await;
    drop(provider.source);
    provider.running.finish().await;
    finished(&fixture, 1, 1);
}

impl Provider {
    fn client(&self) -> &TestClient {
        &self.running.client
    }

    fn as_client(&self, bearer: String) -> TestClient {
        TestClient {
            http: self.client().http.clone(),
            base: self.client().base.clone(),
            bearer,
        }
    }

    fn auth(&self) -> crate::AuthContext {
        let (client, token) = self.client().bearer.split_once('.').unwrap();
        let token = (0..token.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&token[start..start + 2], 16).unwrap())
            .collect::<Vec<_>>();
        self.source
            .store
            .authenticate(
                ClientId::parse(client.to_owned()).unwrap(),
                TokenDigest::new(Sha256::digest(token).into()),
            )
            .unwrap()
    }

    fn target(&self) -> ResolvedPreparationTarget {
        ResolvedPreparationTarget::Model {
            model_id: self.source.catalog.models[MODEL].id.clone(),
            runtime_id: self.source.catalog.runtimes[RUNTIME].id.clone(),
            variant: Some(VARIANT.into()),
        }
    }

    fn record(&self, readiness: &Value) -> ReadinessRecord {
        self.source
            .store
            .query_latest_readiness(readiness["configuration_id"].as_str().unwrap().into())
            .unwrap()
            .unwrap()
    }

    fn operation(
        &self,
        kind: Kind,
        key: &str,
        target: ResolvedPreparationTarget,
    ) -> dissect3d_api::OperationId {
        self.source
            .store
            .accept_preparation_operation(
                self.auth(),
                IdempotencyKey::parse(key).unwrap(),
                kind,
                target,
                None,
            )
            .unwrap()
            .operation_id
    }

    fn settle_record(&self, mut record: ReadinessRecord, key: &str, error: Option<ErrorCode>) {
        let operation = self.operation(Kind::ModelsVerify, key, self.target());
        self.source
            .store
            .update_preparation_phase(
                operation.clone(),
                OperationUpdate {
                    phase: Phase::Verifying,
                    findings: vec![],
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
        record.check_id = key.replace('-', "_");
        self.source
            .store
            .settle_preparation_verification(
                record,
                VerificationSettlement {
                    operation_id: operation,
                    error,
                },
            )
            .unwrap();
    }

    async fn finish(self) {
        drop(self.source);
        self.running.finish().await;
    }
}

fn authorize(store: &Store, seed: u8, bundles: &[ScopeBundle]) {
    let identity = store.identity().unwrap();
    let client_id = ClientId::parse(format!("cli_{}", hex(&[seed; 16]))).unwrap();
    store
        .authorize_scopes(
            VerifiedAuthorization {
                owner: current_owner_identity().unwrap(),
                installation_id: identity.installation_id,
                instance_id: identity.instance_id,
                client_id,
                token_digest: TokenDigest::new(Sha256::digest([seed; 32]).into()),
                authorization_id: format!("aut_{}", hex(&[seed; 16])),
            },
            bundles,
        )
        .unwrap();
}

fn enroll_other(store: &Store, seed: u8, preparation: bool) -> String {
    let identity = store.identity().unwrap();
    let client = ClientId::parse(format!("cli_{}", hex(&[seed; 16]))).unwrap();
    let enrollment = if preparation {
        VerifiedEnrollment::new
    } else {
        VerifiedEnrollment::new_submission_access
    };
    store
        .enroll(enrollment(
            current_owner_identity().unwrap(),
            identity.installation_id,
            identity.instance_id,
            EnrollmentId::parse(format!("enr_{}", hex(&[seed; 16]))).unwrap(),
            client.clone(),
            TokenDigest::new(Sha256::digest([seed; 32]).into()),
        ))
        .unwrap();
    if preparation {
        authorize(store, seed, &[ScopeBundle::Preparation]);
    }
    format!("{}.{}", client.as_str(), hex(&[seed; 32]))
}

async fn revoke(client: &TestClient) {
    client
        .post(
            "/v1/auth/revoke",
            "queued-revoke",
            json!({"api_version":"1.0","required_features":[]}),
            StatusCode::OK,
        )
        .await;
}

fn durable_job(fixture: &Fixture, job: &Job) -> (i64, i64, String, Value, i64) {
    fixture
        .db()
        .query_row(
            "SELECT j.acceptance_sequence, e.snapshot_revision, e.state, j.resolved_json,
                (SELECT count(*) FROM job_events WHERE job_id=j.job_id)
         FROM jobs j JOIN job_execution e USING(job_id) WHERE j.job_id=?1",
            [job.receipt["job_id"].as_str().unwrap()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get::<_, String>(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map(|(sequence, revision, state, receipt, events)| {
            (
                sequence,
                revision,
                state,
                serde_json::from_str(&receipt).unwrap(),
                events,
            )
        })
        .unwrap()
}

async fn replay_and_revocation() {
    for replay_verify in [false, true] {
        let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer).await;
        let (verification, original, job) = setup(&provider).await;
        let client = provider.client();
        if replay_verify {
            let receipt = client
                .post(
                    "/v1/operations",
                    "queued-first-verify",
                    model_operation("models.verify"),
                    StatusCode::OK,
                )
                .await;
            assert_eq!(receipt["replayed"], true);
            assert_eq!(receipt["operation_id"], verification["operation_id"]);
            assert_eq!(ready(client).await, original);
        }
        fixture.release(&provider);
        terminal(client, &job, "succeeded", None, 1).await;
        provider.finish().await;
        finished(&fixture, 1, 1);
    }

    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let observer = enroll_other(&store, 0x42, false);
    let provider = fixture.start(store, bearer).await;
    let (_, original, job) = setup(&provider).await;
    equivalent(provider.client(), &original).await;
    let admitted = durable_job(&fixture, &job);
    fixture.device.store(1, Ordering::Release);
    provider.source.resources.refresh().await;
    fixture.release(&provider);
    let client = provider.client();
    await_queued(client, &job.path, "not_prepared").await;
    replay(client, &job).await;
    let mut changed = job.body.clone();
    changed["parameters"]["num_parts"] = json!(3);
    let conflict = client
        .post("/v1/jobs", JOB_KEY, changed, StatusCode::CONFLICT)
        .await;
    assert_eq!(conflict["error"]["code"], "idempotency_conflict");
    revoke(client).await;
    for (path, key, body) in [
        ("/v1/jobs", JOB_KEY, job.body.clone()),
        (
            "/v1/operations",
            "queued-first-verify",
            model_operation("models.verify"),
        ),
    ] {
        let denied = client.post(path, key, body, StatusCode::UNAUTHORIZED).await;
        assert_eq!(denied["error"]["code"], "unauthorized");
    }
    let observer = provider.as_client(observer);
    let missing = observer
        .request(Method::GET, &job.path)
        .send()
        .await
        .unwrap();
    json_response(missing, StatusCode::NOT_FOUND).await;
    assert_eq!(observer.get("/v1/jobs").await["items"], json!([]));
    assert_eq!(durable_job(&fixture, &job), admitted);
    no_execution(&fixture);
    // The revoked token cannot recover the job. The admitted intent is still
    // executable when the independently established device facts recover.
    fixture.device.store(0, Ordering::Release);
    provider.source.resources.refresh().await;
    provider.running.handle.wake();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let state = durable_job(&fixture, &job);
        assert_eq!(state.3, admitted.3);
        if state.2 == "succeeded" {
            break;
        }
        assert!(
            matches!(state.2.as_str(), "queued" | "running"),
            "{state:?}"
        );
        assert!(Instant::now() < deadline, "{state:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    provider.finish().await;
    finished(&fixture, 1, 1);
}

fn job_asset(fixture: &Fixture, job: &Job) -> PathBuf {
    fixture
        .root
        .join("installations/models")
        .join(
            job.receipt["resolved"]["selection"]["support_id"]
                .as_str()
                .unwrap(),
        )
        .join(
            job.receipt["resolved"]["readiness"]["runtime_realization"]
                .as_str()
                .unwrap(),
        )
        .join("assets/weights.bin")
}

fn assert_blocked(fixture: &Fixture, job: &Job, before: &(i64, i64, String, Value, i64)) {
    assert_eq!(&durable_job(fixture, job), before);
    no_execution(fixture);
}

async fn integrity_and_interruption() {
    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer).await;
    let (_, original, job) = setup(&provider).await;
    let admitted = durable_job(&fixture, &job);
    let client = provider.client();
    let interrupted =
        provider.operation(Kind::ModelsVerify, "queued-no-readiness", provider.target());
    provider
        .source
        .store
        .interrupt_unfinished_preparation()
        .unwrap();
    let operation = client
        .get(&format!("/v1/operations/{}", interrupted.as_str()))
        .await;
    assert_eq!(operation["state"], "interrupted", "{operation}");
    assert_eq!(ready(client).await, original);
    let asset = job_asset(&fixture, &job);
    assert_eq!(std::fs::read(&asset).unwrap(), WEIGHTS);
    regressions::write_asset_bytes(&asset, &vec![b'x'; WEIGHTS.len()]);
    let failed = prepare_model(client, "models.verify", "queued-invalid-verify").await;
    assert_eq!(failed["state"], "failed", "{failed}");
    let invalid = ready(client).await;
    assert_eq!(invalid["status"], "invalid", "{invalid}");
    assert_eq!(invalid["fingerprint"], original["fingerprint"]);
    fixture.release(&provider);
    await_queued(client, &job.path, "not_prepared").await;
    assert_blocked(&fixture, &job, &admitted);
    regressions::write_asset_bytes(&asset, WEIGHTS);
    let (_, recovered) = equivalent(client, &original).await;
    assert_ne!(recovered["check_id"], invalid["check_id"]);
    provider.running.handle.wake();
    terminal(client, &job, "succeeded", None, 1).await;
    provider.finish().await;
    finished(&fixture, 1, 1);

    let fixture = Fixture::new(
        Case::Quiet,
        Gates {
            damage_input: true,
            ..Gates::default()
        },
    )
    .await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer).await;
    let (_, original, job) = setup(&provider).await;
    equivalent(provider.client(), &original).await;
    fixture.release(&provider);
    terminal(
        provider.client(),
        &job,
        "failed",
        Some("worker_launch_failed"),
        0,
    )
    .await;
    provider.finish().await;
    finished(&fixture, 0, 0);
}

fn queued_candidate(provider: &Provider) -> QueuedCandidate {
    let mut queued = provider.source.store.queued_candidates(0, 2).unwrap();
    assert_eq!(queued.len(), 1);
    queued.pop().unwrap()
}

fn blocked(provider: &Provider, job: &QueuedCandidate) {
    assert!(matches!(
        provider.source.eligibility(job),
        Eligibility::Blocked("not_prepared" | "hardware_unknown")
    ));
}

async fn changed_readiness() {
    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer.clone()).await;
    let (_, original, job) = setup(&provider).await;
    let (_, latest) = equivalent(provider.client(), &original).await;
    let candidate = queued_candidate(&provider);
    let admitted = durable_job(&fixture, &job);
    let canonical = provider.record(&latest);
    assert!(matches!(
        provider.source.eligibility(&candidate),
        Eligibility::Ready { .. }
    ));
    // The fingerprint is retained deliberately. Each altered field must
    // invalidate the execution-time witness even when its digest agrees.
    let changes: [fn(&mut crate::domain::preparation::ReadinessScopeV2); 7] = [
        |scope| scope.os = "macos".into(),
        |scope| scope.os_build = "19045.6467".into(),
        |scope| scope.arch = "aarch64".into(),
        |scope| scope.driver_scope = Some("553.0".into()),
        |scope| scope.driver_scope = None,
        |scope| scope.active_kit_version = "1.3".into(),
        |scope| scope.selected_ordinal = "cuda:1".into(),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut planted = canonical.clone();
        let Some(StoredReadinessScope::V2(scope)) = &mut planted.scope else {
            panic!("expected complete v2");
        };
        change(scope);
        provider.settle_record(planted, &format!("queued-scope-{index}"), None);
        blocked(&provider, &candidate);
        assert_blocked(&fixture, &job, &admitted);
    }
    let mut unscoped = canonical.clone();
    unscoped.scope = None;
    provider.settle_record(unscoped, "queued-missing-scope", None);
    blocked(&provider, &candidate);
    provider.settle_record(canonical, "queued-identity-restored", None);
    for pointer in [
        "/selection/support_sha256",
        "/selection/support_ref",
        "/selection/task/id",
        "/selection/runtime_ref",
        "/selection/variant",
        "/readiness/check_id",
        "/readiness/runtime_realization",
        "/readiness/integrity_sha256",
    ] {
        let mut altered: Value = serde_json::from_str(&candidate.resolved_json).unwrap();
        let field = altered
            .pointer_mut(pointer)
            .unwrap_or_else(|| panic!("{pointer}"));
        *field = if pointer.ends_with("sha256") {
            json!("7".repeat(64))
        } else {
            json!("changed")
        };
        blocked(
            &provider,
            &QueuedCandidate {
                resolved_json: serde_json::to_string(&altered).unwrap(),
                ..candidate.clone()
            },
        );
        assert_blocked(&fixture, &job, &admitted);
    }
    fixture.device.store(2, Ordering::Release);
    assert_eq!(
        provider.source.resources.refresh().await.probe_status,
        ProbeStatus::NoSupportedAccelerator
    );
    blocked(&provider, &candidate);
    fixture.device.store(1, Ordering::Release);
    assert_eq!(
        provider.source.resources.refresh().await.probe_status,
        ProbeStatus::Ok
    );
    fixture.release(&provider);
    await_queued(provider.client(), &job.path, "not_prepared").await;
    assert_blocked(&fixture, &job, &admitted);
    provider.finish().await;

    let provider = fixture.start(fixture.store().await, bearer).await;
    await_queued(provider.client(), &job.path, "not_prepared").await;
    assert_blocked(&fixture, &job, &admitted);
    replay(provider.client(), &job).await;
    provider.finish().await;

    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer.clone()).await;
    let (_, original, job) = setup(&provider).await;
    equivalent(provider.client(), &original).await;
    let before = durable_job(&fixture, &job);
    provider.finish().await;
    let mut changed_catalog = (*fixture.origin.catalog).clone();
    changed_catalog.revision = "a".repeat(64);
    let provider = fixture
        .start_with_catalog(fixture.store().await, bearer, Arc::new(changed_catalog))
        .await;
    fixture.release(&provider);
    await_queued(provider.client(), &job.path, "not_prepared").await;
    assert_blocked(&fixture, &job, &before);
    provider.finish().await;

    for (statement, row) in [
        (
            "DELETE FROM readiness_records WHERE check_id=?1",
            "original",
        ),
        (
            "UPDATE readiness_records SET record_json=json_remove(record_json,'$.scope') WHERE check_id=?1",
            "original",
        ),
        (
            "UPDATE readiness_records SET record_json=json_set(record_json,'$.configuration_id',
           'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') WHERE check_id=?1",
            "latest",
        ),
        (
            "UPDATE preparation_operations SET resolved_target_json=json_set(resolved_target_json,
           '$.runtime_id','other-runtime') WHERE operation_id=?1",
            "operation",
        ),
    ] {
        let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer.clone()).await;
        let (_, original, job) = setup(&provider).await;
        let (successor, latest) = equivalent(provider.client(), &original).await;
        let before = durable_job(&fixture, &job);
        provider.finish().await;
        let id = match row {
            "original" => &original["check_id"],
            "latest" => &latest["check_id"],
            _ => &successor["operation_id"],
        };
        fixture
            .contradict_history(statement, &[id.as_str().unwrap()])
            .await;
        let provider = fixture.start(fixture.store().await, bearer).await;
        fixture.release(&provider);
        await_queued(provider.client(), &job.path, "not_prepared").await;
        assert_blocked(&fixture, &job, &before);
        replay(provider.client(), &job).await;
        provider.finish().await;
    }
}

async fn runtime_operation(client: &TestClient, kind: &str, key: &str, consent: bool) -> Value {
    let options = if consent {
        json!({"evaluation_consent":true})
    } else {
        json!({})
    };
    let receipt = client
        .post(
            "/v1/operations",
            key,
            json!({
                "api_version":"1.0","kind":kind,"target":{"kind":"runtime","selector":RUNTIME},
                "options":options,"required_features":[]
            }),
            StatusCode::CREATED,
        )
        .await;
    settled_operation(client, &receipt).await
}

async fn scope_isolation() {
    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    authorize(
        &store,
        0x33,
        &[ScopeBundle::Preparation, ScopeBundle::Qualification],
    );
    let provider = fixture.start(store, bearer).await;
    let client = provider.client();
    let runtime =
        runtime_operation(client, "runtimes.prepare", "queued-runtime-prepare", true).await;
    assert_eq!(runtime["phase"], "activated", "{runtime}");
    let runtime_before =
        runtime_operation(client, "runtimes.verify", "queued-runtime-first", false).await;
    assert_eq!(runtime_before["phase"], "verified", "{runtime_before}");
    let target = ResolvedPreparationTarget::Runtime {
        runtime_id: provider.source.catalog.runtimes[RUNTIME].id.clone(),
    };
    let runtime_check = || {
        provider
            .source
            .store
            .query_active_readiness(target.clone(), provider.source.catalog.revision.clone())
            .unwrap()
            .unwrap()
            .readiness
            .unwrap()
    };
    let first = runtime_check();
    let (_, _, job) = setup(&provider).await;
    let admitted = durable_job(&fixture, &job);
    let asset = job_asset(&fixture, &job);
    regressions::write_asset_bytes(&asset, &vec![b'x'; WEIGHTS.len()]);
    let invalid = prepare_model(client, "models.verify", "queued-model-invalid").await;
    assert_eq!(invalid["state"], "failed", "{invalid}");
    let model_before = ready(client).await;
    assert_eq!(model_before["status"], "invalid", "{model_before}");
    let again = runtime_operation(client, "runtimes.verify", "queued-runtime-again", false).await;
    assert_eq!(again["phase"], "verified", "{again}");
    assert_ne!(again["operation_id"], runtime_before["operation_id"]);
    let second = runtime_check();
    assert_ne!(second.check_id, first.check_id);
    assert_eq!(second.configuration_id, first.configuration_id);
    assert_eq!(second.fingerprint, first.fingerprint);
    assert!(second.ready_and_fresh());
    fixture.release(&provider);
    await_queued(client, &job.path, "not_prepared").await;
    assert_eq!(ready(client).await, model_before);
    replay(client, &job).await;
    assert_blocked(&fixture, &job, &admitted);
    provider.finish().await;
}

async fn exact_authority() {
    for authority in [
        Authority::ExactTask,
        Authority::TaskFree,
        Authority::OtherTask,
    ] {
        let ordinary = authority == Authority::ExactTask;
        let fixture = Fixture::with_authority(Case::Quiet, authority, Gates::default()).await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        authorize(
            &store,
            0x33,
            &[ScopeBundle::Preparation, ScopeBundle::Qualification],
        );
        let verifier = enroll_other(&store, 0x42, true);
        let provider = fixture.start(store, bearer).await;
        let owner = provider.client();
        let profiles =
            |document: &Value| document["item"]["declaration"]["tested_profiles"].clone();
        let before = profiles(&owner.get(&format!("/v1/models/{MODEL}")).await);
        assert_eq!(
            before.as_array().unwrap().len(),
            usize::from(authority != Authority::TaskFree)
        );
        let mut prepare = model_operation("models.prepare");
        if !ordinary {
            prepare["options"]["evaluation_consent"] = json!(true);
        }
        let receipt = owner
            .post(
                "/v1/operations",
                "queued-authority-prepare",
                prepare,
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(
            settled_operation(owner, &receipt).await["phase"],
            "activated"
        );
        verify(owner, "queued-authority-first").await;
        let original = ready(owner).await;
        let mut body = submit_body(owner).await;
        body["evaluation_consent"] = json!(!ordinary);
        let receipt = owner
            .post("/v1/jobs", JOB_KEY, body.clone(), StatusCode::CREATED)
            .await;
        let path = format!("/v1/jobs/{}", receipt["job_id"].as_str().unwrap());
        let queued = await_queued(owner, &path, HELD).await;
        let job = Job {
            body,
            receipt,
            path,
            queued,
        };
        let admitted = durable_job(&fixture, &job);
        let verifier = provider.as_client(verifier);
        let denied = verifier
            .post("/v1/jobs", JOB_KEY, job.body.clone(), StatusCode::FORBIDDEN)
            .await;
        assert_eq!(denied["error"]["code"], "forbidden");
        equivalent(&verifier, &original).await;
        assert_eq!(
            profiles(&owner.get(&format!("/v1/models/{MODEL}")).await),
            before
        );
        fixture.release(&provider);
        if ordinary {
            terminal(owner, &job, "succeeded", None, 1).await;
            finished(&fixture, 1, 1);
        } else {
            await_queued(owner, &job.path, "not_prepared").await;
            assert_blocked(&fixture, &job, &admitted);
            replay(owner, &job).await;
        }
        provider.finish().await;
    }
}

struct Selection {
    request: DispatchRequest,
    evidence: Option<Box<DispatchEvidence>>,
    witness: Arc<DispatchReadinessWitness>,
}

async fn select(provider: &Provider) -> Selection {
    let candidate = queued_candidate(provider);
    let source = provider.source.clone();
    tokio::task::spawn_blocking(move || {
        let Eligibility::Managed {
            resources,
            evidence,
            witness,
        } = source.dispatch_eligibility(&candidate, &ShutdownClock::default())
        else {
            panic!("expected a managed selection with the real resource monitor");
        };
        assert!(evidence.is_some());
        Selection {
            request: DispatchRequest {
                job_id: candidate.job_id,
                expected_revision: candidate.snapshot_revision,
                resolved_json: candidate.resolved_json,
                resources,
            },
            evidence,
            witness,
        }
    })
    .await
    .unwrap()
}

async fn advance(provider: &Provider, before: &Value, valid: bool) {
    if valid {
        verify(provider.client(), "queued-ordered-newer").await;
    } else {
        let mut invalid = provider.record(before);
        invalid.status = ReadinessStatus::Invalid;
        provider.settle_record(
            invalid,
            "queued-ordered-invalid",
            Some(ErrorCode::IntegrityCheckFailed),
        );
    }
}

async fn dispatch_and_bind_ordering() {
    for valid in [true, false] {
        let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer).await;
        let (_, original, job) = setup(&provider).await;
        let (_, latest) = equivalent(provider.client(), &original).await;
        let before = durable_job(&fixture, &job);
        let selection = select(&provider).await;
        assert_eq!(
            selection.witness.selected_check_id,
            latest["check_id"].as_str().unwrap()
        );
        // Admission of the stale dispatch begins only after verification has
        // committed. The Store itself decides whether the witness is current.
        advance(&provider, &latest, valid).await;
        let deadline = selection.evidence.as_ref().unwrap().deadline;
        let dispatched = provider.source.store.dispatch_managed_attempt(
            selection.request,
            selection.evidence,
            selection.witness,
        );
        assert!(
            Instant::now() < deadline,
            "the resource observation must remain live so it cannot explain dispatch refusal"
        );
        assert!(matches!(dispatched, Err(crate::CoreError::Conflict)));
        assert_blocked(&fixture, &job, &before);
        if !valid {
            verify(provider.client(), "queued-ordered-recovered").await;
        }
        fixture.release(&provider);
        terminal(provider.client(), &job, "succeeded", None, 1).await;
        provider.finish().await;
        finished(&fixture, 1, 1);
    }

    for valid in [true, false] {
        let (before_bind, mut gate) = Gate::new();
        let fixture = Fixture::new(
            Case::Quiet,
            Gates {
                before_bind,
                ..Gates::default()
            },
        )
        .await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer).await;
        let (_, original, job) = setup(&provider).await;
        let (_, latest) = equivalent(provider.client(), &original).await;
        let selection = select(&provider).await;
        fixture.release(&provider);
        gate.reached().await;
        let before = durable_job(&fixture, &job);
        assert_eq!(before.2, "running");
        assert_eq!(counts(&fixture).launches, 0);
        let store = &provider.source.store;
        let first = store
            .dispatch_managed_attempt(
                selection.request.clone(),
                selection.evidence.clone(),
                selection.witness.clone(),
            )
            .unwrap();
        advance(&provider, &latest, valid).await;
        let replacement = if valid {
            let resolved = provider
                .source
                .captured(&selection.request.resolved_json)
                .unwrap();
            let witness = provider
                .source
                .preparation
                .dispatch_readiness(&resolved)
                .unwrap();
            assert_ne!(
                witness.selected_check_id,
                selection.witness.selected_check_id
            );
            Arc::new(witness)
        } else {
            selection.witness
        };
        let duplicate = store
            .dispatch_managed_attempt(selection.request, selection.evidence, replacement)
            .unwrap();
        assert_eq!(duplicate.attempt_id, first.attempt_id);
        assert_eq!(duplicate.readiness_witness, first.readiness_witness);
        assert_eq!(
            first.readiness_witness.unwrap().selected_check_id,
            latest["check_id"].as_str().unwrap()
        );
        assert!(Arc::ptr_eq(&duplicate.timing, &first.timing));
        assert_eq!(durable_job(&fixture, &job), before);
        assert_eq!(counts(&fixture).attempts, 1);
        gate.release();
        terminal(
            provider.client(),
            &job,
            "failed",
            Some("worker_launch_failed"),
            0,
        )
        .await;
        provider.finish().await;
        finished(&fixture, 0, 0);
    }

    let (after_bind, mut gate) = Gate::new();
    let fixture = Fixture::new(
        Case::Quiet,
        Gates {
            after_bind,
            ..Gates::default()
        },
    )
    .await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer).await;
    let (_, original, job) = setup(&provider).await;
    let (_, latest) = equivalent(provider.client(), &original).await;
    let selection = select(&provider).await;
    fixture.release(&provider);
    gate.reached().await;
    assert_eq!(counts(&fixture).launches, 0);
    assert_eq!(provider.binds.load(Ordering::Acquire), 1);
    let admitted_attempt = provider
        .source
        .store
        .dispatch_managed_attempt(
            selection.request.clone(),
            selection.evidence.clone(),
            selection.witness.clone(),
        )
        .unwrap();
    let bound_rows = durable_job(&fixture, &job);
    verify(provider.client(), "queued-after-bind").await;
    let retained = provider
        .source
        .captured(&selection.request.resolved_json)
        .unwrap();
    let newer = Arc::new(
        provider
            .source
            .preparation
            .dispatch_readiness(&retained)
            .unwrap(),
    );
    assert_ne!(
        newer.selected_check_id,
        latest["check_id"].as_str().unwrap()
    );
    let duplicate = provider
        .source
        .store
        .dispatch_managed_attempt(selection.request, selection.evidence, newer)
        .unwrap();
    assert_eq!(duplicate.attempt_id, admitted_attempt.attempt_id);
    assert_eq!(duplicate.readiness_witness, Some(selection.witness));
    assert_eq!(durable_job(&fixture, &job), bound_rows);
    gate.release();
    terminal(provider.client(), &job, "succeeded", None, 1).await;
    assert_eq!(provider.binds.load(Ordering::Acquire), 1);
    provider.finish().await;
    finished(&fixture, 1, 1);
}

async fn offline_attribution() {
    for (case, code, different_scope) in [
        (Case::Missing, "offline_dependency_missing", false),
        (Case::Missing, "offline_dependency_missing", true),
        (Case::ExecuteDenied, "network_denied", false),
    ] {
        let (after_bind, mut gate) = Gate::new();
        let fixture = Fixture::new(
            case,
            Gates {
                after_bind,
                ..Gates::default()
            },
        )
        .await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer).await;
        let (_, original, job) = setup(&provider).await;
        let (_, selected) = equivalent(provider.client(), &original).await;
        let mut newer = provider.record(&selected);
        let Some(StoredReadinessScope::V2(scope)) = &mut newer.scope else {
            panic!("expected selected v2 record");
        };
        if different_scope {
            scope.active_kit_version = "1.3".into();
        }
        fixture.release(&provider);
        gate.reached().await;
        provider.settle_record(newer, "queued-after-bind-scoped", None);
        let before = provider.record(&selected);
        assert_eq!(before.check_id, "queued_after_bind_scoped");
        assert_eq!(
            before.fingerprint.as_str(),
            selected["fingerprint"].as_str().unwrap()
        );
        gate.release();
        terminal(provider.client(), &job, "failed", Some(code), 0).await;
        let after = provider.record(&selected);
        if code == "offline_dependency_missing" && !different_scope {
            assert_eq!(after.status, ReadinessStatus::Invalid);
            assert_ne!(after.check_id, before.check_id);
            assert_eq!(after.scope, before.scope);
        } else {
            assert_eq!(after.check_id, before.check_id);
            assert!(after.ready_and_fresh());
        }
        let retained: i64 = fixture
            .db()
            .query_row(
                "SELECT count(*) FROM readiness_records
             WHERE check_id IN (?1,?2,?3) AND json_extract(record_json,'$.status')='ready'",
                [
                    original["check_id"].as_str().unwrap(),
                    selected["check_id"].as_str().unwrap(),
                    &before.check_id,
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, 3);
        provider.finish().await;
        finished(&fixture, 1, 0);
    }
}

async fn retry(client: &TestClient, job: &Job, key: &str, status: StatusCode) -> Value {
    client
        .post(
            &format!("{}/retry", job.path),
            key,
            json!({"api_version":"1.0","required_features":[]}),
            status,
        )
        .await
}

fn retry_writes(fixture: &Fixture) -> (i64, i64, i64) {
    fixture
        .db()
        .query_row(
            "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM job_attempts),
                (SELECT count(*) FROM retry_bindings)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

async fn retry_precedence() {
    for (case, code) in [
        (Case::Missing, "offline_dependency_missing"),
        (Case::ExecuteDenied, "network_denied"),
    ] {
        let fixture = Fixture::new(case, Gates::default()).await;
        let store = fixture.store().await;
        let bearer = enroll(&store);
        let provider = fixture.start(store, bearer).await;
        let (_, original, job) = setup(&provider).await;
        fixture.release(&provider);
        terminal(provider.client(), &job, "failed", Some(code), 0).await;
        let invalidated = ready(provider.client()).await;
        if code == "offline_dependency_missing" {
            assert_eq!(invalidated["status"], "invalid");
            assert_ne!(invalidated["check_id"], original["check_id"]);
        } else {
            assert_eq!(invalidated, original);
        }
        let provider = if code == "offline_dependency_missing" {
            // In the disposable history, remove only the finalization's
            // invalidation. Even with its exact original prerequisite restored,
            // the terminal offline outcome must forbid a fresh linked retry.
            let bearer = provider.client().bearer.clone();
            provider.finish().await;
            fixture
                .contradict_history(
                    "DELETE FROM readiness_records WHERE check_id=?1",
                    &[invalidated["check_id"].as_str().unwrap()],
                )
                .await;
            fixture.start(fixture.store().await, bearer).await
        } else {
            provider
        };
        assert_eq!(ready(provider.client()).await, original);
        let denied = retry(
            provider.client(),
            &job,
            "queued-offline-retry",
            StatusCode::CONFLICT,
        )
        .await;
        assert_eq!(denied["error"]["code"], "retry_prerequisite_unavailable");
        assert_eq!(denied["error"]["retryable"], false);
        assert_eq!(retry_writes(&fixture), (1, 1, 0));
        revoke(provider.client()).await;
        let denied = retry(
            provider.client(),
            &job,
            "queued-offline-retry",
            StatusCode::UNAUTHORIZED,
        )
        .await;
        assert_eq!(denied["error"]["code"], "unauthorized");
        provider.finish().await;
        finished(&fixture, 1, 0);
    }

    let fixture = Fixture::new(Case::Quiet, Gates::default()).await;
    let store = fixture.store().await;
    let bearer = enroll(&store);
    let provider = fixture.start(store, bearer).await;
    let (_, original, job) = setup(&provider).await;
    let client = provider.client();
    fixture.release(&provider);
    terminal(client, &job, "succeeded", None, 1).await;
    fixture.held.store(true, Ordering::Release);
    let linked = retry(client, &job, "queued-retained-retry", StatusCode::CREATED).await;
    assert_eq!(linked["retry_of"], job.receipt["job_id"]);
    assert_eq!(linked["resolved"], job.receipt["resolved"]);
    assert_eq!(retry_writes(&fixture), (2, 1, 1));
    equivalent(client, &original).await;
    let fresh = retry(client, &job, "queued-fresh-retry", StatusCode::CONFLICT).await;
    assert_eq!(fresh["error"]["code"], "retry_prerequisite_unavailable");
    assert_eq!(fresh["error"]["retryable"], false);
    let replayed = retry(client, &job, "queued-retained-retry", StatusCode::OK).await;
    assert_eq!(replayed["replayed"], true);
    equal_fields(
        &linked,
        &replayed,
        &["job_id", "acceptance_sequence", "resolved", "retry_of"],
    );
    revoke(client).await;
    for key in ["queued-retained-retry", "queued-fresh-retry"] {
        let denied = retry(client, &job, key, StatusCode::UNAUTHORIZED).await;
        assert_eq!(denied["error"]["code"], "unauthorized");
    }
    assert_eq!(retry_writes(&fixture), (2, 1, 1));
    provider.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "invoked by the managed_dispatch_after_verification integration target"]
async fn run_verified_dispatch_scenario() {
    let scenario = std::env::var("DISSECT3D_MANAGED_DISPATCH_SCENARIO")
        .expect("set by the integration target");
    match scenario.as_str() {
        "queued-restart" => held_restart().await,
        "replay-and-revocation" => replay_and_revocation().await,
        "readiness-identity-change" => changed_readiness().await,
        "integrity-and-interruption" => integrity_and_interruption().await,
        "runtime-and-model-scope" => scope_isolation().await,
        "exact-task-authority" => exact_authority().await,
        "dispatch-and-launch-ordering" => dispatch_and_bind_ordering().await,
        "offline-failure-attribution" => offline_attribution().await,
        "linked-retry-precedence" => retry_precedence().await,
        _ => panic!("unknown managed dispatch scenario: {scenario}"),
    }
    println!("{scenario} completed");
}
