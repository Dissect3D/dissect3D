//! Ordinary HTTPS discovery through a real managed dispatch and durable hold.

use super::observation_capture::Capture;
use super::*;
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::domain::resources::ResourcePolicy;
use crate::execution::controller::{AttemptSource, BoundAttempt, PreparedAttempt};
use crate::execution::fake_worker::line;
use crate::execution::legality::{SessionIdentity, WorkerExpectation};
use crate::execution::loaded::LoadedProfile;
use crate::execution::supervisor::{
    LaunchFailure, Launched, StartGateFailed, SupervisedProcess, WorkerLauncher,
};
use crate::resources::{DeviceDispatchState, ProbeConfig};
use crate::store::cleanup::{CleanupEvidence, test_identity};
use dissect3d_platform::{CleanupFault, ProbeExitStatus, ProbeOutput, WorkerIdentity};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

const TASK: &str = "ref.image-to-parts-count";
const SIBLING: &str = "cuda-sibling";
const DEVICE: &str = "GPU-00000000-0000-4000-8000-000000000001";
const REPLACEMENT: &str = "GPU-00000000-0000-4000-8000-000000000002";
const ORDINAL: &str = "cuda:0";
const REQUIRED: u64 = 2_000_000_000;
const HEALTHY_FREE: u64 = 8_589_934_592;
const LOW_FREE: u64 = 1_000_000_000;
const BOUND: Duration = Duration::from_secs(12);

fn hardware_class() -> Value {
    json!({
        "accelerator_kind":"nvidia_cuda","os":"windows","os_build":"19045.6466",
        "arch":"x86_64","driver_version":"552.0","pci_vendor_id":"0x10de",
        "pci_device_id":"0x2684","pci_subsystem_id":"0x168010de"
    })
}

fn declared_catalog(
    origin: &url::Url,
    version: &str,
    archive: &[u8],
    wheel: &[u8],
    adapter: &str,
) -> Catalog {
    let mut catalog = controlled_catalog(origin, version, archive, wheel, adapter);
    let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
    runtime.realization.as_mut().unwrap().accelerator_target =
        serde_json::from_value(json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}))
            .unwrap();
    let model = catalog.models.get_mut(MODEL).unwrap();
    let mut support = serde_json::to_value(&model.declaration).unwrap();
    support["resources"]["device"] = json!("cuda");
    support["resources"]["vram_bytes"] = json!(REQUIRED);
    support["resources"]["evidence_ids"] = json!(["conformance-1-0"]);
    let mut sibling = support["variants"][0].clone();
    sibling["id"] = json!(SIBLING);
    support["variants"].as_array_mut().unwrap().push(sibling);
    let support_bytes = serde_json::to_vec(&support).unwrap();
    model.document_sha256 = hex(&Sha256::digest(&support_bytes));
    model.declaration = dissect3d_api::decode_json(&support_bytes).unwrap();

    let template: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    let receipts = [VARIANT, SIBLING].map(|variant| {
        let mut receipt = template.clone();
        for (key, value) in [
            ("support_ref", json!(MODEL)),
            ("runtime_ref", json!(RUNTIME)),
            ("support_doc_sha256", json!(model.document_sha256)),
            ("runtime_doc_sha256", json!(runtime.document_sha256)),
            ("task_id", json!(TASK)),
            ("variant", json!(variant)),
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
        serde_json::to_vec(&receipt).unwrap()
    });
    catalog.attach_controlled_evidence_batch(receipts);
    catalog
}

#[repr(u8)]
enum Sample {
    Healthy,
    Absent,
    Low,
    Unknown,
    Replaced,
}

fn monitor(sample: Arc<AtomicU8>, block_reclamation: Arc<AtomicBool>) -> Arc<ResourceMonitor> {
    let probe = ProbeConfig::ScriptedNative(Arc::new(move || {
        let mode = sample.load(Ordering::Acquire);
        let report = if mode == Sample::Absent as u8 || block_reclamation.load(Ordering::Acquire) {
            // An absent-device reclamation result cannot qualify the hold.
            // This probe does not publish its unusable report over the running inventory.
            json!({"report":{"probe_version":"1.0","status":"no_supported_accelerator","devices":[]}})
        } else if mode == Sample::Unknown as u8 {
            json!({"report":{"probe_version":"1.0","status":"probe_failed","devices":[]}})
        } else {
            let free = if mode == Sample::Low as u8 {
                LOW_FREE
            } else {
                HEALTHY_FREE
            };
            let physical = if mode == Sample::Replaced as u8 {
                REPLACEMENT
            } else {
                DEVICE
            };
            json!({
                "report":{"probe_version":"1.0","status":"ok","devices":[{
                    "device_id":ORDINAL,"accelerator_kind":"cuda","name":"Controlled CUDA",
                    "driver_or_os_version":"552.0","memory_model":"discrete_vram",
                    "physical_device_id":physical,
                    "memory":{"total_bytes":17_179_869_184_u64,"driver_free_bytes":free}
                }]},
                "hardware_classes":{(ORDINAL):hardware_class()}
            })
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
    Arc::new(ResourceMonitor::new(
        probe,
        ResourcePolicy {
            probe_timeout_ms: 30_000,
            ..ResourcePolicy::default()
        },
    ))
}

struct ObservationSource {
    live: ProductionAttemptSource,
    selected: Mutex<Option<oneshot::Sender<DispatchRecord>>>,
}

impl AttemptSource for ObservationSource {
    type Launcher = AcknowledgingLauncher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        self.live.eligibility(candidate)
    }

    fn dispatch_host(&self) -> Option<HostSource> {
        self.live.dispatch_host()
    }

    fn queued_eligibility(&self, candidate: &QueuedCandidate) -> QueueEligibility {
        self.live.queued_eligibility(candidate)
    }

    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        clock: &ShutdownClock,
    ) -> Eligibility {
        self.live.dispatch_eligibility(candidate, clock)
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        self.prepare_bound(record).map(|(prepared, _)| prepared)
    }

    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        let (prepared, binding) = self.live.prepare_bound(record)?;
        self.selected
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(record.clone())
            .unwrap();
        let launcher = AcknowledgingLauncher {
            platform: prepared.launcher,
            expectation: prepared.plan.expectation.clone(),
        };
        Ok((
            PreparedAttempt {
                plan: prepared.plan,
                launcher,
                staging: prepared.staging,
                inputs: prepared.inputs,
                part_set: prepared.part_set,
            },
            binding,
        ))
    }
}

struct AcknowledgingLauncher {
    platform: PlatformLauncher,
    expectation: WorkerExpectation,
}

struct AcknowledgingChild {
    identity: WorkerIdentity,
    gate: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for AcknowledgingChild {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SupervisedProcess for AcknowledgingChild {
    fn identity(&self) -> WorkerIdentity {
        self.identity.clone()
    }

    fn terminate_tree(&mut self, _deadline: Instant) -> Result<CleanupEvidence, CleanupFault> {
        self.task.abort();
        Ok(CleanupEvidence::for_test(self.identity.clone()))
    }

    fn open_start_gate(&mut self) -> Result<(), StartGateFailed> {
        self.gate
            .take()
            .ok_or(StartGateFailed)?
            .send(())
            .map_err(|()| StartGateFailed)
    }

    fn abandon_start_gate(&mut self) {
        drop(self.gate.take());
    }
}

impl WorkerLauncher for AcknowledgingLauncher {
    type Process = AcknowledgingChild;
    type Reader = ReadHalf<DuplexStream>;
    type Writer = WriteHalf<DuplexStream>;
    type Diagnostics = tokio::io::Empty;

    fn installation_check_budget(&self) -> Option<Duration> {
        self.platform.installation_check_budget()
    }

    async fn preflight(self) -> Result<Self, ()> {
        Ok(Self {
            platform: self.platform.preflight().await?,
            expectation: self.expectation,
        })
    }

    fn launch(
        self,
        session: &SessionIdentity,
    ) -> Result<Launched<Self::Process, Self::Reader, Self::Writer, Self::Diagnostics>, LaunchFailure>
    {
        let (engine, worker) = tokio::io::duplex(65_536);
        let (control_from_worker, control_to_worker) = tokio::io::split(engine);
        let (gate, opened) = oneshot::channel();
        let identity = test_identity(&session.session_id, "observation");
        let session = session.clone();
        let task = tokio::spawn(async move {
            if opened.await.is_ok() {
                acknowledge(worker, session, self.expectation).await;
            }
        });
        Ok(Launched {
            process: AcknowledgingChild {
                identity,
                gate: Some(gate),
                task,
            },
            control_from_worker,
            control_to_worker,
            diagnostics: tokio::io::empty(),
            stdout: None,
        })
    }
}

async fn acknowledge(control: DuplexStream, session: SessionIdentity, expected: WorkerExpectation) {
    let (reader, mut writer) = tokio::io::split(control);
    let mut lines = BufReader::new(reader).lines();
    let hello = json!({
        "worker_build_sha256":expected.worker_build_sha256,
        "adapter_id":expected.adapter_id,"adapter_revision":expected.adapter_revision,
        "features":expected.required_features
    });
    writer
        .write_all(&line(&session.session_id, "hello", hello, &[]))
        .await
        .unwrap();
    while let Ok(Some(command)) = lines.next_line().await {
        let command: Value = serde_json::from_str(&command).unwrap();
        let mut correlation = vec![("in_reply_to", command["command_id"].clone())];
        let (kind, payload) = match command["kind"].as_str().unwrap() {
            "configure" => ("configured", json!({"accepted":true})),
            "load" => (
                "loaded",
                json!({
                    "grant_id":session.grant_id,"resolution_sha256":expected.resolution_sha256
                }),
            ),
            "execute" => continue,
            "ping" => ("pong", json!({})),
            "cancel" => ("cancel_ack", json!({"observed":true})),
            kind => panic!("unexpected supervised command {kind}"),
        };
        if matches!(kind, "loaded" | "cancel_ack") {
            correlation.extend([
                ("job_id", json!(session.assignment.job_id)),
                ("attempt_id", json!(session.assignment.attempt_id)),
            ]);
        }
        if writer
            .write_all(&line(&session.session_id, kind, payload, &correlation))
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn prepare_selection(
    client: &TestClient,
    catalog: &Catalog,
    store: &Store,
    variant: &str,
) -> Value {
    let mut operation_ids = Vec::new();
    for (kind, expected) in [
        ("models.prepare", "activated"),
        ("models.verify", "verified"),
    ] {
        let mut request = model_operation(kind);
        request["target"]["variant"] = json!(variant);
        let receipt = client
            .post(
                "/v1/operations",
                &format!("t11-{variant}-{kind}"),
                request,
                StatusCode::CREATED,
            )
            .await;
        let operation = settled_operation(client, &receipt).await;
        assert_eq!(operation["phase"], expected, "{operation}");
        operation_ids.push(operation["active_realization_id"].clone());
    }
    let target = ResolvedPreparationTarget::Model {
        model_id: catalog.models[MODEL].id.clone(),
        runtime_id: catalog.runtimes[RUNTIME].id.clone(),
        variant: Some(variant.to_owned()),
    };
    let active = store
        .query_active_readiness(target, catalog.revision.clone())
        .unwrap()
        .unwrap();
    let record = active.readiness.unwrap();
    let realization = active.installation.realization_id;
    assert_eq!(operation_ids, [json!(realization), json!(realization)]);
    assert_eq!(record.realization_id, realization);
    assert!(record.ready_and_fresh());
    json!({
        "selection":selection(variant),
        "installation":{"status":"installed","realization":realization},
        "readiness":{"status":record.status,"freshness":record.freshness,
                     "check_id":record.check_id,"fingerprint":record.fingerprint}
    })
}

fn selection(variant: &str) -> Value {
    json!({
        "support_ref":MODEL,"runtime_ref":RUNTIME,"task":{"id":TASK,"version":"1.0"},
        "variant":variant
    })
}

async fn wait_for<T>(mut observe: impl FnMut() -> Option<T>, expected: &str) -> T {
    tokio::time::timeout(BOUND, async {
        loop {
            if let Some(observed) = observe() {
                break observed;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("dispatch did not reach {expected}"))
}

async fn phase(capture: &Capture<'_>, phase: &str, unprepared: &str) {
    capture.page(phase, false).await;
    capture.page(&format!("{phase}-loaded"), true).await;
    let route = format!(
        "/v1/models/{MODEL}?task_id={TASK}&task_version=1.0&runtime_ref={RUNTIME}&variant={unprepared}"
    );
    capture
        .pair(
            &format!("{phase}-other"),
            &route,
            &[
                "models",
                "show",
                MODEL,
                "--task",
                TASK,
                "--task-version",
                "1.0",
                "--runtime",
                RUNTIME,
                "--variant",
                unprepared,
            ],
        )
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the managed CPython fixture, CLI binary and private capture directory"]
async fn production_observation_dispatch_capture() {
    let interpreter = fixture_interpreter();
    let (wheel, adapter) = build_wheel(Case::Quiet, Some(DEVICE));
    let origin = start_origin_with(interpreter, wheel, |base, version, archive, wheel| {
        declared_catalog(base, version, archive, wheel, &adapter)
    })
    .await;
    collect(&origin, "primary", VARIANT, SIBLING).await;
    collect(&origin, "sibling", SIBLING, VARIANT).await;
}

async fn collect(origin: &ControlledOrigin, run_name: &str, variant: &str, unprepared: &str) {
    let temporary = tempfile::tempdir().unwrap();
    let root = OwnedRoot::create_private(&temporary.path().join("engine"), RootPurpose::EngineData)
        .unwrap();
    let lease = regressions::open_lease(&root).await;
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let catalog = origin.catalog.clone();
    let sample = Arc::new(AtomicU8::new(Sample::Healthy as u8));
    let reclaim_blocked = Arc::new(AtomicBool::new(false));
    let resources = monitor(sample.clone(), reclaim_blocked.clone());
    resources.refresh().await;
    let host = HostSource::ControlledLive(resources.clone(), HostOs::Windows, HostArch::X86_64);
    let preparation = Arc::new(
        PreparationService::new(store.clone(), catalog.clone(), host)
            .with_fixture_realizer(origin.endpoint.clone()),
    );
    let loaded = Arc::new(LoadedWorkers::default());
    let (selected, dispatch) = oneshot::channel();
    let handle = Arc::new(start_prepared(
        ExecutionDependencies {
            root: store.preparation_root(),
            store: store.clone(),
            source: Arc::new(ObservationSource {
                live: ProductionAttemptSource::new(
                    store.clone(),
                    catalog.clone(),
                    preparation.clone(),
                    resources.clone(),
                    loaded.clone(),
                ),
                selected: Mutex::new(Some(selected)),
            }),
            limits: ExecutionLimits::CONTROLLED,
        },
        loaded.clone(),
        resources.clone(),
    ));
    let running = running_provider(
        store.clone(),
        catalog.clone(),
        resources.clone(),
        preparation,
        handle,
        bearer,
    )
    .await;
    let capture = Capture::new(&store, &running, run_name);
    let client = &running.client;
    let mut witness = prepare_selection(client, &catalog, &store, variant).await;
    let mut alternate = model_operation("models.prepare");
    alternate["target"]["variant"] = json!(unprepared);
    let conflict = client
        .post(
            "/v1/operations",
            "t11-prepare-alternate",
            alternate,
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(conflict["error"]["code"], "already_prepared", "{conflict}");
    capture.write("selection", &witness["selection"]);
    capture.write("unprepared", &selection(unprepared));
    phase(&capture, "idle", unprepared).await;

    let mut submission = submit_body(client).await;
    submission["runtime_ref"] = json!(RUNTIME);
    submission["variant"] = json!(variant);
    let receipt = client
        .post("/v1/jobs", "t11-dispatch", submission, StatusCode::CREATED)
        .await;
    let record = tokio::time::timeout(BOUND, dispatch)
        .await
        .expect("ordinary dispatch did not bind")
        .unwrap();
    assert_eq!(receipt["job_id"], record.job_id.as_str());
    for field in ["support_ref", "task", "runtime_ref", "variant"] {
        assert_eq!(
            receipt["resolved"]["selection"][field],
            witness["selection"][field]
        );
    }
    assert_eq!(
        receipt["resolved"]["readiness"]["check_id"],
        witness["readiness"]["check_id"]
    );
    let bound = record.readiness_witness.as_ref().unwrap();
    assert_eq!(bound.selected_check_id, witness["readiness"]["check_id"]);
    assert_eq!(bound.realization_id, witness["installation"]["realization"]);
    let grant = record.allocation.as_ref().unwrap();
    assert_eq!(grant.tracked_bytes, Some(REQUIRED));
    assert_eq!(grant.baseline.map(|(_, free)| free), Some(HEALTHY_FREE));
    assert_eq!(record.resources, [ORDINAL]);
    assert_eq!(grant.device_id, ORDINAL);
    witness["allocation_ids"] = json!(record.resources);
    capture.write("dispatch", &witness);
    let profile = LoadedProfile::of_resolution(&record.resolved_json).unwrap();
    wait_for(
        || {
            loaded
                .for_profile(&profile)
                .into_iter()
                .find(|worker| !worker.cleanup_unconfirmed)
        },
        "acknowledged execution",
    )
    .await;
    phase(&capture, "active", unprepared).await;

    reclaim_blocked.store(true, Ordering::Release);
    let path = format!("/v1/jobs/{}", record.job_id.as_str());
    client
        .post(
            &format!("{path}/cancel"),
            "t11-cancel",
            json!({"api_version":"1.0","required_features":[]}),
            StatusCode::OK,
        )
        .await;
    let held = wait_for(
        || {
            let hold = store
                .unreleased_allocation(grant.allocation_id.clone())
                .unwrap()?;
            hold.reason.is_some().then_some(hold)
        },
        "durable unconfirmed cleanup",
    )
    .await;
    assert_eq!(held.attempt_id.as_deref(), Some(record.attempt_id.as_str()));
    assert_eq!(held.reason.as_deref(), Some("reclamation_probe_failed"));
    let held_job = client.get(&path).await;
    assert_eq!(held_job["state"], "cancel_requested", "{held_job}");
    assert_eq!(held_job["cleanup"]["status"], "fault", "{held_job}");
    phase(&capture, "held", unprepared).await;

    reclaim_blocked.store(false, Ordering::Release);
    wait_for(
        || {
            (loaded.for_profile(&profile).is_empty()
                && matches!(
                    resources.device_state(ORDINAL, 0),
                    DeviceDispatchState::Available { .. }
                )
                && store
                    .unreleased_allocation(grant.allocation_id.clone())
                    .unwrap()
                    .is_none())
            .then_some(())
        },
        "autonomous cleanup retry and durable release",
    )
    .await;
    let canceled = client.get(&path).await;
    assert_eq!(canceled["state"], "canceled", "{canceled}");
    assert_eq!(canceled["cleanup"]["status"], "confirmed", "{canceled}");
    assert_eq!(canceled["attempt_id"], record.attempt_id);
    assert_eq!(
        canceled["snapshot_revision"].as_u64(),
        held_job["snapshot_revision"]
            .as_u64()
            .map(|revision| revision + 1)
    );
    phase(&capture, "cleared", unprepared).await;

    resources.mark_unhealthy(ORDINAL, "out_of_memory");
    capture.page("unhealthy", false).await;
    for (name, mode) in [
        ("absent", Sample::Absent),
        ("low", Sample::Low),
        ("unknown", Sample::Unknown),
        ("replacement", Sample::Replaced),
    ] {
        sample.store(mode as u8, Ordering::Release);
        resources.refresh().await;
        capture.page(name, false).await;
    }

    drop(capture);
    running.finish().await;
}
