use super::*;
use crate::domain::resources::{PhysicalDeviceId, ResourcePolicy};
use crate::execution::loaded::{LoadedProfile, LoadedWorkers};
use crate::store::allocations::{AllocationGrant, AllocationId};
use dissect3d_api::{
    Client, ConnectionMaterial, DeviceHealth, IdempotencyKey, MemoryModel, ProbeStatus, SecretToken,
};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput, connect_bootstrap, current_owner_identity};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

const CLIENT_ID: &str = "cli_80808080808080808080808080808080";
const ENROLLMENT_ID: &str = "enr_80808080808080808080808080808080";
const NO_ACCELERATOR: &[u8] =
    br#"{"probe_version":"1.0","status":"no_supported_accelerator","devices":[]}"#;
const GPU: &str = "GPU-00000000-0000-4000-8000-000000000001";

fn probe_output(status: ProbeExitStatus, stdout: Vec<u8>) -> ProbeOutput {
    ProbeOutput {
        status,
        stdout,
        stdout_truncated: false,
        stderr: Vec::new(),
        stderr_truncated: false,
        cleanup_confirmed: true,
    }
}

async fn discovery_while_parked(data_root: &Path) -> DiscoveryRecord {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match std::fs::read(data_root.join(DISCOVERY_FILE)) {
                Ok(bytes) => return decode_json::<DiscoveryRecord>(&bytes).unwrap(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("read discovery: {error}"),
            }
        }
    })
    .await
    .expect("discovery must be published while the initial probe is parked")
}

async fn enroll(discovery: DiscoveryRecord) -> Client {
    tokio::task::spawn_blocking(move || {
        let endpoint = match discovery.bootstrap_endpoint {
            BootstrapAddress::Unix { path } => BootstrapEndpoint::Unix { path: path.into() },
            BootstrapAddress::WindowsPipe { name } => BootstrapEndpoint::WindowsPipe { name },
        };
        let owner = current_owner_identity().unwrap();
        let mut stream = connect_bootstrap(&endpoint, &owner, Duration::from_secs(2)).unwrap();
        let request = serde_json::json!({
            "kind": "enroll",
            "bootstrap_version": "1.0",
            "installation_id": discovery.installation_id,
            "instance_id": discovery.instance_id,
            "enrollment_id": ENROLLMENT_ID,
            "client_id": CLIENT_ID,
            "client_kind": "cli",
            "secret_hex": "80".repeat(32),
        });
        stream
            .write_frame(&serde_json::to_vec(&request).unwrap())
            .unwrap();
        let receipt =
            decode_json::<dissect3d_api::EnrollmentReceipt>(&stream.read_frame().unwrap()).unwrap();
        assert_eq!(receipt.client_id.as_str(), CLIENT_ID);
        Client::new(
            ConnectionMaterial::new(
                discovery.base_url,
                discovery.installation_id,
                discovery.instance_id,
                receipt.client_id,
                discovery.trust_anchor_der,
                discovery.trust_anchor_sha256.try_into().unwrap(),
                SecretToken::new(vec![0x80; 32]).unwrap(),
            ),
            Default::default(),
        )
        .unwrap()
    })
    .await
    .unwrap()
}

fn start_host(
    data_root: &Path,
    resources: Arc<ResourceMonitor>,
) -> tokio::task::JoinHandle<Result<(), StartupError>> {
    let root = OwnedRoot::create_private(data_root, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let data_root = data_root.to_path_buf();
    tokio::spawn(async move {
        run_engine_inner(
            &data_root,
            root,
            lease,
            Composition::Catalog(Arc::new(Catalog::empty())),
            resources,
        )
        .await
    })
}

async fn observe_inventory(client: &Client) -> dissect3d_api::EngineInfo {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let info = client.info().await.unwrap();
            if info.resources.is_some() {
                return info;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap()
}

async fn request_stop(client: &Client) {
    client
        .shutdown(IdempotencyKey::parse("first-probe-test-stop").unwrap())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_info_is_pending_until_the_initial_probe_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let data_root = tmp.path().join("engine");
    let (started_tx, started_rx) = oneshot::channel();
    let started = Mutex::new(Some(started_tx));
    let (release, gate) = std::sync::mpsc::channel();
    let gate = Mutex::new(gate);
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            started.lock().unwrap().take().unwrap().send(()).unwrap();
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            Ok(probe_output(
                ProbeExitStatus::Exited(0),
                NO_ACCELERATOR.to_vec(),
            ))
        })),
        ResourcePolicy::default(),
    ));
    let host = start_host(&data_root, resources);
    tokio::time::timeout(Duration::from_secs(3), started_rx)
        .await
        .unwrap()
        .unwrap();
    let client = enroll(discovery_while_parked(&data_root).await).await;
    let pending = client.info().await.unwrap();
    assert!(pending.resources.is_none());
    let wire = serde_json::to_value(&pending).unwrap();
    assert_eq!(wire["resource_probe_status"], "pending");
    assert!(wire.get("resources").is_none());
    release.send(()).unwrap();

    let completed = observe_inventory(&client).await;
    assert_eq!(completed.instance_id, pending.instance_id);
    let observed = completed.resources.as_ref().unwrap();
    assert_eq!(observed.probe_status, ProbeStatus::NoSupportedAccelerator);
    assert!(observed.devices.is_empty());
    assert!(
        serde_json::to_value(completed)
            .unwrap()
            .get("resource_probe_status")
            .is_none()
    );
    request_stop(&client).await;
    tokio::time::timeout(Duration::from_secs(3), host)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_failed_first_observation_can_refresh_without_losing_a_recovered_hold() {
    let calls = AtomicUsize::new(0);
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                return Ok(probe_output(ProbeExitStatus::TimedOut, Vec::new()));
            }
            let device = serde_json::json!({
                "device_id": "cuda:1",
                "accelerator_kind": "cuda",
                "name": "Recovered fixture GPU",
                "driver_or_os_version": "1.0",
                "memory_model": "discrete_vram",
                "physical_device_id": GPU,
                "memory": {"total_bytes": 1000, "driver_free_bytes": 900},
            });
            let report = serde_json::json!({
                "probe_version": "1.0",
                "status": "ok",
                "devices": [device],
            });
            Ok(probe_output(
                ProbeExitStatus::Exited(0),
                serde_json::to_vec(&report).unwrap(),
            ))
        })),
        ResourcePolicy::default(),
    ));
    let initial = resources.prepare_initial_probe().unwrap();
    let loaded = Arc::new(LoadedWorkers::default());
    bind_recovered_devices(&resources, &loaded);
    let grant = AllocationGrant {
        allocation_id: AllocationId::parse("alc_01010101010101010101010101010101").unwrap(),
        device_id: "cuda:0".to_owned(),
        memory_model: MemoryModel::DiscreteVram,
        baseline: Some((1000, 900)),
        physical_id: PhysicalDeviceId::parse(GPU),
        tracked_bytes: Some(400),
    };
    let profile = LoadedProfile {
        support_ref: "fixture".to_owned(),
        task_id: "mesh.copy".to_owned(),
        task_version: "1.0".to_owned(),
        runtime_ref: "fixture".to_owned(),
        variant: "fixture".to_owned(),
    };
    restore_hold("previous-attempt", profile, &grant, &loaded, &resources);
    restore_device_fault(&grant, Some("reclamation_timeout"), &resources);
    assert!(
        resources
            .observed_snapshot(|| loaded.tracked_by_device())
            .is_none()
    );
    let (finished, done) = oneshot::channel();
    let running = initial.start(move || {
        let _ = finished.send(());
    });
    tokio::time::timeout(Duration::from_secs(3), done)
        .await
        .unwrap()
        .unwrap();
    let failed = resources
        .observed_snapshot(|| loaded.tracked_by_device())
        .unwrap();
    assert_eq!(failed.probe_status, ProbeStatus::ProbeFailed);
    assert_eq!(failed.probe_error_code.as_deref(), Some("probe_timeout"));
    assert!(failed.devices.is_empty());
    assert!(
        running
            .cancel_and_join(Instant::now() + Duration::from_secs(3))
            .await
            .unwrap()
    );

    resources.refresh().await;
    let recovered = resources
        .observed_snapshot(|| loaded.tracked_by_device())
        .unwrap();
    assert_eq!(recovered.probe_status, ProbeStatus::Ok);
    let [device] = recovered.devices.as_slice() else {
        panic!("expected one recovered accelerator");
    };
    assert_eq!(device.device_id, "cuda:1");
    assert_eq!(device.health, DeviceHealth::Unhealthy);
    assert_eq!(
        device.unhealthy_reason.as_deref(),
        Some("reclamation_timeout")
    );
    assert_eq!(device.memory.tracked_allocated_bytes, 400);
    assert_eq!(device.memory.effective_free_bytes, Some(600));
    assert!(loaded.unconfirmed_on("cuda:1"));
    assert!(!loaded.unconfirmed_on("cuda:0"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reported_cleanup_code_cannot_decide_the_shutdown_verdict() {
    let report = br#"{"probe_version":"1.0","status":"probe_failed","error_code":"probe_cleanup_unconfirmed","devices":[]}"#;
    for cleanup_confirmed in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let data_root = tmp.path().join("engine");
        let resources = Arc::new(ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(move || {
                Ok(ProbeOutput {
                    cleanup_confirmed,
                    ..probe_output(ProbeExitStatus::Exited(0), report.to_vec())
                })
            })),
            ResourcePolicy::default(),
        ));
        let host = start_host(&data_root, resources);
        let client = enroll(discovery_while_parked(&data_root).await).await;
        let inventory = observe_inventory(&client).await.resources.unwrap();
        assert_eq!(inventory.probe_status, ProbeStatus::ProbeFailed);
        assert_eq!(
            inventory.probe_error_code.as_deref(),
            Some("probe_cleanup_unconfirmed")
        );
        request_stop(&client).await;
        let stopped = tokio::time::timeout(Duration::from_secs(3), host)
            .await
            .unwrap()
            .unwrap();
        let expected = if cleanup_confirmed {
            Ok(())
        } else {
            Err(StartupError::ShutdownDeadline)
        };
        assert_eq!(
            stopped, expected,
            "native cleanup confirmed: {cleanup_confirmed}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_deadline_expires_while_the_probe_still_owns_its_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let data_root = tmp.path().join("engine");
    let (started_tx, started_rx) = oneshot::channel();
    let started = Mutex::new(Some(started_tx));
    let (release, gate) = std::sync::mpsc::channel();
    let gate = Mutex::new(gate);
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            started.lock().unwrap().take().unwrap().send(()).unwrap();
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            Ok(probe_output(ProbeExitStatus::TimedOut, Vec::new()))
        })),
        ResourcePolicy::default(),
    ));
    let mut host = start_host(&data_root, resources.clone());
    tokio::time::timeout(Duration::from_secs(3), started_rx)
        .await
        .unwrap()
        .unwrap();
    let client = enroll(discovery_while_parked(&data_root).await).await;
    assert!(client.info().await.unwrap().resources.is_none());
    request_stop(&client).await;
    let result = tokio::time::timeout(Duration::from_secs(6), &mut host).await;
    assert!(resources.initial_probe_pending());
    let reopened = OwnedRoot::open(&data_root, RootPurpose::EngineData).unwrap();
    assert!(matches!(
        AuthorityLease::acquire(&reopened),
        Err(PlatformError::Busy)
    ));
    let second = resources
        .fresh_sample(
            &crate::resources::DeviceSelector::Ordinal("cuda:0".into()),
            Instant::now() + Duration::from_millis(100),
        )
        .await;
    release.send(()).unwrap();
    assert_eq!(second.unwrap_err(), crate::resources::SampleError::Timeout);
    assert_eq!(
        result.expect("shutdown exceeded its bounded join").unwrap(),
        Err(StartupError::ShutdownDeadline)
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match AuthorityLease::acquire(&reopened) {
                Ok(_lease) => break,
                Err(PlatformError::Busy) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(error) => panic!("reacquire after probe cleanup: {error:?}"),
            }
        }
    })
    .await
    .expect("probe retirement should release authority");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_startup_observation_is_failed_while_reaping_still_owns_the_probe() {
    let tmp = tempfile::tempdir().unwrap();
    let data_root = tmp.path().join("engine");
    let (release, gate) = std::sync::mpsc::channel();
    let gate = Mutex::new(gate);
    let calls = AtomicUsize::new(0);
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                // Stand in for native cleanup that cannot return by the
                // deadline, then offer a valid late observation.
                let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            }
            Ok(probe_output(
                ProbeExitStatus::Exited(0),
                NO_ACCELERATOR.to_vec(),
            ))
        })),
        ResourcePolicy {
            probe_timeout_ms: 1000,
            ..ResourcePolicy::default()
        },
    ));
    let host = start_host(&data_root, resources.clone());
    let client = enroll(discovery_while_parked(&data_root).await).await;
    let failed = observe_inventory(&client).await;
    assert!(failed.resource_probe_status.is_none());
    let failed = failed.resources.unwrap();
    assert_eq!(failed.probe_status, ProbeStatus::ProbeFailed);
    assert_eq!(failed.probe_error_code.as_deref(), Some("probe_timeout"));
    assert!(failed.devices.is_empty());

    let selector = crate::resources::DeviceSelector::Ordinal("cuda:0".into());
    let second = resources
        .fresh_sample(&selector, Instant::now() + Duration::from_millis(100))
        .await;
    assert_eq!(second.unwrap_err(), crate::resources::SampleError::Timeout);
    release.send(()).unwrap();
    // A new private sample cannot start until the late startup result has
    // passed through its publisher and released its permit. A no-device
    // sample returns NotReported without updating the public inventory.
    let after = resources
        .fresh_sample(&selector, Instant::now() + Duration::from_secs(3))
        .await;
    assert_eq!(
        after.unwrap_err(),
        crate::resources::SampleError::NotReported
    );
    assert_eq!(client.info().await.unwrap().resources, Some(failed));
    request_stop(&client).await;
    tokio::time::timeout(Duration::from_secs(3), host)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_probe_io_failure_requires_child_cleanup_evidence_for_clean_shutdown() {
    for (cleanup_confirmed, expected_shutdown) in
        [(true, Ok(())), (false, Err(StartupError::ShutdownDeadline))]
    {
        let tmp = tempfile::tempdir().unwrap();
        let data_root = tmp.path().join("engine");
        let resources = Arc::new(ResourceMonitor::new(
            ProbeConfig::ScriptedWithCleanup(Arc::new(move || {
                Err(dissect3d_platform::ProbeRunError {
                    error: dissect3d_platform::ProbeError::IoFailed(std::io::Error::from(
                        std::io::ErrorKind::Other,
                    )),
                    cleanup_confirmed,
                })
            })),
            ResourcePolicy::default(),
        ));
        let host = start_host(&data_root, resources);
        let client = enroll(discovery_while_parked(&data_root).await).await;
        let inventory = observe_inventory(&client).await.resources.unwrap();
        assert_eq!(inventory.probe_status, ProbeStatus::ProbeFailed);
        assert_eq!(inventory.probe_error_code.as_deref(), Some("probe_failed"));
        assert!(inventory.devices.is_empty());
        request_stop(&client).await;
        let stopped = tokio::time::timeout(Duration::from_secs(3), host)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stopped, expected_shutdown,
            "cleanup confirmed: {cleanup_confirmed}"
        );
    }
}
