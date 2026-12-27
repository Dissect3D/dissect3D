//! Configured headroom preserves dispatch independence and raw release evidence.
use super::retry_tests::accept;
use super::*;
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, ResourcePolicy, SampledMemory};
use crate::execution::loaded::LoadedWorkers;
use crate::execution::scheduler::{Eligibility, QueuedDevice, dispatch_turn};
use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::store::allocations::DispatchEvidence;
use crate::store::execution::DispatchRequest;
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};

const UUID: &str = "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e";
const HEADROOM: u64 = 300;

#[test]
fn gpu_below_headroom_waits_while_cpu_dispatches_and_raw_gpu_baseline_survives() {
    let mut f = Fixture::new();
    let gpu = accept(&f, "headroom-gpu").job_id;
    let cpu = accept(&f, "headroom-cpu").job_id;
    drop(f.store);
    let root = OwnedRoot::open(f.root.path(), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    f.store = Store::open(
        root,
        lease,
        &CorePolicy {
            vram_headroom_bytes: HEADROOM,
            ..CorePolicy::default()
        },
    )
    .unwrap();
    let monitor = ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(|| {
            let report = serde_json::json!({
                "probe_version": "1.0", "status": "ok", "devices": [{
                    "device_id": "cuda:0", "accelerator_kind": "cuda",
                    "name": "Controlled GPU", "driver_or_os_version": "fixture",
                    "physical_device_id": UUID, "memory_model": "discrete_vram",
                    "memory": {"total_bytes": 1000, "driver_free_bytes": 699}
                }]
            });
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&report).unwrap(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy {
            vram_headroom_bytes: HEADROOM,
            ..ResourcePolicy::default()
        },
    );
    let inventory = monitor.refresh_blocking();
    assert_eq!(inventory.devices[0].memory.effective_free_bytes, Some(699));
    let selected = QueuedDevice {
        device_id: "cuda:0".into(),
        required_bytes: Some(400),
        fixture: true,
        readiness: None,
    };
    let loaded = LoadedWorkers::default();
    let turn = dispatch_turn(
        &f.store,
        |job| {
            if job.job_id == gpu {
                selected.eligibility(&monitor, &loaded)
            } else {
                Eligibility::Ready {
                    resources: vec!["cpu:fixture".into()],
                }
            }
        },
        2,
    );
    assert_eq!(turn.blocked, [(gpu.clone(), "insufficient_memory")]);
    assert_eq!(turn.dispatched.len(), 1);
    assert_eq!(turn.dispatched[0].job_id, cpu);
    let pending = f.store.queued_candidates(0, 2).unwrap();
    let [candidate] = pending.as_slice() else {
        panic!("expected only the GPU candidate");
    };
    assert_eq!(candidate.job_id, gpu);
    let dispatch = |free_bytes, required_bytes| {
        let now = Instant::now();
        f.store.dispatch_attempt_with_evidence(
            DispatchRequest {
                job_id: gpu.clone(),
                expected_revision: candidate.snapshot_revision,
                resolved_json: candidate.resolved_json.clone(),
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: "fixture.model".into(),
                sample: DeviceSample {
                    device_id: "cuda:0".into(),
                    memory: SampledMemory::Discrete {
                        physical_id: PhysicalDeviceId::parse(UUID).unwrap(),
                        total_bytes: 1000,
                        free_bytes,
                    },
                    started: now,
                    observed: now,
                },
                deadline: now + std::time::Duration::from_secs(5),
                required_bytes,
                tracked_on_device: 0,
            },
        )
    };
    assert!(matches!(dispatch(699, Some(400)), Err(CoreError::Conflict)));
    assert!(matches!(dispatch(299, None), Err(CoreError::Conflict)));
    let admitted = dispatch(700, Some(400)).unwrap().allocation.unwrap();
    assert_eq!(admitted.tracked_bytes, Some(400));
    assert_eq!(admitted.baseline, Some((1000, 700)));
}
