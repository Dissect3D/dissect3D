//! Physical device scope at the Store dispatch and launch-bind transactions.

use super::finalize_tests::install_model_check;
use super::retry_tests::{accept, db};
use super::*;
use crate::domain::preparation::{ReadinessScopeV2, StoredReadinessScope};
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, SampledMemory};
use crate::store::allocations::DispatchEvidence;
use dissect3d_api::{AcceleratorKind, ResolvedJob};
use std::time::{Duration, Instant};

#[test]
fn s_g03_02_launch_bind_requires_the_current_proof_and_its_allocated_device() {
    for (allocated, succeeds) in [
        ("GPU-00000000-0000-4000-8000-000000000001", true),
        ("GPU-00000000-0000-4000-8000-000000000002", false),
    ] {
        let f = Fixture::new();
        let job = accept(&f, "physical-launch-bind").job_id;
        let db = db(&f);
        let original: String = db
            .query_row(
                "SELECT resolved_json FROM jobs WHERE job_id=?1",
                [job.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let mut job_resolution: ResolvedJob = serde_json::from_str(&original).unwrap();
        let key = f.store.installation_hmac_key().unwrap();
        let scope = ReadinessScopeV2 {
            scope_version: 2,
            os: "windows".into(),
            os_build: "19045.6466".into(),
            arch: "x86_64".into(),
            active_kit_version: "1.3".into(),
            accelerator_kind: AcceleratorKind::Cuda,
            selected_ordinal: "cuda:0".into(),
            driver_scope: Some("552.0".into()),
            keyed_physical_device_hmac: key
                .bind_device(
                    AcceleratorKind::Cuda,
                    "GPU-00000000-0000-4000-8000-000000000001",
                )
                .unwrap(),
        };
        let admitted = &mut job_resolution.readiness;
        admitted.check_id = "prepared_legacy".into();
        admitted.fingerprint = scope.fingerprint(&admitted.integrity_sha256, &key).unwrap();
        let revision = "qualified-controlled-candidate";
        let (target, legacy) =
            install_model_check(&f, &job_resolution.selection, admitted, revision, None);
        admitted.check_id = "prepared_physical".into();
        f.store
            .record_preparation_readiness(crate::domain::preparation::ReadinessRecord {
                check_id: admitted.check_id.clone(),
                scope: Some(StoredReadinessScope::V2(scope.clone())),
                checked_at_ms: 2,
                ..legacy
            })
            .unwrap();
        let admitted = admitted.clone();
        let resolved_json = serde_json::to_string(&job_resolution).unwrap();
        db.execute(
            "UPDATE jobs SET resolved_json=?2 WHERE job_id=?1",
            rusqlite::params![job.as_str(), &resolved_json],
        )
        .unwrap();
        let now = Instant::now();
        let dispatch = f
            .store
            .dispatch_attempt_with_evidence(
                execution::DispatchRequest {
                    job_id: job.clone(),
                    expected_revision: 1,
                    resolved_json,
                    resources: vec!["cuda:0".into()],
                },
                DispatchEvidence {
                    model_id: job_resolution.selection.support_id,
                    sample: DeviceSample {
                        device_id: "cuda:0".into(),
                        memory: SampledMemory::Discrete {
                            physical_id: PhysicalDeviceId::parse(allocated).unwrap(),
                            total_bytes: 1000,
                            free_bytes: 500,
                        },
                        started: now,
                        observed: now,
                    },
                    deadline: now + Duration::from_secs(10),
                    required_bytes: None,
                    tracked_on_device: 0,
                },
            )
            .unwrap();
        let bind = |observed| {
            f.store.bind_job_preparation_refs(
                job.clone(),
                dispatch.attempt_id.clone(),
                target.clone(),
                revision.into(),
                admitted.clone(),
                observed,
            )
        };
        let refs = || {
            db.query_row(
                "SELECT count(*) FROM job_preparation_refs WHERE job_id=?1",
                [job.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(bind(None), Err(CoreError::Conflict));
        let mut swapped = scope.clone();
        swapped.keyed_physical_device_hmac = key
            .bind_device(
                AcceleratorKind::Cuda,
                "GPU-00000000-0000-4000-8000-000000000002",
            )
            .unwrap();
        assert_eq!(bind(Some(swapped)), Err(CoreError::Conflict));
        assert_eq!(refs(), 0);
        assert_eq!(bind(Some(scope.clone())).is_ok(), succeeds);
        assert_eq!(refs(), i64::from(succeeds));
    }
}

#[tokio::test]
async fn s_g03_02_fresh_probe_after_cached_eligibility_blocks_dispatch_without_an_attempt() {
    use crate::execution::controller::AttemptSource;
    use crate::execution::loaded::LoadedWorkers;
    use crate::execution::production_source::ProductionAttemptSource;
    use crate::execution::scheduler::{Eligibility, dispatch_turn};
    use crate::execution::shutdown::ShutdownClock;
    use crate::preparation::{HostSource, PreparationService};
    use crate::resources::{ProbeConfig, ResourceMonitor};
    use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    const A: &str = "GPU-00000000-0000-4000-8000-000000000001";
    const B: &str = "GPU-00000000-0000-4000-8000-000000000002";
    let f = Fixture::new();
    let job = accept(&f, "physical-queued-dispatch").job_id;
    let db = db(&f);
    let original: String = db
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let mut resolved: ResolvedJob = serde_json::from_str(&original).unwrap();
    let mut catalog = f.prepared.catalog.clone();
    let model = catalog
        .models
        .get_mut(&resolved.selection.support_ref)
        .unwrap();
    model.test_only = false;
    // Supply the managed binding and interpreter missing from the mesh-copy
    // seed so eligibility reaches the physical-device probe under test.
    model.adapter_entrypoint = Some(crate::domain::adapter_platform::AdapterEntrypoint {
        module: "controlled_mesh".into(),
        class_name: "MeshAdapter".into(),
    });
    let task = model
        .tasks
        .iter_mut()
        .find(|task| task.id == resolved.selection.task_binding_id)
        .unwrap();
    task.task_shape = Some(crate::domain::adapter_platform::TaskShape::MeshPartSegmentation);
    task.binding["validator"] = json!({
        "id": dissect3d_api::PART_SET_VALIDATOR_ID,
        "revision": dissect3d_api::PART_SET_VALIDATOR_REVISION,
    })
    .into();
    assert_eq!(task.registered_shape(), task.task_shape);
    let runtime = catalog
        .runtimes
        .get_mut(&resolved.selection.runtime_ref)
        .unwrap();
    runtime.test_only = false;
    runtime.declaration["execution_kind"] = json!("managed_python").into();
    runtime.declaration["interpreter"] = json!({
        "version":"3.11.9", "sha256":"3".repeat(64)
    })
    .into();
    runtime.realization = Some(serde_json::from_value(json!({
        "kind":"curated_bundle",
        "python_spec":{"version":"3.11.9","abi":"cp311","architecture":"x86_64-pc-windows-msvc","sha256":"3".repeat(64)},
        "accelerator_target":{"kind":"nvidia_cuda","os":"windows","arch":"x86_64"},
        "components":[],"verify_probes":[]
    })).unwrap());
    assert!(catalog.matches_snapshot(&resolved.selection));

    let replace = Arc::new(AtomicBool::new(false));
    let probe_stage = replace.clone();
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(move || {
            let uuid = if probe_stage.load(Ordering::SeqCst) {
                B
            } else {
                A
            };
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "report": {
                        "probe_version":"1.0","status":"ok",
                        "devices":[{
                            "device_id":"cuda:0", "accelerator_kind":"cuda", "name":"Controlled CUDA",
                            "driver_or_os_version":"552.0", "memory_model":"discrete_vram",
                            "physical_device_id":uuid,"memory":{"total_bytes":1000,"driver_free_bytes":500}
                        }],
                    },
                    "hardware_classes":{"cuda:0":{
                        "accelerator_kind":"nvidia_cuda","os":"windows","os_build":"19045.6466",
                        "arch":"x86_64","driver_version":"552.0","pci_vendor_id":"0x10de",
                        "pci_device_id":"0x2684","pci_subsystem_id":"0x168010de"
                    }}
                })).unwrap(),
                stderr: vec![], stdout_truncated: false, stderr_truncated: false, cleanup_confirmed: true,
            })
        })),
        crate::domain::resources::ResourcePolicy::default(),
    ));
    assert_eq!(monitor.refresh().await.probe_status, ProbeStatus::Ok);
    let host = HostSource::Live(monitor.clone());
    let scope = host.readiness_scope(&f.store).unwrap();
    // The native seed's colon-delimited receipt is not a managed directory name.
    resolved.readiness.runtime_realization = "controlled_managed_realization".into();
    let key = f.store.installation_hmac_key().unwrap();
    resolved.readiness.fingerprint = scope
        .fingerprint(&resolved.readiness.integrity_sha256, Some(&key))
        .unwrap();
    resolved.readiness.check_id = "controlled_old".into();
    let (_, old) = install_model_check(
        &f,
        &resolved.selection,
        &resolved.readiness,
        &catalog.revision,
        None,
    );
    resolved.readiness.check_id = "controlled_current".into();
    f.store
        .record_preparation_readiness(crate::domain::preparation::ReadinessRecord {
            check_id: resolved.readiness.check_id.clone(),
            scope: Some(scope),
            checked_at_ms: 2,
            ..old
        })
        .unwrap();
    let resolved = serde_json::to_string(&resolved).unwrap();
    db.execute(
        "UPDATE jobs SET resolved_json=?2 WHERE job_id=?1",
        rusqlite::params![job.as_str(), resolved],
    )
    .unwrap();
    let store = Arc::new(f.store);
    let catalog = Arc::new(catalog);
    let preparation = Arc::new(PreparationService::live(
        store.clone(),
        catalog.clone(),
        monitor.clone(),
    ));
    let source = ProductionAttemptSource::new(
        store.clone(),
        catalog,
        preparation,
        monitor,
        Arc::new(LoadedWorkers::default()),
    );
    let queued = store.queued_candidates(0, 1).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(matches!(
        source.eligibility(&queued[0]),
        Eligibility::Ready { .. }
    ));
    replace.store(true, Ordering::SeqCst);
    let turn = tokio::task::spawn_blocking(move || {
        dispatch_turn(
            &*store,
            |candidate| source.dispatch_eligibility(candidate, &ShutdownClock::default()),
            1,
        )
    })
    .await
    .unwrap();
    assert_eq!(turn.blocked, [(job.clone(), "not_prepared")]);
    assert!(turn.dispatched.is_empty());
    let attempts: i64 = db
        .query_row(
            "SELECT count(*) FROM job_attempts WHERE job_id=?1",
            [job.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0);
}
