use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::execution::scheduler::QueuedDevice;
use crate::preparation::HostSource;
use crate::resources::ProbeConfig;
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};

#[test]
fn queued_work_schedules_a_probe_until_an_absent_device_returns() {
    let present = Arc::new(AtomicBool::new(false));
    let probe_present = present.clone();
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            let report: &[u8] = if probe_present.load(Ordering::Acquire) {
                br#"{"probe_version":"1.0","status":"ok","devices":[{"device_id":"cuda:0","accelerator_kind":"cuda","name":"fixture","driver_or_os_version":"fixture","memory_model":"discrete_vram","memory":{"total_bytes":1000,"driver_free_bytes":800}}]}"#
            } else {
                br#"{"probe_version":"1.0","status":"no_supported_accelerator","devices":[]}"#
            };
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: report.to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy::default(),
    ));
    resources.refresh_blocking();
    let job = JobId::parse("job_00000000000000000000000000000001").unwrap();
    let owned = Owned {
        stops: StopRegistry::default(),
        report: Mutex::default(),
        blocked: Mutex::new(HashMap::from([(
            job.clone(),
            QueuedBlocker::Eligibility("not_prepared"),
        )])),
        preparation_host: Some(HostSource::Live(resources.clone())),
        loaded: Arc::default(),
        resources: Some(resources.clone()),
        clock: Arc::default(),
        unresolved: Arc::default(),
        stopping: AtomicBool::new(false),
        active: watch::channel(0).0,
        #[cfg(feature = "test-support")]
        holds: ExecutionTestHolds::default(),
        #[cfg(feature = "test-support")]
        shutdown_signal: watch::channel(false).0,
    };
    let cooldown = Duration::from_millis(resources.policy().recovery_probe_cooldown_ms);
    assert_eq!(recovery_cooldown(&owned), Some(cooldown));
    owned.blocked.lock().unwrap().insert(
        job.clone(),
        QueuedBlocker::SelectedDevice {
            selection: QueuedDevice {
                device_id: "cuda:0".into(),
                required_bytes: Some(400),
                fixture: true,
                readiness: None,
            },
            fresh_probe_failed: None,
        },
    );
    assert_eq!(recovery_cooldown(&owned), Some(cooldown));
    present.store(true, Ordering::Release);
    resources.refresh_blocking();
    assert_eq!(recovery_cooldown(&owned), None);

    // Incompatible or stale preparation on a present device waits for an
    // explicit verification, rather than causing perpetual background probes.
    owned
        .blocked
        .lock()
        .unwrap()
        .insert(job, QueuedBlocker::Eligibility("not_prepared"));
    assert_eq!(recovery_cooldown(&owned), None);
}
