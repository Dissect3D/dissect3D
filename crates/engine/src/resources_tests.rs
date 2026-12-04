use super::probe::{ProbeOutcome, classify, native_report};
use super::*;
use dissect3d_api::AcceleratorKind;
use dissect3d_platform::{
    NativeDeviceSnapshot, NativeProbeSnapshot, ProbeError, ProbeExitStatus, ProbeOutput,
};
use std::sync::atomic::AtomicUsize;

const RAW_PATH: &str = r"C:\secret\path\driver.dll";

fn output(status: ProbeExitStatus, stdout: &[u8]) -> ProbeOutput {
    ProbeOutput {
        status,
        stdout: stdout.to_vec(),
        stdout_truncated: false,
        stderr: format!("fatal driver segfault {RAW_PATH}").into_bytes(),
        stderr_truncated: false,
        cleanup_confirmed: true,
    }
}

fn ok(stdout: &str) -> Result<ProbeOutput, ProbeError> {
    Ok(output(ProbeExitStatus::Exited(0), stdout.as_bytes()))
}

const CUDA: &str = r#"{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{
    "device_id":"cuda:0","accelerator_kind":"cuda","name":"NVIDIA GeForce RTX 4090",
    "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{
    "total_bytes":25757220864,"driver_free_bytes":20000000000,"total_unified_bytes":null,
    "recommended_working_set_bytes":null,"current_allocated_bytes":null}}]}"#;

const MPS: &str = r#"{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{
    "device_id":"mps:0","accelerator_kind":"mps","name":"Apple M3 Max",
    "driver_or_os_version":"macOS 15.7.9 (24G830)","memory_model":"unified_memory","memory":{
    "total_bytes":null,"driver_free_bytes":null,"total_unified_bytes":34359738368,
    "recommended_working_set_bytes":25769803776,"current_allocated_bytes":1073741824}}]}"#;

const NONE: &str =
    r#"{"probe_version":"1.0","status":"no_supported_accelerator","error_code":null,"devices":[]}"#;

fn cuda_with_free(driver_free: u64) -> String {
    CUDA.replace("20000000000", &driver_free.to_string())
}

/// A monitor whose successive probes return `results` in order, then repeat
/// the last one.
fn scripted(results: Vec<Result<ProbeOutput, ProbeError>>) -> ResourceMonitor {
    scripted_with(results, ResourcePolicy::default())
}

fn scripted_with(
    results: Vec<Result<ProbeOutput, ProbeError>>,
    policy: ResourcePolicy,
) -> ResourceMonitor {
    let results = Mutex::new(results);
    let calls = AtomicUsize::new(0);
    let script = move || {
        let index = calls.fetch_add(1, Ordering::SeqCst);
        let results = results.lock().unwrap();
        let last = results.len() - 1;
        let entry = &results[index.min(last)];
        match entry {
            Ok(output) => Ok(ProbeOutput {
                status: output.status,
                stdout: output.stdout.clone(),
                stdout_truncated: output.stdout_truncated,
                stderr: output.stderr.clone(),
                stderr_truncated: output.stderr_truncated,
                cleanup_confirmed: output.cleanup_confirmed,
            }),
            Err(_) => Err(ProbeError::ContainmentFailed("scripted failure")),
        }
    };
    ResourceMonitor::new(ProbeConfig::Scripted(Arc::new(script)), policy)
}

fn assert_failed_without_leak(inventory: &ResourceInventory, code: &str) {
    assert_eq!(inventory.probe_status, ProbeStatus::ProbeFailed);
    assert_eq!(inventory.probe_error_code.as_deref(), Some(code));
    assert!(inventory.devices.is_empty());
    let text = serde_json::to_string(inventory).unwrap();
    assert!(
        !text.contains("secret") && !text.contains("driver.dll"),
        "{text}"
    );
}

#[test]
fn probe_failures_are_isolated_with_safe_codes_and_no_devices() {
    let crash = Ok(output(ProbeExitStatus::Exited(42), b""));
    let duplicate = ok(r#"{"probe_version":"1.0","status":"ok","status":"ok","devices":[]}"#);
    let mut oversized = output(ProbeExitStatus::Exited(0), &[b'x'; 16]);
    oversized.stdout_truncated = true;
    let timeout = Ok(output(ProbeExitStatus::TimedOut, b""));
    let raw_code = ok(&format!(
        r#"{{"probe_version":"1.0","status":"probe_failed","error_code":{},"devices":[]}}"#,
        serde_json::to_string(RAW_PATH).unwrap()
    ));
    let cases = [
        (crash, "probe_exited"),
        (
            Ok(output(ProbeExitStatus::Signaled(11), b"")),
            "probe_exited",
        ),
        (duplicate, "probe_invalid_output"),
        (ok("{not json"), "probe_invalid_output"),
        (
            ok(r#"{"probe_version":"1.0","status":"ok","devices":[],"x":1}"#),
            "probe_invalid_output",
        ),
        (Ok(oversized), "probe_output_too_large"),
        (timeout, "probe_timeout"),
        (raw_code, "probe_failed"),
        (Err(ProbeError::ContainmentFailed("job")), "probe_failed"),
    ];
    for (result, code) in cases {
        let monitor = scripted(vec![result]);
        assert_failed_without_leak(&monitor.refresh_blocking(), code);
    }
}

#[test]
fn unconfirmed_probe_cleanup_is_a_probe_failure() {
    let mut unconfirmed = output(ProbeExitStatus::Exited(0), NONE.as_bytes());
    unconfirmed.cleanup_confirmed = false;
    let monitor = scripted(vec![Ok(unconfirmed)]);
    assert_failed_without_leak(&monitor.refresh_blocking(), "probe_cleanup_unconfirmed");
}

#[test]
fn a_safe_child_error_code_is_kept() {
    let result = ok(
        r#"{"probe_version":"1.0","status":"probe_failed","error_code":"nvml_init_failed","devices":[]}"#,
    );
    assert_eq!(
        classify(result),
        ProbeOutcome::Failed("nvml_init_failed".to_owned())
    );
    let long = format!(
        r#"{{"probe_version":"1.0","status":"probe_failed","error_code":"{}","devices":[]}}"#,
        "a".repeat(65)
    );
    assert_eq!(
        classify(ok(&long)),
        ProbeOutcome::Failed("probe_failed".to_owned())
    );
}

#[test]
fn a_disabled_monitor_reports_a_failed_native_probe() {
    let inventory = ResourceMonitor::disabled().refresh_blocking();
    assert_eq!(inventory.provenance, ProbeProvenance::NativeProbe);
    assert_failed_without_leak(&inventory, "probe_disabled");
}

#[test]
fn before_any_probe_the_inventory_is_explicitly_unknown() {
    let monitor = scripted(vec![ok(CUDA)]);
    let inventory = monitor.snapshot(&HashMap::new());
    assert_failed_without_leak(&inventory, "probe_not_run");
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::ProbeFailed
    );
}

#[test]
fn cuda_discrete_vram_projects_conservative_effective_free() {
    let monitor = scripted(vec![ok(CUDA)]);
    let inventory = monitor.refresh_blocking();
    assert_eq!(inventory.probe_status, ProbeStatus::Ok);
    assert_eq!(inventory.probe_error_code, None);
    assert_eq!(inventory.provenance, ProbeProvenance::TestSupportFixture);
    let device = &inventory.devices[0];
    assert_eq!(device.device_id, "cuda:0");
    assert_eq!(device.accelerator_kind, AcceleratorKind::Cuda);
    assert_eq!(device.memory_model, MemoryModel::DiscreteVram);
    assert_eq!(device.health, DeviceHealth::Healthy);
    assert_eq!(device.unhealthy_reason, None);
    assert_eq!(device.memory.tracked_allocated_bytes, 0);
    assert_eq!(device.memory.effective_free_bytes, Some(20_000_000_000));
    assert_eq!(device.memory.total_unified_bytes, None);

    let tracked = HashMap::from([("cuda:0".to_owned(), 8_000_000_000)]);
    let device = &monitor.snapshot(&tracked).devices[0];
    assert_eq!(device.memory.tracked_allocated_bytes, 8_000_000_000);
    assert_eq!(device.memory.effective_free_bytes, Some(17_757_220_864));
    assert!(matches!(
        monitor.device_state("cuda:0", 8_000_000_000),
        DeviceDispatchState::Available {
            effective_free_bytes: Some(17_757_220_864),
            ..
        }
    ));
    assert_eq!(
        monitor.device_state("cuda:1", 0),
        DeviceDispatchState::Unavailable
    );
}

#[test]
fn mps_unified_memory_reports_no_discrete_floor() {
    let monitor = scripted(vec![ok(MPS)]);
    let inventory = monitor.refresh_blocking();
    let device = &inventory.devices[0];
    assert_eq!(device.device_id, "mps:0");
    assert_eq!(device.memory_model, MemoryModel::UnifiedMemory);
    assert_eq!(device.memory.total_bytes, None);
    assert_eq!(device.memory.driver_free_bytes, None);
    assert_eq!(device.memory.effective_free_bytes, None);
    assert_eq!(device.memory.total_unified_bytes, Some(34_359_738_368));
    assert_eq!(
        device.memory.recommended_working_set_bytes,
        Some(25_769_803_776)
    );
    assert_eq!(device.memory.current_allocated_bytes, Some(1_073_741_824));
}

#[test]
fn no_supported_accelerator_has_no_devices() {
    let monitor = scripted(vec![ok(NONE)]);
    let inventory = monitor.refresh_blocking();
    assert_eq!(inventory.probe_status, ProbeStatus::NoSupportedAccelerator);
    assert_eq!(inventory.probe_error_code, None);
    assert!(inventory.devices.is_empty());
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::Unavailable
    );
}

#[test]
fn unhealthy_devices_survive_failed_recovery_probes_until_an_ok_probe() {
    let monitor = scripted(vec![
        ok(CUDA),
        Ok(output(ProbeExitStatus::Exited(42), b"")),
        ok(CUDA),
    ]);
    monitor.refresh_blocking();
    assert!(!monitor.any_unhealthy());
    monitor.mark_unhealthy("cuda:0", "out_of_memory");
    assert!(monitor.any_unhealthy());
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::Unhealthy("out_of_memory")
    );

    let failed = monitor.refresh_blocking();
    assert_eq!(failed.probe_status, ProbeStatus::ProbeFailed);
    assert_eq!(failed.devices.len(), 1);
    assert_eq!(failed.devices[0].health, DeviceHealth::Unhealthy);
    assert_eq!(
        failed.devices[0].unhealthy_reason.as_deref(),
        Some("out_of_memory")
    );
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::Unhealthy("out_of_memory")
    );

    let recovered = monitor.refresh_blocking();
    assert_eq!(recovered.probe_status, ProbeStatus::Ok);
    assert_eq!(recovered.devices[0].health, DeviceHealth::Healthy);
    assert_eq!(recovered.devices[0].unhealthy_reason, None);
    assert!(!monitor.any_unhealthy());
}

#[test]
fn a_failed_probe_stops_vouching_for_healthy_devices() {
    let monitor = scripted(vec![ok(CUDA), Ok(output(ProbeExitStatus::TimedOut, b""))]);
    monitor.refresh_blocking();
    let inventory = monitor.refresh_blocking();
    assert_eq!(inventory.devices[0].health, DeviceHealth::ProbeFailed);
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::ProbeFailed
    );
}

#[test]
fn reclamation_converges_once_driver_free_returns_near_the_baseline() {
    let baseline = 20_000_000_000;
    let monitor = scripted(vec![
        ok(&cuda_with_free(1_000_000_000)),
        ok(&cuda_with_free(baseline - 1_000_000)),
    ]);
    assert_eq!(
        monitor.wait_reclamation_blocking(
            "cuda:0",
            baseline,
            4_000_000_000,
            Duration::from_secs(5)
        ),
        Ok(())
    );
}

#[test]
fn reclamation_times_out_while_vram_stays_low() {
    let monitor = scripted(vec![ok(&cuda_with_free(1_000_000_000))]);
    let started = Instant::now();
    assert_eq!(
        monitor.wait_reclamation_blocking(
            "cuda:0",
            20_000_000_000,
            4_000_000_000,
            Duration::from_millis(300)
        ),
        Err("reclamation_timeout")
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn reclamation_fails_when_the_probe_fails() {
    let monitor = scripted(vec![Ok(output(ProbeExitStatus::Exited(1), b""))]);
    assert_eq!(
        monitor.wait_reclamation_blocking(
            "cuda:0",
            20_000_000_000,
            4_000_000_000,
            Duration::from_secs(5)
        ),
        Err("reclamation_probe_failed")
    );
}

#[test]
fn unified_memory_needs_only_a_refreshed_observation() {
    let monitor = scripted(vec![ok(MPS)]);
    assert_eq!(
        monitor.wait_reclamation_blocking("mps:0", 0, 4_000_000_000, Duration::from_secs(5)),
        Ok(())
    );
}

#[test]
fn native_snapshots_become_valid_reports() {
    let device = NativeDeviceSnapshot {
        device_id: "cuda:0".to_owned(),
        accelerator_kind: "cuda",
        name: format!("GPU\u{7}{}", "é".repeat(200)),
        driver_or_os_version: "566.14".to_owned(),
        memory_model: "discrete_vram",
        total_bytes: Some(8),
        driver_free_bytes: Some(4),
        total_unified_bytes: None,
        recommended_working_set_bytes: None,
        current_allocated_bytes: None,
    };
    let report = native_report(NativeProbeSnapshot::Ok(vec![device.clone()]));
    assert_eq!(report.validate(), Ok(()));
    assert!(report.devices[0].name.len() <= 256);
    assert!(!report.devices[0].name.contains('\u{7}'));

    let none = native_report(NativeProbeSnapshot::NoSupportedAccelerator);
    assert_eq!(
        (none.status, none.validate()),
        (ProbeStatus::NoSupportedAccelerator, Ok(()))
    );
    let failed = native_report(NativeProbeSnapshot::Failed("nvml_init_failed"));
    assert_eq!(failed.error_code.as_deref(), Some("nvml_init_failed"));
    assert_eq!(failed.validate(), Ok(()));

    let unknown = NativeDeviceSnapshot {
        accelerator_kind: "rocm",
        ..device
    };
    let report = native_report(NativeProbeSnapshot::Ok(vec![unknown]));
    assert_eq!(report.status, ProbeStatus::ProbeFailed);
    assert_eq!(report.validate(), Ok(()));
}

#[test]
fn concurrent_refreshes_share_one_probe() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let script = move || {
        counter.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        ok(NONE)
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(script)),
        ResourcePolicy::default(),
    ));
    let first = {
        let monitor = Arc::clone(&monitor);
        std::thread::spawn(move || monitor.refresh_blocking())
    };
    std::thread::sleep(Duration::from_millis(50));
    // Both enter while the first probe runs: they may share one later probe.
    let waiters: Vec<_> = (0..2)
        .map(|_| {
            let monitor = Arc::clone(&monitor);
            std::thread::spawn(move || monitor.refresh_blocking())
        })
        .collect();
    first.join().unwrap();
    for waiter in waiters {
        waiter.join().unwrap();
    }
    // Unshared, the three refreshes would run three probes.
    assert!(calls.load(Ordering::SeqCst) <= 2);
}

#[test]
fn an_ok_probe_that_started_before_a_mark_never_clears_it() {
    // The second probe is slow and starts before the device is marked.
    let calls = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let counter = Arc::clone(&calls);
    let script = move || {
        if counter.fetch_add(1, Ordering::SeqCst) == 1 {
            let _ = started_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        }
        ok(CUDA)
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(script)),
        ResourcePolicy::default(),
    ));
    monitor.refresh_blocking();
    let racing = {
        let monitor = Arc::clone(&monitor);
        std::thread::spawn(move || monitor.refresh_blocking())
    };
    started_rx.recv().unwrap();
    monitor.mark_unhealthy("cuda:0", "out_of_memory");
    release_tx.send(()).unwrap();
    racing.join().unwrap();
    let device = &monitor.snapshot(&HashMap::new()).devices[0];
    assert_eq!(device.health, DeviceHealth::Unhealthy);
    assert_eq!(device.unhealthy_reason.as_deref(), Some("out_of_memory"));
    // A probe started after the mark restores it.
    monitor.refresh_blocking();
    let device = &monitor.snapshot(&HashMap::new()).devices[0];
    assert_eq!(device.health, DeviceHealth::Healthy);
    assert_eq!(device.unhealthy_reason, None);
}
