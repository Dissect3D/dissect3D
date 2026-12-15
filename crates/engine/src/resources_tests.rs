use super::probe::{ProbeOutcome, classify, native_report};
use super::*;
use dissect3d_api::AcceleratorKind;
use dissect3d_platform::{
    NativeDeviceSnapshot, NativeProbeSnapshot, ProbeError, ProbeExitStatus, ProbeOutput,
};
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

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
        hardware_class: None,
        device_id: "cuda:0".to_owned(),
        accelerator_kind: "cuda",
        physical_id: None,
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

const GPU_A: &str = "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e";
const GPU_B: &str = "GPU-1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9";

/// One CUDA device entry with an optional physical identity.
fn cuda_device(ordinal: u32, identity: Option<&str>, total: u64, free: Option<u64>) -> String {
    let identity = identity.map_or(String::new(), |id| {
        format!(r#","physical_device_id":"{id}""#)
    });
    let free = free.map_or("null".to_owned(), |free| free.to_string());
    format!(
        r#"{{"device_id":"cuda:{ordinal}","accelerator_kind":"cuda","name":"GPU",
        "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
        "total_bytes":{total},"driver_free_bytes":{free},"total_unified_bytes":null,
        "recommended_working_set_bytes":null,"current_allocated_bytes":null}}{identity}}}"#
    )
}

fn report_of(devices: &[String]) -> String {
    format!(
        r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{}]}}"#,
        devices.join(",")
    )
}

fn sample_report(free: u64) -> String {
    report_of(&[cuda_device(0, Some(GPU_A), 17_179_869_184, Some(free))])
}

fn decoded(text: &str) -> ProbeReport {
    let report = dissect3d_api::decode_json::<ProbeReport>(text.as_bytes()).unwrap();
    report.validate().unwrap();
    report
}

fn physical(text: &str) -> PhysicalDeviceId {
    PhysicalDeviceId::parse(text).unwrap()
}

#[tokio::test]
async fn reclaim_fault_follows_the_physical_device_through_an_invalid_read_and_renumbering() {
    let total = 17_179_869_184;
    let reports = Mutex::new(std::collections::VecDeque::from([
        report_of(&[cuda_device(0, Some(GPU_A), total, Some(9))]),
        report_of(&[cuda_device(0, Some(GPU_B), total, Some(9))]),
        report_of(&[]),
        report_of(&[cuda_device(0, Some(GPU_B), total, Some(9))]),
        report_of(&[
            cuda_device(0, Some(GPU_B), total, Some(9)),
            cuda_device(1, Some(GPU_A), total, Some(9)),
        ]),
    ]));
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            ok(&reports.lock().unwrap().pop_front().unwrap())
        })),
        ResourcePolicy::default(),
    ));
    monitor.refresh_blocking();
    let selector = DeviceSelector::Physical(physical(GPU_A));
    for _ in 0..2 {
        assert_eq!(
            monitor
                .fresh_sample(&selector, Instant::now() + PROMPT)
                .await,
            Err(SampleError::NotReported)
        );
    }
    monitor.mark_physical_unhealthy(&physical(GPU_A), "reclamation_probe_failed");
    assert_eq!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::Unhealthy("reclamation_probe_failed")
    );
    monitor.refresh_blocking();
    assert!(matches!(
        monitor.device_state("cuda:0", 0),
        DeviceDispatchState::Available { .. }
    ));
    monitor.refresh_blocking();
    assert_eq!(
        monitor.device_state("cuda:1", 0),
        DeviceDispatchState::Unhealthy("reclamation_probe_failed")
    );
}

fn select(text: &str, selector: &DeviceSelector) -> Result<DeviceSample, SampleError> {
    let now = Instant::now();
    select_sample(&decoded(text), selector, now, now)
}

fn ordinal(device_id: &str) -> DeviceSelector {
    DeviceSelector::Ordinal(device_id.to_owned())
}

/// A scripted monitor whose probes report `frees` in turn (then the last),
/// counting child starts. Probe number `blocked` (1-based), if any, waits for
/// a release message first and announces its start.
struct Gated {
    monitor: Arc<ResourceMonitor>,
    calls: Arc<AtomicUsize>,
    started: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

fn gated(frees: Vec<u64>, blocked: Option<usize>) -> Gated {
    let calls = Arc::new(AtomicUsize::new(0));
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let started_tx = Mutex::new(started_tx);
    let release_rx = Mutex::new(release_rx);
    let counter = Arc::clone(&calls);
    let script = move || {
        let number = counter.fetch_add(1, Ordering::SeqCst) + 1;
        if Some(number) == blocked {
            let _ = started_tx.lock().unwrap().send(());
            let _ = release_rx.lock().unwrap().recv();
        }
        ok(&sample_report(frees[(number - 1).min(frees.len() - 1)]))
    };
    Gated {
        monitor: Arc::new(ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(script)),
            ResourcePolicy::default(),
        )),
        calls,
        started,
        release,
    }
}

fn free_of(sample: &DeviceSample) -> u64 {
    match &sample.memory {
        SampledMemory::Discrete { free_bytes, .. } => *free_bytes,
        SampledMemory::Unified => panic!("expected discrete evidence"),
    }
}

const PROMPT: Duration = Duration::from_secs(2);

#[test]
fn native_identities_are_normalized_in_the_probe_child_and_invalid_ones_dropped() {
    let device = |physical_id: Option<&str>| NativeDeviceSnapshot {
        hardware_class: None,
        device_id: "cuda:0".to_owned(),
        physical_id: physical_id.map(str::to_owned),
        accelerator_kind: "cuda",
        name: "GPU".to_owned(),
        driver_or_os_version: "566.14".to_owned(),
        memory_model: "discrete_vram",
        total_bytes: Some(8),
        driver_free_bytes: Some(4),
        total_unified_bytes: None,
        recommended_working_set_bytes: None,
        current_allocated_bytes: None,
    };
    let report = native_report(NativeProbeSnapshot::Ok(vec![device(Some(
        "GPU-8C7A1D2E-0B4F-4C3A-9E21-5F6A7B8C9D0E",
    ))]));
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.devices[0].physical_device_id.as_deref(), Some(GPU_A));
    for raw in [
        None,
        Some("MIG-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e"),
        Some("garbage"),
    ] {
        let report = native_report(NativeProbeSnapshot::Ok(vec![device(raw)]));
        assert_eq!(report.validate(), Ok(()));
        assert_eq!(report.devices[0].physical_device_id, None, "{raw:?}");
    }
}

#[test]
fn identity_never_reaches_the_public_inventory() {
    let monitor = scripted(vec![ok(&sample_report(1))]);
    let text = serde_json::to_string(&monitor.refresh_blocking()).unwrap();
    assert!(
        !text.contains("8c7a1d2e") && !text.contains("physical"),
        "{text}"
    );
}

#[test]
fn strict_selection_accepts_only_unique_identified_consistent_evidence() {
    let total = 17_179_869_184;
    let sample = select(&sample_report(5), &ordinal("cuda:0")).unwrap();
    assert_eq!(sample.device_id, "cuda:0");
    assert_eq!(
        sample.memory,
        SampledMemory::Discrete {
            physical_id: physical(GPU_A),
            total_bytes: total,
            free_bytes: 5,
        }
    );
    // Free bytes equal to the total are consistent.
    assert!(select(&sample_report(total), &ordinal("cuda:0")).is_ok());

    let cases = [
        (
            report_of(&[cuda_device(0, None, total, Some(1))]),
            "missing_device_identity",
        ),
        (
            report_of(&[cuda_device(
                0,
                Some("MIG-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e"),
                total,
                Some(1),
            )]),
            "missing_device_identity",
        ),
        (
            report_of(&[
                cuda_device(0, Some(GPU_A), total, Some(1)),
                cuda_device(1, Some(GPU_A), total, Some(1)),
            ]),
            "ambiguous_device_identity",
        ),
        (
            report_of(&[cuda_device(0, Some(GPU_A), total, None)]),
            "missing_memory_counters",
        ),
        (
            report_of(&[cuda_device(0, Some(GPU_A), 0, Some(0))]),
            "inconsistent_memory_counters",
        ),
        (
            report_of(&[cuda_device(0, Some(GPU_A), total, Some(total + 1))]),
            "inconsistent_memory_counters",
        ),
    ];
    for (text, reason) in cases {
        assert_eq!(
            select(&text, &ordinal("cuda:0")),
            Err(SampleError::Invalid(reason)),
            "{text}"
        );
    }
    assert_eq!(
        select(&sample_report(1), &ordinal("cuda:1")),
        Err(SampleError::NotReported)
    );
    // The same identity on two devices is ambiguous by identity as well.
    let twin = report_of(&[
        cuda_device(0, Some(GPU_A), total, Some(1)),
        cuda_device(1, Some(GPU_A), total, Some(1)),
    ]);
    assert_eq!(
        select(&twin, &DeviceSelector::Physical(physical(GPU_A))),
        Err(SampleError::Invalid("ambiguous_device_identity"))
    );
}

#[test]
fn a_physical_selector_follows_the_device_to_its_current_ordinal() {
    let total = 17_179_869_184;
    let moved = report_of(&[
        cuda_device(0, Some(GPU_B), total, Some(1)),
        cuda_device(1, Some(GPU_A), total, Some(9)),
    ]);
    let sample = select(&moved, &DeviceSelector::Physical(physical(GPU_A))).unwrap();
    assert_eq!(sample.device_id, "cuda:1");
    assert_eq!(free_of(&sample), 9);
    // A different GPU at the old ordinal is not the selected device.
    let replaced = report_of(&[cuda_device(0, Some(GPU_B), total, Some(9))]);
    assert_eq!(
        select(&replaced, &DeviceSelector::Physical(physical(GPU_A))),
        Err(SampleError::NotReported)
    );
}

#[test]
fn a_unified_memory_device_yields_a_refreshed_observation_without_bytes() {
    let sample = select(MPS, &ordinal("mps:0")).unwrap();
    assert_eq!(sample.memory, SampledMemory::Unified);
    assert_eq!(sample.memory.memory_model(), MemoryModel::UnifiedMemory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_sample_comes_from_its_own_child_not_an_earlier_observation() {
    let probe = gated(vec![20_000_000_000, 10_000_000_000], None);
    probe.monitor.refresh().await;
    let before = Instant::now();
    let sample = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
        .await
        .unwrap();
    assert_eq!(free_of(&sample), 10_000_000_000);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
    assert!(before <= sample.started && sample.started <= sample.observed);
    // The sample also refreshed the inventory.
    let inventory = probe.monitor.snapshot(&HashMap::new());
    assert_eq!(
        inventory.devices[0].memory.driver_free_bytes,
        Some(10_000_000_000)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_sample_never_shares_a_refresh_already_in_flight() {
    let probe = gated(vec![20_000_000_000, 10_000_000_000], Some(1));
    let refresh = {
        let monitor = Arc::clone(&probe.monitor);
        tokio::task::spawn_blocking(move || monitor.refresh_blocking())
    };
    probe.started.recv_timeout(PROMPT).unwrap();
    let sampling = {
        let monitor = Arc::clone(&probe.monitor);
        tokio::spawn(async move {
            monitor
                .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
                .await
        })
    };
    probe.release.send(()).unwrap();
    refresh.await.unwrap();
    let sample = sampling.await.unwrap().unwrap();
    assert_eq!(free_of(&sample), 10_000_000_000);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_sample_times_out_without_a_child_while_inspection_and_cancellation_proceed() {
    let probe = gated(vec![20_000_000_000, 10_000_000_000], Some(1));
    let holder = {
        let monitor = Arc::clone(&probe.monitor);
        tokio::task::spawn_blocking(move || monitor.refresh_blocking())
    };
    probe.started.recv_timeout(PROMPT).unwrap();

    // Waiting for the slot is bounded by the caller's deadline.
    let asked = Instant::now();
    let parked = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), asked + Duration::from_millis(150))
        .await;
    assert_eq!(parked, Err(SampleError::Timeout));
    assert!(asked.elapsed() < PROMPT);

    // A canceled waiter leaves without starting a child or taking the slot.
    let abandoned = {
        let monitor = Arc::clone(&probe.monitor);
        tokio::spawn(async move {
            monitor
                .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
                .await
        })
    };
    tokio::task::yield_now().await;
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    // Inspection reads the inventory while the slot is held.
    let inventory = probe.monitor.snapshot(&HashMap::new());
    assert_eq!(inventory.probe_error_code.as_deref(), Some("probe_not_run"));
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);

    probe.release.send(()).unwrap();
    holder.await.unwrap();
    let sample = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
        .await
        .unwrap();
    assert_eq!(free_of(&sample), 10_000_000_000);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_child_times_out_the_caller_and_keeps_the_slot_until_it_ends() {
    let probe = gated(vec![1_000, 2_000], Some(1));
    let asked = Instant::now();
    let late = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), asked + Duration::from_millis(150))
        .await;
    assert_eq!(late, Err(SampleError::Timeout));
    assert!(asked.elapsed() < PROMPT);
    probe.started.recv_timeout(PROMPT).unwrap();

    // The abandoned child still owns the slot: nothing else starts.
    let parked = probe
        .monitor
        .fresh_sample(
            &ordinal("cuda:0"),
            Instant::now() + Duration::from_millis(100),
        )
        .await;
    assert_eq!(parked, Err(SampleError::Timeout));
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);

    // Once it ends, its late reading is discarded and a new child reports.
    probe.release.send(()).unwrap();
    let sample = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
        .await
        .unwrap();
    assert_eq!(free_of(&sample), 2_000);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_time_left_starts_no_child_and_probe_failures_are_not_evidence() {
    let probe = gated(vec![1_000], None);
    let expired = probe
        .monitor
        .fresh_sample(&ordinal("cuda:0"), Instant::now())
        .await;
    assert_eq!(expired, Err(SampleError::Timeout));
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);

    let failing = Arc::new(scripted(vec![Ok(output(ProbeExitStatus::Exited(3), b""))]));
    assert_eq!(
        failing
            .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
            .await,
        Err(SampleError::ProbeFailed("probe_exited".to_owned()))
    );
    let missing = Arc::new(scripted(vec![ok(NONE)]));
    assert_eq!(
        missing
            .fresh_sample(&ordinal("cuda:0"), Instant::now() + PROMPT)
            .await,
        Err(SampleError::NotReported)
    );
}

#[cfg(feature = "test-support")]
#[test]
fn legacy_fixture_reports_get_fixed_per_ordinal_test_identities_only_when_missing() {
    use super::probe::with_legacy_identities;
    let total = 17_179_869_184;
    let text = report_of(&[
        cuda_device(0, None, total, Some(1)),
        cuda_device(12, None, total, Some(1)),
        cuda_device(3, Some(GPU_B), total, Some(1)),
    ]);
    let ProbeOutcome::Report(report, _, _) = with_legacy_identities(ProbeOutcome::Report(
        decoded(&text),
        Default::default(),
        None,
    )) else {
        panic!("expected a report");
    };
    let identities: Vec<_> = report
        .devices
        .iter()
        .map(|device| device.physical_device_id.clone().unwrap())
        .collect();
    assert_eq!(
        identities,
        [
            "GPU-00000000-0000-4000-8000-000000000000",
            "GPU-00000000-0000-4000-8000-000000000012",
            GPU_B,
        ]
    );
    assert!(
        identities
            .iter()
            .all(|id| PhysicalDeviceId::parse(id).is_some())
    );
    let failed = ProbeOutcome::Failed("probe_exited".to_owned());
    assert_eq!(with_legacy_identities(failed.clone()), failed);
}
