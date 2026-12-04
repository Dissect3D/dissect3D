//! FEAT-07a controller resource behaviour against the real Store: the
//! post-exit reclamation gate keeps holds on timeout (AC-06), a declared
//! accelerator failure marks its device before the outcome is written, and
//! a bounded recovery re-probe restores dispatch (AC-07).
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::execution_controller_tests::{Faults, Shared, Source, accept, facts, terminal, until};
use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::execution::controller::{
    ExecutionDependencies, ExecutionHandle, ExecutionLimits, ExecutionTestHolds,
    start_with_resources,
};
use crate::execution::fake_worker::{Behavior, OnExecute};
use crate::execution::loaded::LoadedWorkers;
use crate::resources::{ProbeConfig, ResourceMonitor};
use dissect3d_api::DeviceHealth;
use dissect3d_platform::{ProbeExitStatus, ProbeOutput, RootPurpose};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub(super) const GPU: (&str, u64) = ("cuda:0", 4_000_000_000);

/// A device whose probes report `free` bytes, or fail while `failing`.
pub(super) struct Device {
    pub(super) free: AtomicU64,
    pub(super) failing: AtomicBool,
    pub(super) probes: AtomicUsize,
}

pub(super) fn monitor(device: &Arc<Device>, policy: ResourcePolicy) -> Arc<ResourceMonitor> {
    let device = Arc::clone(device);
    let script = move || {
        device.probes.fetch_add(1, Ordering::SeqCst);
        if device.failing.load(Ordering::SeqCst) {
            return Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(1),
                stdout: Vec::new(),
                stdout_truncated: false,
                stderr: Vec::new(),
                stderr_truncated: false,
                cleanup_confirmed: true,
            });
        }
        let free = device.free.load(Ordering::SeqCst);
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(0),
            stdout: format!(
                r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
                "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
                "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
                "total_bytes":17179869184,"driver_free_bytes":{free},"total_unified_bytes":null,
                "recommended_working_set_bytes":null,"current_allocated_bytes":null}}}}]}}"#
            )
            .into_bytes(),
            stdout_truncated: false,
            stderr: Vec::new(),
            stderr_truncated: false,
            cleanup_confirmed: true,
        })
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(script)),
        policy,
    ));
    monitor.refresh_blocking();
    monitor
}

pub(super) fn device(free: u64) -> Arc<Device> {
    Arc::new(Device {
        free: AtomicU64::new(free),
        failing: AtomicBool::new(false),
        probes: AtomicUsize::new(0),
    })
}

pub(super) fn controller(
    shared: &Arc<Shared>,
    source: &Arc<Source>,
    monitor: &Arc<ResourceMonitor>,
) -> ExecutionHandle {
    start_with_resources(
        ExecutionDependencies {
            store: Arc::clone(shared),
            root: Arc::new(
                dissect3d_platform::OwnedRoot::open(shared.f.root.path(), RootPurpose::EngineData)
                    .unwrap(),
            ),
            source: Arc::clone(source),
            limits: ExecutionLimits { max_active: 1 },
        },
        ExecutionTestHolds {
            pre_receipt_hold: None,
            cancel_wait_hold: None,
            drop_authorization_acks: 0,
        },
        Arc::new(LoadedWorkers::default()),
        Some(Arc::clone(monitor)),
    )
}

fn health(monitor: &ResourceMonitor) -> (DeviceHealth, Option<String>) {
    let inventory = monitor.snapshot(&HashMap::new());
    let device = &inventory.devices[0];
    (device.health, device.unhealthy_reason.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stuck_vram_after_exit_fails_the_job_and_keeps_every_hold() {
    let shared = Shared::new(Fixture::new(), Faults::default());
    let gpu = device(15_000_000_000);
    let policy = ResourcePolicy {
        reclamation_timeout_ms: 300,
        ..ResourcePolicy::default()
    };
    let monitor = monitor(&gpu, policy);
    let mut source = Source::new(&shared, Behavior::default());
    source.device = Some((GPU.0.into(), GPU.1));
    // After the pre-launch baseline, the worker allocates and never frees.
    let allocating = Arc::clone(&gpu);
    *source.hook.lock().unwrap() = Some(Box::new(move |_| {
        allocating.free.store(1_000_000_000, Ordering::SeqCst);
    }));
    let source = Arc::new(source);
    let (job, input) = accept(&shared.f, "res-stuck");
    source.input(&job, input);
    let handle = controller(&shared, &source, &monitor);
    let (state, outcome, held, _) = terminal(&shared.f, &job).await;
    assert_eq!(
        (state.as_str(), outcome.as_deref()),
        ("failed", Some("cleanup_unconfirmed"))
    );
    assert!(held > 0, "the reservation is not released");
    assert_eq!(
        health(&monitor),
        (DeviceHealth::Unhealthy, Some("reclamation_timeout".into()))
    );
    let loaded = handle.loaded();
    assert_eq!(loaded.tracked_by_device()[GPU.0], GPU.1);
    assert!(loaded.unconfirmed_on(GPU.0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_low_reading_once_running_never_lowers_the_reclamation_baseline() {
    // S-05 lowers free memory as soon as the job is visible as running,
    // which can precede the pre-launch probe: the dispatch-time baseline
    // must still hold, so stuck memory faults instead of converging.
    let shared = Shared::new(Fixture::new(), Faults::default());
    let gpu = device(15_000_000_000);
    let policy = ResourcePolicy {
        reclamation_timeout_ms: 300,
        ..ResourcePolicy::default()
    };
    let monitor = monitor(&gpu, policy);
    let mut source = Source::new(&shared, Behavior::default());
    source.device = Some((GPU.0.into(), GPU.1));
    let source = Arc::new(source);
    let (job, input) = accept(&shared.f, "res-early-low");
    source.input(&job, input);
    gpu.free.store(1_000_000_000, Ordering::SeqCst);
    let _handle = controller(&shared, &source, &monitor);
    let (state, outcome, held, _) = terminal(&shared.f, &job).await;
    assert_eq!(
        (state.as_str(), outcome.as_deref()),
        ("failed", Some("cleanup_unconfirmed"))
    );
    assert!(held > 0);
    assert_eq!(
        health(&monitor),
        (DeviceHealth::Unhealthy, Some("reclamation_timeout".into()))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_oom_marks_the_device_and_a_recovery_probe_restores_dispatch() {
    let shared = Shared::new(Fixture::new(), Faults::default());
    let gpu = device(15_000_000_000);
    let policy = ResourcePolicy {
        recovery_probe_cooldown_ms: 100,
        ..ResourcePolicy::default()
    };
    let monitor = monitor(&gpu, policy);
    let mut source = Source::new(
        &shared,
        Behavior {
            on_execute: OnExecute::FailWith("out_of_memory"),
            ..Behavior::default()
        },
    );
    source.device = Some((GPU.0.into(), GPU.1));
    source.health = Some(Arc::clone(&monitor));
    let source = Arc::new(source);
    let (first, input) = accept(&shared.f, "res-oom-1");
    source.input(&first, input);
    let handle = controller(&shared, &source, &monitor);
    let (state, outcome, held, _) = terminal(&shared.f, &first).await;
    assert_eq!(
        (state.as_str(), outcome.as_deref(), held),
        ("failed", Some("out_of_memory"), 0)
    );
    // Marked before the outcome was written, though reclamation converged.
    assert_eq!(
        health(&monitor),
        (DeviceHealth::Unhealthy, Some("out_of_memory".into()))
    );
    assert!(handle.loaded().tracked_by_device().is_empty());

    // While probes fail, queued work stays blocked and is re-probed.
    gpu.failing.store(true, Ordering::SeqCst);
    let (second, input) = accept(&shared.f, "res-oom-2");
    source.input(&second, input);
    handle.wake();
    until("second job blocked on the device", || {
        handle.blocker(&second) == Some("device_unhealthy")
    })
    .await;
    let probes = gpu.probes.load(Ordering::SeqCst);
    until("repeated recovery probes without wakes", || {
        gpu.probes.load(Ordering::SeqCst) >= probes + 2
    })
    .await;
    assert_eq!(health(&monitor).0, DeviceHealth::Unhealthy);
    assert_eq!(facts(&shared.f, &second).0, "queued");

    // The probe recovers: the next re-probe restores health and dispatches.
    gpu.failing.store(false, Ordering::SeqCst);
    let (state, outcome, _, _) = terminal(&shared.f, &second).await;
    assert_eq!(
        (state.as_str(), outcome.as_deref()),
        ("failed", Some("out_of_memory")),
        "dispatched and ran after recovery"
    );
}
