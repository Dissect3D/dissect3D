//! FEAT-07a AC-03: readiness stays separate from live accelerator facts.
use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::resources::ProbeConfig;
use crate::support::InspectionSelection;
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use std::sync::Mutex;

const GIB: u64 = 1024 * 1024 * 1024;

struct Lookup {
    loaded: Mutex<LoadedFacts>,
    tracked: u64,
}

impl LoadedLookup for Lookup {
    fn loaded(&self, _: &PreparedProfile) -> LoadedFacts {
        self.loaded.lock().unwrap().clone()
    }
    fn tracked_bytes(&self, _: &str) -> u64 {
        self.tracked
    }
}

fn profile() -> PreparedProfile {
    PreparedProfile {
        support_ref: "s@r2".into(),
        task: TaskKey::new("t", "1.0").unwrap(),
        runtime_ref: "rt@r2".into(),
        variant: "v".into(),
        realization: "real".into(),
        check_id: "chk".into(),
        fingerprint: "f".repeat(64),
    }
}

/// A monitor that has observed one probe printing `stdout` (or exiting 1).
fn monitor(stdout: Option<&str>) -> Arc<ResourceMonitor> {
    let stdout = stdout.map(str::to_owned);
    let script = move || {
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(if stdout.is_some() { 0 } else { 1 }),
            stdout: stdout.clone().unwrap_or_default().into_bytes(),
            stdout_truncated: false,
            stderr: Vec::new(),
            stderr_truncated: false,
            cleanup_confirmed: true,
        })
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(script)),
        ResourcePolicy::default(),
    ));
    monitor.refresh_blocking();
    monitor
}

fn cuda(total: u64, free: u64) -> String {
    format!(
        r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
        "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
        "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
        "total_bytes":{total},"driver_free_bytes":{free},"total_unified_bytes":null,
        "recommended_working_set_bytes":null,"current_allocated_bytes":null}}}}]}}"#
    )
}

const MPS: &str = r#"{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{
    "device_id":"mps:0","accelerator_kind":"mps","name":"Apple M3 Max",
    "driver_or_os_version":"macOS 15.7.9","memory_model":"unified_memory","memory":{
    "total_bytes":null,"driver_free_bytes":null,"total_unified_bytes":34359738368,
    "recommended_working_set_bytes":25769803776,"current_allocated_bytes":0}}]}"#;

const NONE: &str =
    r#"{"probe_version":"1.0","status":"no_supported_accelerator","error_code":null,"devices":[]}"#;

fn host(
    monitor: Arc<ResourceMonitor>,
    device_id: &str,
    required: Option<u64>,
    loaded: LoadedFacts,
    tracked: u64,
) -> ExecutionHostFacts {
    ExecutionHostFacts::with_resources(
        profile(),
        Arc::new(Lookup {
            loaded: Mutex::new(loaded),
            tracked,
        }),
        Some(DeviceRequirement {
            resources: monitor,
            device_id: device_id.to_owned(),
            required_vram_bytes: required,
        }),
    )
}

fn selection() -> InspectionScope {
    InspectionScope::Selection(InspectionSelection {
        support_ref: "s@r2".into(),
        task: TaskKey::new("t", "1.0").unwrap(),
        runtime_ref: "rt@r2".into(),
        variant: "v".into(),
        unresolved_paths: Vec::new(),
    })
}

fn binding() -> InspectionScope {
    InspectionScope::Binding {
        support_ref: "s@r2".into(),
        task: TaskKey::new("t", "1.0").unwrap(),
        unresolved_paths: Vec::new(),
    }
}

fn codes(reasons: &[ObservationReason]) -> Vec<&str> {
    reasons.iter().map(|reason| reason.code.as_str()).collect()
}

#[test]
fn a_missing_accelerator_blocks_without_touching_readiness() {
    let host = host(
        monitor(Some(NONE)),
        "cuda:0",
        None,
        LoadedFacts::NotLoaded,
        0,
    );
    let facts = host.facts(&selection());
    assert_eq!(
        (facts.readiness_status.as_str(), facts.freshness.as_str()),
        ("passed", "current")
    );
    assert_eq!(codes(&facts.blockers), ["device_unavailable"]);
    assert!(facts.unknowns.is_empty());
    assert_eq!(facts.eligibility_status(), "blocked");

    let facts = host.facts(&binding());
    assert_eq!(codes(&facts.blockers), ["device_unavailable"]);
    assert!(
        facts.unknowns.is_empty(),
        "stale Phase 2 hardware_unknown remains"
    );
    assert_eq!(facts.eligibility_status(), "blocked");
}

#[test]
fn low_effective_free_memory_blocks_with_insufficient_memory() {
    let host = host(
        monitor(Some(&cuda(4 * GIB, 128 * 1024 * 1024))),
        "cuda:0",
        Some(GIB),
        LoadedFacts::NotLoaded,
        0,
    );
    for scope in [selection(), binding()] {
        let facts = host.facts(&scope);
        assert_eq!(codes(&facts.blockers), ["insufficient_memory"]);
        assert!(facts.unknowns.is_empty());
        assert_eq!(facts.eligibility_status(), "blocked");
    }
    assert_eq!(host.facts(&selection()).readiness_status, "passed");
}

#[test]
fn tracked_allocations_count_against_the_required_memory() {
    let enough = cuda(16 * GIB, 12 * GIB);
    let free = host(
        monitor(Some(&enough)),
        "cuda:0",
        Some(4 * GIB),
        LoadedFacts::NotLoaded,
        0,
    );
    let facts = free.facts(&selection());
    assert!(facts.blockers.is_empty() && facts.unknowns.is_empty());
    assert_eq!(facts.eligibility_status(), "eligible");

    // min(12 GiB, 16 GiB - 14 GiB) = 2 GiB < 4 GiB.
    let held = host(
        monitor(Some(&enough)),
        "cuda:0",
        Some(4 * GIB),
        LoadedFacts::NotLoaded,
        14 * GIB,
    );
    assert_eq!(
        codes(&held.facts(&selection()).blockers),
        ["insufficient_memory"]
    );
}

#[test]
fn unobserved_hardware_or_fit_is_unknown_not_eligible() {
    let failed = host(
        monitor(None),
        "cuda:0",
        Some(GIB),
        LoadedFacts::NotLoaded,
        0,
    );
    let unified = host(
        monitor(Some(MPS)),
        "mps:0",
        Some(GIB),
        LoadedFacts::NotLoaded,
        0,
    );
    let undeclared = host(
        monitor(Some(&cuda(16 * GIB, 12 * GIB))),
        "cuda:0",
        None,
        LoadedFacts::NotLoaded,
        0,
    );
    for host in [failed, unified, undeclared] {
        for scope in [selection(), binding()] {
            let facts = host.facts(&scope);
            assert!(facts.blockers.is_empty());
            assert_eq!(codes(&facts.unknowns), ["hardware_unknown"]);
            assert_eq!(facts.eligibility_status(), "unknown");
        }
        assert_eq!(host.facts(&selection()).readiness_status, "passed");
    }
}

#[test]
fn an_unhealthy_device_blocks_dispatch() {
    let monitor = monitor(Some(&cuda(16 * GIB, 12 * GIB)));
    monitor.mark_unhealthy("cuda:0", "out_of_memory");
    let host = host(monitor, "cuda:0", Some(GIB), LoadedFacts::NotLoaded, 0);
    for scope in [selection(), binding()] {
        assert_eq!(codes(&host.facts(&scope).blockers), ["device_unhealthy"]);
    }
}

#[test]
fn unconfirmed_cleanup_keeps_its_allocation_and_blocks() {
    let host = host(
        monitor(Some(&cuda(16 * GIB, 12 * GIB))),
        "cuda:0",
        Some(GIB),
        LoadedFacts::Unconfirmed {
            since_ms: 7,
            allocation_ids: vec!["cuda:0".into()],
        },
        0,
    );
    let facts = host.facts(&selection());
    assert_eq!(facts.loaded_status, "unknown");
    assert_eq!(facts.allocation_ids, vec!["cuda:0".to_owned()]);
    assert_eq!(codes(&facts.blockers), ["cleanup_unconfirmed"]);
    assert_eq!(facts.eligibility_status(), "blocked");
    // `?loaded=true` matches only `loaded.status == "loaded"`.
    assert_ne!(facts.loaded_status, "loaded");
}

#[test]
fn a_host_without_a_device_requirement_keeps_cpu_facts() {
    let host = ExecutionHostFacts::new(
        profile(),
        Arc::new(Lookup {
            loaded: Mutex::new(LoadedFacts::NotLoaded),
            tracked: 0,
        }),
    );
    let facts = host.facts(&selection());
    assert!(facts.blockers.is_empty() && facts.unknowns.is_empty());
    assert_eq!(facts.eligibility_status(), "eligible");
    assert!(host.facts(&binding()).unknowns.is_empty());
}
