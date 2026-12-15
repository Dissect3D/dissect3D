//! Characterize readiness scope using the live inventory projection.

use super::*;
use crate::domain::preparation::ReadinessInvalidationReason as Reason;
use crate::domain::resources::{PhysicalDeviceId, ResourcePolicy};
use crate::resources::ProbeConfig;
use dissect3d_api::{ContentDigest, DeviceHealth};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use serde_json::json;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Mutex;

const DEVICE_A: &str = "GPU-00000000-0000-4000-8000-00000000000a";
const DEVICE_B: &str = "GPU-00000000-0000-4000-8000-00000000000b";

fn probe_output(ordinal: &str, physical: Option<&str>, driver: &str, free: u64) -> ProbeOutput {
    let mut device = json!({
        "device_id": ordinal,
        "accelerator_kind": "cuda",
        "name": "Controlled NVIDIA accelerator",
        "driver_or_os_version": driver,
        "memory_model": "discrete_vram",
        "memory": {
            "total_bytes": 1024, "driver_free_bytes": free, "total_unified_bytes": null,
            "recommended_working_set_bytes": null, "current_allocated_bytes": null
        }
    });
    if let Some(physical) = physical {
        device["physical_device_id"] = json!(physical);
    }
    ProbeOutput {
        status: ProbeExitStatus::Exited(0),
        stdout: serde_json::to_vec(&json!({
            "probe_version": "1.0", "status": "ok", "error_code": null, "devices": [device]
        }))
        .unwrap(),
        stdout_truncated: false,
        stderr: Vec::new(),
        stderr_truncated: false,
        cleanup_confirmed: true,
    }
}

#[test]
fn live_scope_characterizes_cuda_replacement_at_the_same_ordinal() {
    let reports = Mutex::new(VecDeque::from([
        probe_output("cuda:0", Some(DEVICE_A), "552.0", 800),
        probe_output("cuda:0", Some(DEVICE_A), "552.0", 800),
        probe_output("cuda:0", Some(DEVICE_A), "552.0", 500),
        probe_output("cuda:0", Some(DEVICE_B), "552.0", 500),
        probe_output("cuda:0", None, "552.0", 500),
        probe_output("cuda:1", Some(DEVICE_B), "552.0", 500),
        probe_output("cuda:0", Some(DEVICE_B), "553.0", 500),
    ]));
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            Ok(reports.lock().unwrap().pop_front().unwrap())
        })),
        ResourcePolicy::default(),
    ));
    let source = HostSource::Live(Arc::clone(&monitor));
    let a = PhysicalDeviceId::parse(DEVICE_A).unwrap();
    let b = PhysicalDeviceId::parse(DEVICE_B).unwrap();
    let observed = || {
        let inventory = monitor.refresh_blocking();
        assert_eq!(inventory.probe_status, ProbeStatus::Ok);
        assert_eq!(inventory.devices.len(), 1);
        (inventory, source.snapshot().1)
    };
    let (_, original) = observed();
    let package = ContentDigest::parse("1".repeat(64)).unwrap();
    let fingerprint = original.fingerprint(&package).unwrap();
    assert_eq!(monitor.ordinal_of(&a).as_deref(), Some("cuda:0"));
    assert_eq!(monitor.ordinal_of(&b), None);
    assert_eq!(original.accelerator_identity.as_deref(), Some("cuda:0"));
    assert_eq!(original.driver_version.as_deref(), Some("552.0"));
    assert_eq!(original.host_os_build, None);
    assert_eq!(original.conformance_kit_version, None);

    let check_unchanged = |scope: ReadinessScope| {
        assert_eq!(scope, original);
        assert!(scope.invalidations_from(&original).is_empty());
        assert_eq!(scope.fingerprint(&package).unwrap(), fingerprint);
    };
    check_unchanged(observed().1);
    let (inventory, telemetry) = observed();
    assert_eq!(inventory.devices[0].memory.driver_free_bytes, Some(500));
    check_unchanged(telemetry);
    monitor.mark_unhealthy("cuda:0", "controlled_fault");
    assert_eq!(
        monitor.snapshot(&HashMap::new()).devices[0].health,
        DeviceHealth::Unhealthy
    );
    check_unchanged(source.snapshot().1);

    let (_, replacement) = observed();
    assert_eq!(monitor.ordinal_of(&a), None);
    assert_eq!(monitor.ordinal_of(&b).as_deref(), Some("cuda:0"));
    check_unchanged(replacement);

    let (_, missing_physical_identity) = observed();
    assert_eq!(monitor.ordinal_of(&b), None);
    check_unchanged(missing_physical_identity);

    let (_, new_ordinal) = observed();
    assert_eq!(monitor.ordinal_of(&b).as_deref(), Some("cuda:1"));
    assert_eq!(
        new_ordinal.invalidations_from(&original),
        [Reason::HostEnvironmentChanged]
    );
    assert_ne!(new_ordinal.fingerprint(&package).unwrap(), fingerprint);

    let (_, new_driver) = observed();
    assert_eq!(monitor.ordinal_of(&b).as_deref(), Some("cuda:0"));
    assert_eq!(new_driver.driver_version.as_deref(), Some("553.0"));
    assert_eq!(
        new_driver.invalidations_from(&original),
        [Reason::HostEnvironmentChanged]
    );
    assert_ne!(new_driver.fingerprint(&package).unwrap(), fingerprint);
}

#[test]
fn populated_readiness_scope_distinguishes_os_kit_and_package_changes() {
    let original = ReadinessScope {
        host_os_build: Some("controlled-os-a".into()),
        accelerator_identity: Some("controlled-device-a".into()),
        driver_version: Some("552.0".into()),
        conformance_kit_version: Some("1.2".into()),
        ..ReadinessScope::default()
    };
    let package = ContentDigest::parse("1".repeat(64)).unwrap();
    let fingerprint = original.fingerprint(&package).unwrap();
    let new_os = ReadinessScope {
        host_os_build: Some("controlled-os-b".into()),
        ..original.clone()
    };
    let new_kit = ReadinessScope {
        conformance_kit_version: Some("1.3".into()),
        ..original.clone()
    };
    assert_eq!(
        new_os.invalidations_from(&original),
        [Reason::HostEnvironmentChanged]
    );
    assert_eq!(
        new_kit.invalidations_from(&original),
        [Reason::ConformanceKitVersionChanged]
    );
    assert_ne!(new_os.fingerprint(&package).unwrap(), fingerprint);
    assert_ne!(new_kit.fingerprint(&package).unwrap(), fingerprint);
    let new_package = ContentDigest::parse("2".repeat(64)).unwrap();
    assert_ne!(original.fingerprint(&new_package).unwrap(), fingerprint);
}
