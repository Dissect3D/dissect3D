use crate::domain::preparation::{InstallationHmacKey, ReadinessInvalidationReason as Reason};
use crate::support::evidence::{ACTIVE_CONFORMANCE_KIT_VERSION, HardwareClass};
use dissect3d_api::ContentDigest;

use super::device_scope;

#[test]
fn s_g03_02_unusable_memory_does_not_mask_new_readiness_invalidation() {
    use crate::execution::scheduler::{QueuedBlocker, merge_dispatch_blocker};
    use std::collections::HashMap;
    let job = dissect3d_api::JobId::parse("job_0123456789abcdef0123456789abcdef").unwrap();
    let mut blockers = HashMap::from([(job.clone(), QueuedBlocker::Eligibility("not_prepared"))]);
    merge_dispatch_blocker(&mut blockers, &job, "hardware_unknown", None);
    assert!(matches!(
        blockers.get(&job),
        Some(QueuedBlocker::Eligibility("not_prepared"))
    ));
}

#[test]
fn s_g03_01_physical_scope_is_private_and_changes_with_device_and_ordinal() {
    let class = HardwareClass::NvidiaCuda {
        os: "windows".into(),
        arch: "x86_64".into(),
        os_build: "19045.6466".into(),
        driver_version: "552.0".into(),
        pci_vendor_id: "0x10de".into(),
        pci_device_id: "0x2684".into(),
        pci_subsystem_id: "0x168010de".into(),
    };
    let a = "GPU-00000000-0000-4000-8000-000000000001";
    let b = "GPU-00000000-0000-4000-8000-000000000002";
    let key = InstallationHmacKey::new([42; 32]);
    let package = ContentDigest::parse("3".repeat(64)).unwrap();
    let scope = |ordinal, physical| device_scope(&class, ordinal, physical, &key).unwrap();
    let original = scope("cuda:0", a);
    assert_eq!(original, scope("cuda:0", a));
    assert_eq!(original.active_kit_version, ACTIVE_CONFORMANCE_KIT_VERSION);
    assert!(!serde_json::to_string(&original).unwrap().contains(a));
    assert!(device_scope(&class, "cuda:0", "", &key).is_none());
    for changed in [scope("cuda:0", b), scope("cuda:1", a)] {
        assert_eq!(
            changed.invalidations_from(&original),
            [Reason::HostEnvironmentChanged]
        );
        assert_ne!(
            changed.fingerprint(&package, &key),
            original.fingerprint(&package, &key)
        );
    }
    let mut other_kit = original.clone();
    other_kit.active_kit_version = "1.2".into();
    assert_eq!(
        other_kit.invalidations_from(&original),
        [Reason::ConformanceKitVersionChanged]
    );
}
