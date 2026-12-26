use super::*;
use crate::domain::preparation::{ReadinessScope, ReadinessScopeV2};
use dissect3d_api::ContentDigest;

const DRIVER: &str = "621.14";

fn digest(value: &str) -> ContentDigest {
    ContentDigest::parse(value.repeat(64)).unwrap()
}

fn verified_scope() -> ReadinessScopeV2 {
    ReadinessScopeV2 {
        scope_version: 2,
        os: "windows".into(),
        os_build: "19045.6466".into(),
        arch: "x86_64".into(),
        active_kit_version: ACTIVE_CONFORMANCE_KIT_VERSION.into(),
        accelerator_kind: AcceleratorKind::Cuda,
        selected_ordinal: "cuda:0".into(),
        driver_scope: Some(DRIVER.into()),
        keyed_physical_device_hmac: digest("a"),
    }
}

fn record(scope: StoredReadinessScope) -> ReadinessRecord {
    ReadinessRecord {
        check_id: "check".into(),
        configuration_id: "configuration".into(),
        realization_id: "realization".into(),
        fingerprint: digest("f"),
        scope: Some(scope),
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: Vec::new(),
        invalidation_reasons: Vec::new(),
    }
}

fn host(accelerator: HostAccelerator) -> HostFacts {
    HostFacts {
        hardware_class: None,
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator,
    }
}

fn profile() -> ProfileFacts {
    ProfileFacts {
        target: Some(gate::ProfileTarget {
            accelerator: gate::TargetAccelerator::NvidiaCuda,
            os: HostOs::Windows,
            arch: HostArch::X86_64,
            min_driver_version: Some(DRIVER.into()),
        }),
        mps_assessment_permits: false,
        known_incompatibility: false,
        declaration_valid: true,
        access: gate::AccessPrerequisite::None,
        tested_support: true,
    }
}

#[test]
fn discovery_keeps_recorded_verification_during_absence_or_probe_failure() {
    let evidence = record(StoredReadinessScope::V2(verified_scope()));
    let profile = profile();
    for accelerator in [HostAccelerator::CpuOnly, HostAccelerator::Unknown] {
        let host = host(accelerator);
        assert!(readiness_scope_invalidations(&evidence, host.clone(), &profile, None).is_empty());
        assert!(compatibility(host, &profile).is_err());
    }
}

#[test]
fn discovery_detects_replacement_driver_and_host_changes() {
    use ReadinessInvalidationReason::HostEnvironmentChanged;
    let scope = verified_scope();
    let evidence = record(StoredReadinessScope::V2(scope.clone()));
    let profile = profile();
    let current = host(HostAccelerator::NvidiaCuda {
        driver_version: Some(DRIVER.into()),
    });
    for changed in [
        ReadinessScopeV2 {
            keyed_physical_device_hmac: digest("b"),
            ..scope.clone()
        },
        ReadinessScopeV2 {
            driver_scope: Some("622.0".into()),
            ..scope.clone()
        },
        ReadinessScopeV2 {
            selected_ordinal: "cuda:1".into(),
            ..scope
        },
    ] {
        assert_eq!(
            readiness_scope_invalidations(
                &evidence,
                current.clone(),
                &profile,
                Some(&StoredReadinessScope::V2(changed))
            ),
            [HostEnvironmentChanged]
        );
    }

    // The probe reports a device but its physical scope could not be constructed.
    assert_eq!(
        readiness_scope_invalidations(&evidence, current, &profile, None),
        [HostEnvironmentChanged]
    );
    let changed_host = HostFacts {
        os: HostOs::Linux,
        ..host(HostAccelerator::CpuOnly)
    };
    assert_eq!(
        readiness_scope_invalidations(&evidence, changed_host, &profile, None),
        [HostEnvironmentChanged]
    );
}

#[test]
fn absence_does_not_mask_incompatible_profile_kit_or_legacy_scope() {
    use ReadinessInvalidationReason::{ConformanceKitVersionChanged, HostEnvironmentChanged};
    let absent = host(HostAccelerator::CpuOnly);
    let profile = profile();
    let old_kit = record(StoredReadinessScope::V2(ReadinessScopeV2 {
        active_kit_version: "0.0".into(),
        ..verified_scope()
    }));
    assert_eq!(
        readiness_scope_invalidations(&old_kit, absent.clone(), &profile, None),
        [ConformanceKitVersionChanged]
    );

    let legacy = record(StoredReadinessScope::V1(ReadinessScope::default()));
    assert_eq!(
        readiness_scope_invalidations(&legacy, absent.clone(), &profile, None),
        [HostEnvironmentChanged]
    );

    let incompatible = ProfileFacts {
        known_incompatibility: true,
        ..profile
    };
    let evidence = record(StoredReadinessScope::V2(verified_scope()));
    assert_eq!(
        readiness_scope_invalidations(&evidence, absent, &incompatible, None),
        [HostEnvironmentChanged]
    );
}
