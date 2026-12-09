use super::*;

fn windows_cuda(offline: OfflineIsolationStatus) -> HostFacts {
    HostFacts {
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some("552.12".to_owned()),
        },
        offline_isolation: offline,
    }
}

fn mac_mps(offline: OfflineIsolationStatus) -> HostFacts {
    HostFacts {
        os: HostOs::Macos,
        arch: HostArch::Aarch64,
        accelerator: HostAccelerator::AppleMps,
        offline_isolation: offline,
    }
}

fn cuda_profile() -> ProfileFacts {
    ProfileFacts {
        target: Some(ProfileTarget {
            accelerator: TargetAccelerator::NvidiaCuda,
            os: HostOs::Windows,
            arch: HostArch::X86_64,
            min_driver_version: Some("550.0".to_owned()),
        }),
        mps_assessment_permits: false,
        known_incompatibility: false,
        declaration_valid: true,
        access: AccessPrerequisite::None,
        tested_support: false,
    }
}

fn mps_profile(assessed: bool) -> ProfileFacts {
    ProfileFacts {
        target: Some(ProfileTarget {
            accelerator: TargetAccelerator::AppleMps,
            os: HostOs::Macos,
            arch: HostArch::Aarch64,
            min_driver_version: None,
        }),
        mps_assessment_permits: assessed,
        ..cuda_profile()
    }
}

fn request<'a>(profile: &'a ProfileFacts) -> GateRequest<'a> {
    GateRequest {
        profile,
        needs_acquisition: true,
        acquisition_provider: None,
        holds_qualify_grant: true,
        evaluation_consent: true,
    }
}

fn evaluate(host: HostFacts, request: &GateRequest<'_>) -> Result<GateDecision, GateError> {
    evaluate_admission(&AdmissionContext { host }, request)
}

#[test]
fn tier_one_rejects_out_of_scope_hosts_even_with_evaluation_consent() {
    let profile = cuda_profile();
    let request = request(&profile);
    let ready = OfflineIsolationStatus::Ready;
    let out_of_scope = [
        HostFacts {
            os: HostOs::Linux,
            ..windows_cuda(ready)
        },
        HostFacts {
            accelerator: HostAccelerator::CpuOnly,
            ..windows_cuda(ready)
        },
        HostFacts {
            os: HostOs::Macos,
            arch: HostArch::X86_64,
            accelerator: HostAccelerator::CpuOnly,
            offline_isolation: ready,
        },
        HostFacts {
            os: HostOs::Macos,
            arch: HostArch::X86_64,
            accelerator: HostAccelerator::AppleMps,
            offline_isolation: ready,
        },
    ];
    for host in out_of_scope {
        assert_eq!(
            evaluate(host, &request),
            Err(GateError::IncompatibleProfile)
        );
    }
    // A profile without a declared accelerator target is CPU-only.
    let cpu = ProfileFacts {
        target: None,
        tested_support: true,
        ..cuda_profile()
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &self::request(&cpu)),
        Err(GateError::IncompatibleProfile)
    );
}

#[test]
fn tier_two_rejects_known_incompatibility_and_unassessed_mps() {
    let ready = OfflineIsolationStatus::Ready;
    let unassessed = mps_profile(false);
    assert_eq!(
        evaluate(mac_mps(ready), &request(&unassessed)),
        Err(GateError::IncompatibleProfile)
    );
    let assessed = mps_profile(true);
    assert_eq!(
        evaluate(mac_mps(ready), &request(&assessed)),
        Ok(GateDecision::Qualification)
    );
    // A CUDA profile on an Apple host, and the reverse, are incompatible.
    assert_eq!(
        evaluate(mac_mps(ready), &request(&cuda_profile())),
        Err(GateError::IncompatibleProfile)
    );
    assert_eq!(
        evaluate(windows_cuda(ready), &request(&assessed)),
        Err(GateError::IncompatibleProfile)
    );
    let known = ProfileFacts {
        known_incompatibility: true,
        tested_support: true,
        ..cuda_profile()
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &request(&known)),
        Err(GateError::IncompatibleProfile)
    );
    // An old or unknown driver fails closed.
    for driver in [Some("549.99".to_owned()), None] {
        let host = HostFacts {
            accelerator: HostAccelerator::NvidiaCuda {
                driver_version: driver,
            },
            ..windows_cuda(ready)
        };
        assert_eq!(
            evaluate(host, &request(&cuda_profile())),
            Err(GateError::IncompatibleProfile)
        );
    }
}

#[test]
fn tier_three_requires_the_declared_provider_credential_and_a_valid_declaration() {
    let ready = OfflineIsolationStatus::Ready;
    let gated = ProfileFacts {
        access: AccessPrerequisite::TokenRequired {
            provider_id: "huggingface".to_owned(),
        },
        tested_support: true,
        ..cuda_profile()
    };
    let mut missing = request(&gated);
    assert_eq!(
        evaluate(windows_cuda(ready), &missing),
        Err(GateError::AcquisitionPrerequisiteMissing)
    );
    missing.acquisition_provider = Some("other-provider");
    assert_eq!(
        evaluate(windows_cuda(ready), &missing),
        Err(GateError::AcquisitionPrerequisiteMissing)
    );
    missing.acquisition_provider = Some("huggingface");
    assert_eq!(
        evaluate(windows_cuda(ready), &missing),
        Ok(GateDecision::TestedSupport)
    );
    // Verification never acquires, so it needs no credential.
    let verify = GateRequest {
        needs_acquisition: false,
        acquisition_provider: None,
        ..request(&gated)
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &verify),
        Ok(GateDecision::TestedSupport)
    );
    let invalid = ProfileFacts {
        declaration_valid: false,
        tested_support: true,
        ..cuda_profile()
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &request(&invalid)),
        Err(GateError::InvalidDeclaration)
    );
    // Tier one still wins over a missing credential.
    let host = HostFacts {
        os: HostOs::Linux,
        ..windows_cuda(ready)
    };
    assert_eq!(
        evaluate(host, &request(&gated)),
        Err(GateError::IncompatibleProfile)
    );
}

#[test]
fn tier_four_qualification_matrix_never_confers_tested_support() {
    let profile = cuda_profile();
    let ready = OfflineIsolationStatus::Ready;
    let no_grant = GateRequest {
        holds_qualify_grant: false,
        ..request(&profile)
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &no_grant),
        Err(GateError::Forbidden)
    );
    let no_consent = GateRequest {
        evaluation_consent: false,
        ..request(&profile)
    };
    assert_eq!(
        evaluate(windows_cuda(ready), &no_consent),
        Err(GateError::EvaluationConsentRequired)
    );
    for offline in [
        OfflineIsolationStatus::SetupRequired,
        OfflineIsolationStatus::Unsupported,
    ] {
        assert_eq!(
            evaluate(windows_cuda(offline), &request(&profile)),
            Err(GateError::OfflineIsolationUnavailable)
        );
    }
    assert_eq!(
        evaluate(windows_cuda(ready), &request(&profile)),
        Ok(GateDecision::Qualification)
    );
    assert!(!profile.tested_support);
    // Tested support needs neither the grant nor consent.
    let tested = ProfileFacts {
        tested_support: true,
        ..cuda_profile()
    };
    let ordinary = GateRequest {
        holds_qualify_grant: false,
        evaluation_consent: false,
        ..request(&tested)
    };
    assert_eq!(
        evaluate(
            windows_cuda(OfflineIsolationStatus::SetupRequired),
            &ordinary
        ),
        Ok(GateDecision::TestedSupport)
    );
}

#[test]
fn errors_map_to_their_contract_codes() {
    let cases = [
        (
            GateError::IncompatibleProfile,
            ErrorCode::IncompatibleProfile,
        ),
        (
            GateError::AcquisitionPrerequisiteMissing,
            ErrorCode::AcquisitionPrerequisiteMissing,
        ),
        (GateError::InvalidDeclaration, ErrorCode::InvalidInput),
        (GateError::Forbidden, ErrorCode::Forbidden),
        (
            GateError::EvaluationConsentRequired,
            ErrorCode::EvaluationConsentRequired,
        ),
        (
            GateError::OfflineIsolationUnavailable,
            ErrorCode::OfflineIsolationUnavailable,
        ),
    ];
    // The HTTP status of each tier is pinned in `http::jobs` tests.
    for (error, code) in cases {
        assert_eq!(error.code(), code);
    }
}

#[test]
fn driver_versions_compare_numerically() {
    assert!(driver_at_least("552.12", "550.0"));
    assert!(driver_at_least("550", "550.0"));
    assert!(!driver_at_least("549.99", "550"));
    assert!(driver_at_least("1000.1", "999.9"));
    assert!(!driver_at_least("abc", "550"));
    assert!(!driver_at_least("552.12", "x"));
}
