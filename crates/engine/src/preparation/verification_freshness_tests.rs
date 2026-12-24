use super::*;

#[test]
fn integrity_and_scope_failures_invalidate_readiness() {
    for failure in [
        VerifyFailure::asset(ErrorCode::IntegrityCheckFailed),
        VerifyFailure::runtime(ErrorCode::IntegrityCheckFailed),
        VerifyFailure::host(gate::GateError::IncompatibleProfile),
        VerifyFailure::scope_changed(ReadinessInvalidationReason::ConformanceKitVersionChanged),
    ] {
        assert_eq!(failure.freshness(), ReadinessFreshness::Invalidated);
    }
}

#[test]
fn missing_prerequisite_is_a_fresh_finding_without_invalidation() {
    let failure = VerifyFailure::host(gate::GateError::AcquisitionPrerequisiteMissing);
    assert_eq!(failure.freshness(), ReadinessFreshness::Fresh);
}
