use super::*;
use dissect3d_api::ResourceManagementLimits;

#[test]
fn unload_requires_the_supported_operation_and_compatible_resource_contract() {
    let operations = [RESOURCE_MANAGEMENT_GRANT.to_owned()];
    let mut capability = ResourceManagementCapability {
        contract_version: "rm-future".into(),
        operations: operations.to_vec(),
        limits: ResourceManagementLimits {
            probe_timeout_ms: 15_000,
            reclamation_timeout_ms: 5_000,
            max_active_gpu_attempts_per_device: 1,
        },
    };
    assert!(!supports_unload(None, &operations));
    assert!(!supports_unload(Some(&capability), &operations));
    capability.contract_version = RESOURCE_MANAGEMENT_CAPABILITY_VERSION.into();
    assert!(!supports_unload(Some(&capability), &[]));
    assert!(supports_unload(Some(&capability), &operations));
    capability.operations.clear();
    assert!(!supports_unload(Some(&capability), &operations));
}
