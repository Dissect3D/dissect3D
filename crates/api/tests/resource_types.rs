//! FEAT-07a T-02: resource inventory and `models.unload` wire records.

use dissect3d_api::{
    AcceleratorKind, DeviceHealth, DeviceInventoryEntry, DeviceMemoryInventory, EngineInfo,
    MaintenanceOperationReceipt, MaintenanceOperationTarget, MemoryModel, ModelsUnloadRequest,
    OperationId, OperationState, ProbeProvenance, ProbeReport, ProbeStatus,
    RESOURCE_MANAGEMENT_CONTRACT, RESOURCE_MANAGEMENT_GRANT, ResourceInventory,
    ResourceManagementAuthorizationReceipt, TimestampMs, decode_json,
};
use serde_json::json;

fn cuda_report() -> serde_json::Value {
    json!({
        "probe_version": "1.0",
        "status": "ok",
        "error_code": null,
        "devices": [{
            "device_id": "cuda:0",
            "accelerator_kind": "cuda",
            "name": "NVIDIA GeForce RTX 4090",
            "driver_or_os_version": "566.14",
            "memory_model": "discrete_vram",
            "memory": {
                "total_bytes": 25757220864u64,
                "driver_free_bytes": 20000000000u64,
                "total_unified_bytes": null,
                "recommended_working_set_bytes": null,
                "current_allocated_bytes": null
            }
        }]
    })
}

fn decode_report(value: &serde_json::Value) -> Result<ProbeReport, ()> {
    decode_json::<ProbeReport>(value.to_string().as_bytes()).map_err(|_| ())
}

#[test]
fn a_cuda_probe_report_decodes_and_validates() {
    let report = decode_report(&cuda_report()).unwrap();
    assert_eq!(report.status, ProbeStatus::Ok);
    let device = &report.devices[0];
    assert_eq!(device.accelerator_kind, AcceleratorKind::Cuda);
    assert_eq!(device.memory_model, MemoryModel::DiscreteVram);
    assert_eq!(device.memory.driver_free_bytes, Some(20_000_000_000));
    assert!(report.validate().is_ok());
}

#[test]
fn an_mps_report_and_an_empty_report_validate() {
    let mps = json!({
        "probe_version": "1.0", "status": "ok", "error_code": null,
        "devices": [{
            "device_id": "mps:0", "accelerator_kind": "mps", "name": "Apple M3 Max",
            "driver_or_os_version": "macOS 15.7.9 (24G830)", "memory_model": "unified_memory",
            "memory": {"total_bytes": null, "driver_free_bytes": null,
                "total_unified_bytes": 34359738368u64, "recommended_working_set_bytes": 25769803776u64,
                "current_allocated_bytes": 1073741824u64}
        }]
    });
    assert!(decode_report(&mps).unwrap().validate().is_ok());
    let none = json!({"probe_version": "1.0", "status": "no_supported_accelerator",
        "error_code": null, "devices": []});
    assert!(decode_report(&none).unwrap().validate().is_ok());
}

#[test]
fn probe_reports_reject_duplicates_unknown_fields_wrong_versions_and_bad_numbers() {
    let duplicate = br#"{"probe_version":"1.0","status":"ok","status":"ok","devices":[]}"#;
    assert!(decode_json::<ProbeReport>(duplicate).is_err());
    let mut unknown = cuda_report();
    unknown["pad"] = json!("x");
    assert!(decode_report(&unknown).is_err());
    let mut nested_unknown = cuda_report();
    nested_unknown["devices"][0]["memory"]["vram_floor"] = json!(1);
    assert!(decode_report(&nested_unknown).is_err());
    let mut version = cuda_report();
    version["probe_version"] = json!("2.0");
    assert!(decode_report(&version).is_err());
    let non_finite = br#"{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{"device_id":"cuda:0","accelerator_kind":"cuda","name":"n","driver_or_os_version":"v","memory_model":"discrete_vram","memory":{"total_bytes":1e999,"driver_free_bytes":1,"total_unified_bytes":null,"recommended_working_set_bytes":null,"current_allocated_bytes":null}}]}"#;
    assert!(decode_json::<ProbeReport>(non_finite).is_err());
    let mut negative = cuda_report();
    negative["devices"][0]["memory"]["driver_free_bytes"] = json!(-1);
    assert!(decode_report(&negative).is_err());
    let mut kind = cuda_report();
    kind["devices"][0]["accelerator_kind"] = json!("rocm");
    assert!(decode_report(&kind).is_err());
}

#[test]
fn probe_report_validation_rejects_inconsistent_devices() {
    let reject = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value = cuda_report();
        edit(&mut value);
        decode_report(&value).unwrap().validate().is_err()
    };
    assert!(reject(&|v| v["devices"][0]["device_id"] = json!("mps:0")));
    assert!(reject(&|v| v["devices"][0]["device_id"] = json!("cuda:x")));
    assert!(reject(
        &|v| v["devices"][0]["memory_model"] = json!("unified_memory")
    ));
    assert!(reject(
        &|v| v["devices"][0]["memory"]["total_unified_bytes"] = json!(1)
    ));
    assert!(reject(&|v| v["status"] = json!("no_supported_accelerator")));
    assert!(reject(&|v| v["status"] = json!("probe_failed")));
    assert!(reject(&|v| v["error_code"] = json!("driver_failed")));
    assert!(reject(&|v| v["devices"][0]["name"] = json!("x".repeat(257))));
    assert!(reject(&|v| v["devices"][0]["name"] = json!("bad\nname")));
    assert!(reject(&|v| {
        let device = v["devices"][0].clone();
        v["devices"].as_array_mut().unwrap().push(device);
    }));
}

#[test]
fn models_unload_requests_accept_only_closed_targets_and_empty_options() {
    let request = |target: serde_json::Value, options: serde_json::Value| {
        let body = json!({"api_version": "1.0", "kind": "models.unload", "target": target,
            "options": options, "required_features": []});
        decode_json::<ModelsUnloadRequest>(body.to_string().as_bytes())
    };
    let model = request(
        json!({"kind": "model", "selector": "test.mesh-copy@fixture-r2"}),
        json!({}),
    )
    .unwrap();
    assert_eq!(
        model.target,
        MaintenanceOperationTarget::Model {
            selector: "test.mesh-copy@fixture-r2".into()
        }
    );
    let all = request(json!({"kind": "all_loaded"}), json!({})).unwrap();
    assert_eq!(all.target, MaintenanceOperationTarget::AllLoaded {});
    assert!(request(json!({"kind": "all_loaded"}), json!({"force": true})).is_err());
    assert!(
        request(
            json!({"kind": "model", "selector": "x", "extra": 1}),
            json!({})
        )
        .is_err()
    );
    assert!(request(json!({"kind": "all_loaded", "selector": "x"}), json!({})).is_err());
    assert!(request(json!({"kind": "engine", "instance_id": "x"}), json!({})).is_err());
    assert!(request(json!({"kind": "model"}), json!({})).is_err());
}

#[test]
fn unload_receipts_serialize_the_closed_target_shape() {
    let receipt = MaintenanceOperationReceipt {
        api_version: "1.0".into(),
        accepted: true,
        operation_id: OperationId::parse("op_0123456789abcdef0123456789abcdef").unwrap(),
        target: MaintenanceOperationTarget::AllLoaded {},
        state: OperationState::Succeeded,
        replayed: false,
    };
    let value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(value["target"], json!({"kind": "all_loaded"}));
    assert_eq!(value["state"], json!("succeeded"));
}

#[test]
fn inventory_serializes_unknown_values_as_explicit_nulls() {
    let inventory = ResourceInventory {
        probe_status: ProbeStatus::Ok,
        probe_error_code: None,
        observed_at_ms: TimestampMs::new(1_733_070_000_123).unwrap(),
        provenance: ProbeProvenance::NativeProbe,
        devices: vec![DeviceInventoryEntry {
            device_id: "mps:0".into(),
            accelerator_kind: AcceleratorKind::Mps,
            name: "Apple M3 Max".into(),
            driver_or_os_version: "15.7".into(),
            memory_model: MemoryModel::UnifiedMemory,
            health: DeviceHealth::Healthy,
            unhealthy_reason: None,
            observed_at_ms: TimestampMs::new(1_733_070_000_123).unwrap(),
            memory: DeviceMemoryInventory {
                total_bytes: None,
                driver_free_bytes: None,
                tracked_allocated_bytes: 0,
                effective_free_bytes: None,
                total_unified_bytes: Some(34_359_738_368),
                recommended_working_set_bytes: Some(25_769_803_776),
                current_allocated_bytes: Some(1_073_741_824),
            },
        }],
    };
    let value = serde_json::to_value(&inventory).unwrap();
    assert_eq!(value["probe_error_code"], json!(null));
    assert_eq!(value["provenance"], json!("native_probe"));
    let device = &value["devices"][0];
    assert_eq!(device["unhealthy_reason"], json!(null));
    assert_eq!(device["memory"]["total_bytes"], json!(null));
    assert_eq!(device["memory"]["effective_free_bytes"], json!(null));
    assert_eq!(device["memory"]["tracked_allocated_bytes"], json!(0));
    assert_eq!(device["memory_model"], json!("unified_memory"));
}

#[test]
fn engine_info_resource_blocks_are_optional_and_round_trip() {
    let legacy = json!({
        "api_version": "1.0", "engine_version": "0.1.0",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready", "supported_operations": [], "granted_operations": [],
        "required_features": [], "limits": {},
        "platform": {"os": "windows", "architecture": "x86_64"}
    });
    let info: EngineInfo = serde_json::from_value(legacy.clone()).unwrap();
    assert!(info.resources.is_none() && info.resource_management.is_none());
    let encoded = serde_json::to_value(&info).unwrap();
    assert!(encoded.get("resources").is_none() && encoded.get("resource_management").is_none());

    let mut current = legacy;
    current["resources"] = json!({"probe_status": "no_supported_accelerator",
        "probe_error_code": null, "observed_at_ms": 1, "provenance": "test_support_fixture",
        "devices": []});
    current["resource_management"] = json!({"contract_version": "rm-0.1",
        "operations": ["models.unload"], "limits": {"probe_timeout_ms": 15000,
        "reclamation_timeout_ms": 5000, "max_active_gpu_attempts_per_device": 1}});
    let info: EngineInfo = serde_json::from_value(current).unwrap();
    let capability = info.resource_management.unwrap();
    assert_eq!(capability.contract_version, "rm-0.1");
    assert_eq!(capability.limits.max_active_gpu_attempts_per_device, 1);
    assert_eq!(
        info.resources.unwrap().provenance,
        ProbeProvenance::TestSupportFixture
    );
}

#[test]
fn resource_authorization_receipts_validate_the_exact_grant() {
    let receipt = ResourceManagementAuthorizationReceipt {
        bootstrap_version: "1.0".into(),
        contract_version: RESOURCE_MANAGEMENT_CONTRACT.into(),
        installation_id: dissect3d_api::InstallationId::parse(
            "ins_0123456789abcdef0123456789abcdef",
        )
        .unwrap(),
        client_id: dissect3d_api::ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap(),
        authorization_id: "aut_0123456789abcdef0123456789abcdef".into(),
        grant_policy: RESOURCE_MANAGEMENT_CONTRACT.into(),
        granted_operations: vec![RESOURCE_MANAGEMENT_GRANT.into()],
        replayed: false,
    };
    assert!(receipt.validate().is_ok());
    let mut wider = receipt.clone();
    wider.granted_operations.push("engine.shutdown".into());
    assert!(wider.validate().is_err());
    let mut bad_id = receipt.clone();
    bad_id.authorization_id = "aut_short".into();
    assert!(bad_id.validate().is_err());
    let mut policy = receipt;
    policy.grant_policy = "execution-v1".into();
    assert!(policy.validate().is_err());
}

#[test]
fn a_private_physical_identity_is_optional_cuda_only_and_omitted_when_absent() {
    let legacy = decode_report(&cuda_report()).unwrap();
    assert_eq!(legacy.devices[0].physical_device_id, None);
    let text = serde_json::to_string(&legacy).unwrap();
    assert!(!text.contains("physical_device_id"), "{text}");

    let mut value = cuda_report();
    value["devices"][0]["physical_device_id"] = json!("GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e");
    let report = decode_report(&value).unwrap();
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(
        report.devices[0].physical_device_id.as_deref(),
        Some("GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e")
    );

    for bad in [json!(""), json!("GPU 1"), json!("G".repeat(65))] {
        let mut value = cuda_report();
        value["devices"][0]["physical_device_id"] = bad;
        assert!(decode_report(&value).unwrap().validate().is_err());
    }
    let mut mps = cuda_report();
    mps["devices"][0] = json!({
        "device_id": "mps:0", "accelerator_kind": "mps", "name": "Apple M3 Max",
        "driver_or_os_version": "macOS 15.7.9", "memory_model": "unified_memory",
        "memory": {"total_bytes": null, "driver_free_bytes": null,
            "total_unified_bytes": 1u64, "recommended_working_set_bytes": 1u64,
            "current_allocated_bytes": 0u64},
        "physical_device_id": "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e"
    });
    assert!(decode_report(&mps).unwrap().validate().is_err());
}
