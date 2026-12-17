use dissect3d_api::{EngineInfo, ProbeReport, ResourceInventory, ResourceProbeStatus, decode_json};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct LegacyInventoryReader {
    resources: Option<ResourceInventory>,
}

#[test]
fn pending_is_additive_for_older_inventory_readers() {
    let mut reply = json!({
        "api_version": "1.0",
        "engine_version": "0.1.0-dev",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "supported_operations": [],
        "granted_operations": [],
        "required_features": [],
        "limits": {},
        "platform": {"os": "windows", "architecture": "x86_64"},
    });
    let old_response = serde_json::to_vec(&reply).unwrap();
    let info = decode_json::<EngineInfo>(&old_response).unwrap();
    assert_eq!(info.resource_probe_status, None);

    reply["resource_probe_status"] = json!("pending");
    let pending_response = serde_json::to_vec(&reply).unwrap();
    let legacy = decode_json::<LegacyInventoryReader>(&pending_response).unwrap();
    assert!(legacy.resources.is_none());
    let info = decode_json::<EngineInfo>(&pending_response).unwrap();
    assert!(info.resources.is_none());
    assert_eq!(
        info.resource_probe_status,
        Some(ResourceProbeStatus::Pending)
    );
}

#[test]
fn a_probe_child_cannot_report_pending() {
    let report = br#"{"probe_version":"1.0","status":"pending","devices":[]}"#;
    assert!(decode_json::<ProbeReport>(report).is_err());
}
