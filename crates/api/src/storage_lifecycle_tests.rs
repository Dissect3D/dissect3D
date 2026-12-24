use super::*;
use crate::{EngineInfo, ErrorCode, ResultAvailability, decode_json};

#[test]
fn closed_request_decodes_valid_result_and_input_targets() -> Result<(), Box<dyn std::error::Error>>
{
    let res_req: StorageDeleteOperationRequest = decode_json(
        br#"{
            "api_version": "1.0",
            "kind": "results.delete",
            "target": {"kind": "result", "result_id": "res_0123456789abcdef0123456789abcdef"},
            "options": {},
            "required_features": []
        }"#,
    )?;
    assert_eq!(res_req.kind, RESULTS_DELETE_KIND);
    assert_eq!(
        res_req.target,
        StorageDeleteTarget::Result {
            result_id: "res_0123456789abcdef0123456789abcdef".to_owned()
        }
    );

    let inp_req: StorageDeleteOperationRequest = decode_json(
        br#"{
            "api_version": "1.0",
            "kind": "storage.inputs.delete",
            "target": {"kind": "input", "input_id": "inp_0123456789abcdef0123456789abcdef"},
            "options": {},
            "required_features": []
        }"#,
    )?;
    assert_eq!(inp_req.kind, STORAGE_INPUTS_DELETE_KIND);
    assert_eq!(
        inp_req.target,
        StorageDeleteTarget::Input {
            input_id: "inp_0123456789abcdef0123456789abcdef".to_owned()
        }
    );
    Ok(())
}

#[test]
fn closed_request_rejects_unknown_options_and_target_fields() {
    let unknown_opt = decode_json::<StorageDeleteOperationRequest>(
        br#"{
            "api_version": "1.0",
            "kind": "results.delete",
            "target": {"kind": "result", "result_id": "res_0123456789abcdef0123456789abcdef"},
            "options": {"force": true},
            "required_features": []
        }"#,
    );
    assert!(unknown_opt.is_err());

    let unknown_target_field = decode_json::<StorageDeleteOperationRequest>(
        br#"{
            "api_version": "1.0",
            "kind": "storage.inputs.delete",
            "target": {"kind": "input", "input_id": "inp_0123456789abcdef0123456789abcdef", "extra": 1},
            "options": {},
            "required_features": []
        }"#,
    );
    assert!(unknown_target_field.is_err());

    let unknown_top_level = decode_json::<StorageDeleteOperationRequest>(
        br#"{
            "api_version": "1.0",
            "kind": "results.delete",
            "target": {"kind": "result", "result_id": "res_0123456789abcdef0123456789abcdef"},
            "options": {},
            "required_features": [],
            "unexpected": true
        }"#,
    );
    assert!(unknown_top_level.is_err());
}

#[test]
fn operation_list_item_dispatches_storage_delete_kinds_and_receipt_roundtrips()
-> Result<(), Box<dyn std::error::Error>> {
    let receipt_json = br#"{
        "api_version": "1.0",
        "operation_id": "op_0123456789abcdef0123456789abcdef",
        "kind": "results.delete",
        "target": {"kind": "result", "result_id": "res_0123456789abcdef0123456789abcdef"},
        "state": "queued",
        "phase": "accepted",
        "accepted": true,
        "replayed": false,
        "created_at_ms": 1700000000000,
        "updated_at_ms": 1700000000000
    }"#;
    let receipt: StorageDeleteOperationReceipt = decode_json(receipt_json)?;
    assert_eq!(receipt.kind, RESULTS_DELETE_KIND);
    assert!(!receipt.replayed);

    let snap_json = br#"{
        "api_version": "1.0",
        "operation_id": "op_0123456789abcdef0123456789abcdef",
        "kind": "storage.inputs.delete",
        "target": {"kind": "input", "input_id": "inp_0123456789abcdef0123456789abcdef"},
        "state": "succeeded",
        "phase": "delete_committed",
        "created_at_ms": 1700000000000,
        "updated_at_ms": 1700000000100,
        "error": null
    }"#;
    let item: crate::OperationListItem = decode_json(snap_json)?;
    match item {
        crate::OperationListItem::StorageDelete(snap) => {
            assert_eq!(snap.kind, STORAGE_INPUTS_DELETE_KIND);
            assert_eq!(snap.phase, "delete_committed");
        }
        other => panic!("expected OperationListItem::StorageDelete, got {other:?}"),
    }
    Ok(())
}

#[test]
fn error_code_and_result_availability_wire_strings_match_contract()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        serde_json::to_string(&ErrorCode::ReferenceProtected)?,
        "\"reference_protected\""
    );
    assert_eq!(
        serde_json::from_str::<ErrorCode>("\"reference_protected\"")?,
        ErrorCode::ReferenceProtected
    );
    assert_eq!(
        serde_json::to_string(&ResultAvailability::Deleted)?,
        "\"deleted\""
    );
    assert_eq!(
        serde_json::from_str::<ResultAvailability>("\"deleted\"")?,
        ResultAvailability::Deleted
    );
    Ok(())
}

#[test]
fn engine_info_decodes_with_and_without_storage_lifecycle() -> Result<(), Box<dyn std::error::Error>>
{
    let legacy = br#"{
        "api_version": "1.0",
        "engine_version": "0.1.0-dev",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "supported_operations": ["engine.info"],
        "granted_operations": ["engine.info"],
        "required_features": [],
        "limits": {},
        "platform": {"os": "macos", "architecture": "aarch64"}
    }"#;
    let parsed_legacy: EngineInfo = decode_json(legacy)?;
    assert!(parsed_legacy.storage_lifecycle.is_none());

    let with_sl = br#"{
        "api_version": "1.0",
        "engine_version": "0.1.0-dev",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "supported_operations": ["engine.info", "results.delete", "inputs.delete"],
        "granted_operations": ["engine.info"],
        "required_features": [],
        "limits": {},
        "platform": {"os": "macos", "architecture": "aarch64"},
        "storage_lifecycle": {
            "contract_version": "sl-0.1",
            "supported_kinds": ["results.delete", "storage.inputs.delete"]
        }
    }"#;
    let parsed_sl: EngineInfo = decode_json(with_sl)?;
    assert_eq!(
        parsed_sl.storage_lifecycle,
        Some(StorageLifecycleCapability {
            contract_version: STORAGE_LIFECYCLE_CONTRACT.to_owned(),
            supported_kinds: vec![
                RESULTS_DELETE_KIND.to_owned(),
                STORAGE_INPUTS_DELETE_KIND.to_owned(),
            ],
        })
    );
    Ok(())
}
