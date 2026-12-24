//! Wire compatibility when engines report job activity and release status independently.

use dissect3d_api::{EngineInfo, ExecutionEngineInfo, UpdateCheckState, UpdateStatus, decode_json};
use serde::Deserialize;
use serde_json::{Value, json};

fn base_info() -> Value {
    json!({
        "api_version": "1.0",
        "engine_version": "0.1.0",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "supported_operations": ["engine.info"],
        "granted_operations": ["engine.info"],
        "limits": {},
        "platform": {"os": "linux", "architecture": "x86_64"},
        "required_features": []
    })
}

#[test]
fn engine_info_and_execution_info_preserve_both_fields_and_omit_when_absent() {
    let mut payload = base_info();
    payload["has_active_jobs"] = json!(true);
    payload["update_status"] = json!({
        "check_state": "update_available",
        "channel": "stable",
        "latest_version": "0.1.1",
        "checked_at_ms": 1798156800000u64,
        "release_notes_url": "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1"
    });
    let bytes = serde_json::to_vec(&payload).expect("encode payload");

    let info: EngineInfo = decode_json(&bytes).expect("decode EngineInfo");
    assert_eq!(info.has_active_jobs, Some(true));
    assert_eq!(
        info.update_status,
        Some(UpdateStatus {
            check_state: UpdateCheckState::UpdateAvailable,
            channel: "stable".to_owned(),
            latest_version: Some("0.1.1".to_owned()),
            checked_at_ms: Some(1_798_156_800_000),
            release_notes_url: Some(
                "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1".to_owned()
            ),
        })
    );

    // Flattened ExecutionEngineInfo preserves both additive fields.
    let exec_info: ExecutionEngineInfo = decode_json(&bytes).expect("decode ExecutionEngineInfo");
    assert_eq!(exec_info.core.has_active_jobs, Some(true));
    assert_eq!(exec_info.core.update_status, info.update_status);

    // Both absent (older producer).
    let absent_bytes = serde_json::to_vec(&base_info()).expect("encode absent");
    let absent: EngineInfo = decode_json(&absent_bytes).expect("decode absent");
    assert_eq!(absent.has_active_jobs, None);
    assert_eq!(absent.update_status, None);
    let reencoded: Value = serde_json::to_value(&absent).expect("reencode absent");
    assert!(reencoded.get("has_active_jobs").is_none());
    assert!(reencoded.get("update_status").is_none());

    // Only has_active_jobs present.
    let mut only_active = base_info();
    only_active["has_active_jobs"] = json!(false);
    let decoded_active: EngineInfo =
        decode_json(&serde_json::to_vec(&only_active).expect("encode")).expect("decode");
    assert_eq!(decoded_active.has_active_jobs, Some(false));
    assert_eq!(decoded_active.update_status, None);

    // Only update_status present (disabled_dev).
    let mut only_status = base_info();
    only_status["update_status"] = json!({
        "check_state": "disabled_dev",
        "channel": "stable"
    });
    let decoded_status: EngineInfo =
        decode_json(&serde_json::to_vec(&only_status).expect("encode")).expect("decode");
    assert_eq!(decoded_status.has_active_jobs, None);
    assert_eq!(
        decoded_status.update_status,
        Some(UpdateStatus {
            check_state: UpdateCheckState::DisabledDev,
            channel: "stable".to_owned(),
            latest_version: None,
            checked_at_ms: None,
            release_notes_url: None,
        })
    );
}

#[test]
fn all_seven_check_states_round_trip_and_older_readers_ignore_additive_fields() {
    for (wire, expected) in [
        ("disabled_dev", UpdateCheckState::DisabledDev),
        ("disabled_opt_out", UpdateCheckState::DisabledOptOut),
        ("unchecked", UpdateCheckState::Unchecked),
        ("up_to_date", UpdateCheckState::UpToDate),
        ("update_available", UpdateCheckState::UpdateAvailable),
        (
            "unavailable_for_platform",
            UpdateCheckState::UnavailableForPlatform,
        ),
        ("check_failed", UpdateCheckState::CheckFailed),
    ] {
        let status = UpdateStatus {
            check_state: expected,
            channel: "stable".to_owned(),
            latest_version: None,
            checked_at_ms: None,
            release_notes_url: None,
        };
        let encoded = serde_json::to_value(&status).expect("encode status");
        assert_eq!(encoded["check_state"], wire);
        assert!(encoded.get("latest_version").is_none());
        assert!(encoded.get("checked_at_ms").is_none());
        assert!(encoded.get("release_notes_url").is_none());
        let decoded: UpdateStatus =
            decode_json(&serde_json::to_vec(&encoded).expect("bytes")).expect("decode status");
        assert_eq!(decoded, status);
    }

    // Older reader ignoring additive fields cleanly decodes 0.1.0 response.
    #[derive(Deserialize)]
    struct LegacyEngineInfo {
        api_version: String,
        engine_version: String,
    }
    let mut payload = base_info();
    payload["has_active_jobs"] = json!(false);
    payload["update_status"] = json!({
        "check_state": "disabled_opt_out",
        "channel": "stable"
    });
    let legacy: LegacyEngineInfo =
        decode_json(&serde_json::to_vec(&payload).expect("bytes")).expect("legacy reader");
    assert_eq!(legacy.api_version, "1.0");
    assert_eq!(legacy.engine_version, "0.1.0");
}
