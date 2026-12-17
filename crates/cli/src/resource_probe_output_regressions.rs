use super::engine_summary;
use serde_json::json;

#[test]
fn engine_info_shows_an_initial_probe_as_pending() {
    let info = json!({
        "instance_id": "eng_0123456789abcdef0123456789abcdef",
        "installation_id": "ins_0123456789abcdef0123456789abcdef",
        "phase": "ready",
        "engine_version": "0.1.0-dev",
        "api_version": "1.0",
        "platform": {"os": "windows", "architecture": "x86_64"},
        "resource_probe_status": "pending",
    });

    let summary = engine_summary(&info).unwrap();
    assert!(summary.contains("GPU probe:       pending"));
}
