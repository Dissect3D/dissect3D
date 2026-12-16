use std::process::Command;

#[test]
fn invalid_job_observation_id_reports_usage_before_connecting() {
    let root = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .args(["--json", "jobs", "observation", "invalid"])
        .env("DISSECT3D_CONFIG_FILE", root.path().join("untouched.json"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let payload: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(payload["command"], "jobs observation");
    assert_eq!(payload["ok"], false);
    assert!(!root.path().join("untouched.json").exists());
}

#[test]
fn obstructed_profile_storage_is_an_observation_lookup_failure() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("profile.json");
    std::fs::write(
        &profile,
        serde_json::json!({"connection": {"data_root": root.path().join("engine")}}).to_string(),
    )
    .unwrap();
    std::fs::write(root.path().join("profile.json.state"), "obstruction").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .args([
            "--json",
            "jobs",
            "observation",
            "job_00000000000000000000000000000000",
        ])
        .env("DISSECT3D_CONFIG_FILE", &profile)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(19));
    let payload: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(payload["command"], "jobs observation");
    assert_eq!(payload["error"]["category"], "storage_error");
}
