//! An application must select its profile before the CLI exports credentials.
use std::process::Command;

#[test]
fn a_pipe_alone_does_not_select_the_default_profile() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .env_remove("DISSECT3D_CONFIG_FILE")
        .env("LOCALAPPDATA", root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("HOME", root.path())
        .args(["--json", "auth", "connection", "--pipe"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error"]["category"], "usage_error");
    assert!(envelope["data"].is_null());
    assert!(envelope["secret_hex"].is_null());
}

#[test]
fn an_explicit_credential_reference_still_requires_valid_local_state() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("app.json");
    let config = serde_json::json!({"connection": {
        "data_root": root.path(),
        "credential_file": root.path().join("other"),
        "installation_id": "ins_11111111111111111111111111111111"
    }});
    std::fs::write(&profile, config.to_string()).unwrap();
    // Force the profile storage error before discovery, even on a writable host.
    std::fs::write(root.path().join("app.json.state"), b"not a directory").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .env("DISSECT3D_CONFIG_FILE", profile)
        .args(["--json", "auth", "connection", "--pipe"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(6));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error"]["category"], "storage_error");
    assert!(envelope["data"].is_null());
    assert!(envelope["secret_hex"].is_null());
}
