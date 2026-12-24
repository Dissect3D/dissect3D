use std::{fs, process::Command};

#[test]
fn malformed_preferences_block_ordinary_config_reads_and_mutations() {
    let dir = tempfile::tempdir().expect("profile");
    let config = dir.path().join("client.json");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dissect3d"))
            .args(["--json", "config"])
            .args(args)
            .env("DISSECT3D_CONFIG_FILE", &config)
            .env("DISSECT3D_NO_UPDATE_CHECK", "1")
            .output()
            .expect("invoke CLI")
    };
    assert!(run(&["set", "output", "json"]).status.success());
    let before = fs::read(&config).expect("client");
    fs::write(dir.path().join("update-preferences.json"), b"{").expect("corrupt sidecar");
    for args in [
        &["get", "output"][..],
        &["set", "output", "human"],
        &["unset", "output"],
        &["show"],
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(2), "{args:?}");
        assert_eq!(fs::read(&config).expect("client"), before);
    }
}
