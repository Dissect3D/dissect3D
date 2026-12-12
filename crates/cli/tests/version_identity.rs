//! Same-build identity reported by the offline CLI and an enrolled engine.
#![allow(
    clippy::expect_used,
    reason = "test prerequisites and responses must be present"
)]

use dissect3d_connection::{ReadinessError, observe_readiness, verify_engine};
use dissect3d_platform::{OwnedRoot, RootPurpose};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");
const CLI_OUTPUT_VERSION: &str = "1.0";

#[test]
fn same_build_reports_package_and_cli_output_versions() {
    let engine_binary = PathBuf::from(
        std::env::var_os("DISSECT3D_TEST_ENGINE")
            .expect("set DISSECT3D_TEST_ENGINE to the matching build"),
    );
    assert!(
        engine_binary.is_absolute() && engine_binary.is_file(),
        "DISSECT3D_TEST_ENGINE must be an absolute path to an existing engine binary"
    );
    let root = tempfile::tempdir().expect("isolated profile and engine root");
    let profile = root.path().join("profile.json");
    let data_root = root.path().join("engine");

    let plain = cli(&profile, &["--version"]);
    assert!(
        plain.status.success(),
        "--version failed with {}",
        plain.status
    );
    assert_eq!(
        String::from_utf8(plain.stdout).expect("UTF-8 version line"),
        format!("dissect3d {PACKAGE_VERSION}\n")
    );
    let version = cli_json(&profile, &["--version"]);
    assert_eq!(version["cli_output_version"], CLI_OUTPUT_VERSION);
    assert_eq!(version["data"]["cli_output_version"], CLI_OUTPUT_VERSION);
    assert_eq!(version["data"]["cli_version"], PACKAGE_VERSION);
    assert!(!profile.exists());

    cli_json(
        &profile,
        &[
            "config",
            "set",
            "connection.data_root",
            data_root.to_str().expect("UTF-8 fixture path"),
        ],
    );
    // Owning the child lets the test reap it even if readiness or enrollment fails.
    let mut engine = EngineChild(
        Command::new(engine_binary)
            .arg("--data-root")
            .arg(&data_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("launch the test-owned engine"),
    );
    observe_readiness(
        Duration::from_secs(15),
        Duration::from_millis(50),
        |budget| {
            assert!(
                engine.0.try_wait().expect("observe test engine").is_none(),
                "engine exited before readiness"
            );
            let owned_root = OwnedRoot::open(&data_root, RootPurpose::EngineData)
                .map_err(|_| ReadinessError::Unavailable)?;
            verify_engine(&owned_root, budget.min(Duration::from_millis(250)))
        },
    )
    .expect("test engine reached verified readiness");

    cli_json(&profile, &["auth", "setup"]);
    let info = cli_json(&profile, &["engine", "info"]);
    let engine_version = info["data"]["engine_version"]
        .as_str()
        .expect("engine info reports a version string");
    assert_eq!(
        compare_engine_version(engine_version, PACKAGE_VERSION),
        Ok(())
    );
    // Vary the expectation locally so the same response also exercises a mismatch.
    let mismatched_version = "999999.0.0-mismatch";
    assert_eq!(
        compare_engine_version(engine_version, mismatched_version),
        Err(format!(
            "expected engine version {mismatched_version}, observed {PACKAGE_VERSION}"
        ))
    );

    let stop = cli_json(&profile, &["engine", "stop"]);
    assert_eq!(stop["data"]["process_exit_confirmed"], true);
    assert!(engine.0.wait().expect("reap the stopped engine").success());
}

fn compare_engine_version(actual: &str, expected: &str) -> Result<(), String> {
    if actual == expected {
        return Ok(());
    }
    Err(format!(
        "expected engine version {expected}, observed {actual}"
    ))
}

fn cli(profile: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .env("DISSECT3D_CONFIG_FILE", profile)
        .env_remove("DISSECT3D_OUTPUT")
        .args(args)
        .output()
        .expect("launch the test CLI")
}

fn cli_json(profile: &Path, args: &[&str]) -> Value {
    let mut command = vec!["--json", "--non-interactive"];
    command.extend_from_slice(args);
    let output = cli(profile, &command);
    // The command words identify the step without printing config values or response data.
    let step = &args[..args.len().min(2)];
    let response: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{step:?} emitted no JSON response ({})", output.status));
    assert!(
        output.status.success(),
        "{step:?} failed with {} (category: {})",
        output.status,
        response["error"]["category"].as_str().unwrap_or("unknown")
    );
    assert_eq!(response["ok"], true);
    response
}

struct EngineChild(Child);

impl Drop for EngineChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
