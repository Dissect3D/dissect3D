//! FEAT-07a C-06 CLI surface: `models unload` and `auth authorize
//! --resource-access` usage rules, plus the normal engine's refusal. The
//! execution-host lifecycle (forbidden, reauthorize, unload, protected) is
//! exercised outside-in by S-09.
#![expect(
    clippy::expect_used,
    reason = "integration test harness; engineering.md Rule 9 allows expect in test setup"
)]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_dissect3d");

fn run_cli(profile: &Path, args: &[&str]) -> std::process::Output {
    Command::new(CLI)
        .args(args)
        .env("DISSECT3D_CONFIG_FILE", profile)
        .output()
        .expect("launch CLI")
}

fn envelope(output: &std::process::Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("utf8 stdout");
    let mut lines = text.lines();
    let value = serde_json::from_str(lines.next().expect("one envelope")).expect("json envelope");
    assert!(lines.next().is_none(), "exactly one envelope: {text}");
    value
}

#[test]
fn unload_target_and_authorize_access_must_each_be_exactly_one_before_any_connection() {
    // No data root is configured, so anything past parsing would fail
    // differently; usage errors exit 2 first.
    let temporary = TempDir::new().expect("temporary profile root");
    let profile = temporary.path().join("profile.json");
    for args in [
        &["--json", "models", "unload"][..],
        &["--json", "models", "unload", "some-model", "--all"],
        &["--json", "auth", "authorize"],
        &[
            "--json",
            "auth",
            "authorize",
            "--execution-access",
            "--resource-access",
        ],
    ] {
        let output = run_cli(&profile, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let value = envelope(&output);
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["category"], "usage_error");
    }
    assert!(!profile.exists(), "usage errors write no profile");
}

#[test]
fn normal_engine_refuses_unload_with_exit_5_before_submitting() {
    let Some(engine_path) = std::env::var_os("DISSECT3D_TEST_ENGINE").map(PathBuf::from) else {
        eprintln!("skipped: set DISSECT3D_TEST_ENGINE to a built dissect3d-engine");
        return;
    };
    assert!(engine_path.is_absolute() && engine_path.is_file());
    let temporary = TempDir::new().expect("temporary profile root");
    let profile = temporary.path().join("profile.json");
    let data_root = temporary.path().join("engine");
    for (key, value) in [
        ("connection.data_root", data_root.to_str().expect("utf8")),
        (
            "connection.engine_binary",
            engine_path.to_str().expect("utf8"),
        ),
    ] {
        let set = run_cli(&profile, &["--json", "config", "set", key, value]);
        assert_eq!(set.status.code(), Some(0));
    }
    let started = run_cli(&profile, &["--json", "engine", "start"]);
    assert_eq!(
        started.status.code(),
        Some(0),
        "engine start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    struct Stop<'a>(&'a Path);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let _ = run_cli(self.0, &["--json", "engine", "stop"]);
        }
    }
    let _stop = Stop(&profile);
    assert_eq!(
        run_cli(&profile, &["--json", "auth", "setup"])
            .status
            .code(),
        Some(0)
    );
    let unload = run_cli(&profile, &["--json", "models", "unload", "--all"]);
    assert_eq!(unload.status.code(), Some(5));
    let value = envelope(&unload);
    assert_eq!(value["command"], "models unload");
    assert_eq!(value["error"]["category"], "operation_unavailable");
    let authorize = run_cli(
        &profile,
        &["--json", "auth", "authorize", "--resource-access"],
    );
    assert_eq!(authorize.status.code(), Some(5));
    assert_eq!(
        envelope(&authorize)["error"]["category"],
        "operation_unavailable"
    );
}
