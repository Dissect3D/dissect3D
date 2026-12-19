//! Offline surface checks for explicit result and captured-input deletion.
#![expect(
    clippy::expect_used,
    reason = "missing local prerequisites must fail the integration harness"
)]

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_dissect3d");

fn run_with_env(root: &TempDir, args: &[&str], stdin: &str, config: Option<&str>) -> Output {
    let mut command = Command::new(CLI);
    command
        .args(args)
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env_remove("DISSECT3D_CONFIG_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(config) = config {
        command.env("DISSECT3D_CONFIG_FILE", root.path().join(config));
    }
    let mut child = command.spawn().expect("launch dissect3d CLI binary");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("CLI output")
}

fn envelope(output: &Output) -> Value {
    let text = std::str::from_utf8(&output.stdout).expect("utf8 stdout");
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 1, "one JSON envelope expected: {text:?}");
    serde_json::from_str(lines[0]).expect("single JSON envelope")
}

#[test]
fn delete_and_authorization_help_advertise_the_new_flags() {
    let root = TempDir::new().expect("temporary root");
    for (args, expected) in [
        (
            &["results", "delete", "--help"][..],
            ["--yes", "--observe-timeout-ms", "RESULT_ID"].as_slice(),
        ),
        (
            &["storage", "inputs", "delete", "--help"][..],
            ["--yes", "--observe-timeout-ms", "INPUT_ID"].as_slice(),
        ),
        (
            &["auth", "authorize", "--help"][..],
            ["--storage-delete-access"].as_slice(),
        ),
    ] {
        let output = run_with_env(&root, args, "", None);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8_lossy(&output.stdout);
        for token in expected {
            assert!(
                help.contains(token),
                "args={args:?} missing {token}: {help}"
            );
        }
        assert!(!String::from_utf8_lossy(&output.stderr).contains("[y/N]"));
    }
}

#[test]
fn noninteractive_or_non_tty_delete_without_yes_is_one_usage_envelope() {
    let root = TempDir::new().expect("temporary root");
    for (args, command) in [
        (
            vec![
                "--json",
                "--non-interactive",
                "results",
                "delete",
                "res_0123456789abcdef0123456789abcdef",
            ],
            "results delete",
        ),
        (
            vec![
                "--json",
                "--non-interactive",
                "storage",
                "inputs",
                "delete",
                "inp_0123456789abcdef0123456789abcdef",
            ],
            "storage inputs delete",
        ),
        // A non-TTY must also refuse without reading a piped "yes".
        (
            vec![
                "--json",
                "results",
                "delete",
                "res_0123456789abcdef0123456789abcdef",
            ],
            "results delete",
        ),
        (
            vec![
                "--json",
                "storage",
                "inputs",
                "delete",
                "inp_0123456789abcdef0123456789abcdef",
            ],
            "storage inputs delete",
        ),
    ] {
        let output = run_with_env(&root, &args, "y\n", None);
        assert_eq!(
            output.status.code(),
            Some(2),
            "args={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let value = envelope(&output);
        assert_eq!(value["cli_output_version"], "1.0", "{args:?}");
        assert_eq!(value["command"], command, "{args:?}");
        assert_eq!(value["ok"], false, "{args:?}");
        assert_eq!(value["accepted"], false, "{args:?}");
        assert_eq!(value["error"]["category"], "usage_error", "{args:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("[y/N]"),
            "must not prompt: args={args:?}"
        );
    }
}

#[test]
fn malformed_targets_and_timeout_bounds_fail_before_connecting() {
    let root = TempDir::new().expect("temporary root");
    std::fs::write(root.path().join("client.json"), "{}").expect("empty config");
    for (args, command) in [
        (
            vec!["--json", "results", "delete", "res_short", "--yes"],
            "results delete",
        ),
        (
            vec![
                "--json",
                "storage",
                "inputs",
                "delete",
                "art_0123456789abcdef0123456789abcdef",
                "--yes",
            ],
            "storage inputs delete",
        ),
        (
            vec![
                "--json",
                "results",
                "delete",
                "res_0123456789abcdef0123456789abcdef",
                "--yes",
                "--observe-timeout-ms",
                "999",
            ],
            "results delete",
        ),
        (
            vec![
                "--json",
                "storage",
                "inputs",
                "delete",
                "inp_0123456789abcdef0123456789abcdef",
                "--yes",
                "--observe-timeout-ms",
                "not-a-number",
            ],
            "storage inputs delete",
        ),
    ] {
        let output = run_with_env(&root, &args, "", Some("client.json"));
        assert_eq!(
            output.status.code(),
            Some(2),
            "args={args:?} stdout={}",
            String::from_utf8_lossy(&output.stdout)
        );
        let value = envelope(&output);
        assert_eq!(value["command"], command, "{args:?}");
        assert_eq!(value["ok"], false, "{args:?}");
        assert_eq!(value["accepted"], false, "{args:?}");
        assert_eq!(value["error"]["category"], "usage_error", "{args:?}");
    }
}

#[test]
fn explicit_yes_reaches_the_ordinary_unconfigured_connection_path() {
    let root = TempDir::new().expect("temporary root");
    std::fs::write(root.path().join("client.json"), "{}").expect("empty config");
    for (args, command) in [
        (
            vec![
                "--json",
                "results",
                "delete",
                "res_0123456789abcdef0123456789abcdef",
                "--yes",
            ],
            "results delete",
        ),
        (
            vec![
                "--json",
                "storage",
                "inputs",
                "delete",
                "inp_0123456789abcdef0123456789abcdef",
                "--yes",
            ],
            "storage inputs delete",
        ),
    ] {
        let output = run_with_env(&root, &args, "", Some("client.json"));
        assert_eq!(
            output.status.code(),
            Some(3),
            "args={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let value = envelope(&output);
        assert_eq!(value["command"], command, "{args:?}");
        assert_eq!(value["ok"], false, "{args:?}");
        assert_eq!(value["error"]["category"], "engine_unavailable", "{args:?}");
    }
}
