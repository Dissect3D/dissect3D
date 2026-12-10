//! FEAT-08a C-06/C-08 CLI surface against the real binary: local refusals that
//! never reach an engine, credential hygiene, the deferred `FEAT-08b`
//! commands, and the connected normal-engine path (authorization, preflight,
//! an empty catalog, and creator-private operation listing).
#![expect(
    clippy::expect_used,
    reason = "integration test harness; engineering.md Rule 9 allows expect in test setup"
)]

#[cfg(windows)]
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_dissect3d");
const CANARY: &str = "d3d_canary_preparation_cli_31337";

fn run_cli(profile: &Path, args: &[&str]) -> std::process::Output {
    run_cli_with_stdin(profile, args, "")
}

fn run_cli_with_stdin(profile: &Path, args: &[&str], stdin: &str) -> std::process::Output {
    use std::io::Write;
    let mut child = Command::new(CLI)
        .args(args)
        .env("DISSECT3D_CONFIG_FILE", profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch CLI");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("CLI output")
}

fn envelope(output: &std::process::Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("utf8 stdout");
    let mut lines = text.lines();
    let value = serde_json::from_str(lines.next().expect("one envelope")).expect("json envelope");
    assert!(lines.next().is_none(), "exactly one envelope: {text}");
    value
}

fn assert_no_canary(output: &std::process::Output) {
    assert!(!String::from_utf8_lossy(&output.stdout).contains(CANARY));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(CANARY));
}

fn credential_file(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{CANARY}\n")).expect("write credential");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("credential mode");
    }
    // Windows has no mode bits: a file written above keeps the temporary
    // directory's inherited access, and only an owned root writes a private one.
    #[cfg(windows)]
    if mode == 0o600 {
        let owned = dir.join(format!("{name}-root"));
        OwnedRoot::create_private(&owned, RootPurpose::ClientConfig)
            .expect("private root")
            .write_atomic(
                &RelativePath::parse(name).expect("name"),
                format!("{CANARY}\n").as_bytes(),
            )
            .expect("private credential");
        return owned.join(name);
    }
    path
}

#[test]
fn local_refusals_exit_before_any_engine_contact() {
    let temporary = TempDir::new().expect("temporary profile root");
    let profile = temporary.path().join("profile.json");
    for (args, exit) in [
        // No secret argument exists.
        (
            &["--json", "models", "prepare", "m", "--token", CANARY][..],
            2,
        ),
        (
            &[
                "--json",
                "models",
                "prepare",
                "m",
                "--acquisition-credentials-file",
                "x",
                "--acquisition-credentials-stdin",
            ],
            2,
        ),
        // Verification never takes acquisition credentials.
        (
            &[
                "--json",
                "runtimes",
                "verify",
                "r",
                "--acquisition-credentials-stdin",
            ],
            2,
        ),
        (
            &[
                "--json",
                "models",
                "prepare",
                "m",
                "--detach",
                "--observe-timeout-ms",
                "5000",
            ],
            2,
        ),
        (
            &[
                "--json",
                "models",
                "verify",
                "m",
                "--observe-timeout-ms",
                "5",
            ],
            2,
        ),
        (&["--json", "operations", "watch", "not-an-id"], 2),
        (&["--json", "operations", "show", "not-an-id"], 2),
        (&["--json", "operations", "list", "--state", "paused"], 2),
        (&["--json", "operations", "list", "--limit", "0"], 2),
        (
            &["--json", "auth", "authorize", "--qualification-access"],
            2,
        ),
        (
            &[
                "--json",
                "auth",
                "authorize",
                "--preparation-access",
                "--resource-access",
            ],
            2,
        ),
    ] {
        let output = run_cli(&profile, args);
        assert_eq!(output.status.code(), Some(exit), "{args:?}");
        assert_eq!(envelope(&output)["ok"], false, "{args:?}");
        assert_no_canary(&output);
    }
    assert!(!profile.exists(), "local refusals write no profile");
}

#[test]
fn deferred_lifecycle_commands_exit_5_with_one_envelope() {
    let temporary = TempDir::new().expect("temporary profile root");
    let profile = temporary.path().join("profile.json");
    for group in ["models", "runtimes"] {
        for op in ["update", "repair", "remove"] {
            let output = run_cli(&profile, &["--json", group, op, "x", "--anything"]);
            assert_eq!(output.status.code(), Some(5), "{group} {op}");
            let value = envelope(&output);
            assert_eq!(value["cli_output_version"], "1.0");
            assert_eq!(value["command"], format!("{group} {op}"));
            assert_eq!(value["error"]["category"], "operation_unavailable");
        }
    }
}

#[cfg(unix)]
#[test]
fn unusable_credential_files_exit_6_and_never_echo_the_secret() {
    let temporary = TempDir::new().expect("temporary profile root");
    let profile = temporary.path().join("profile.json");
    // A configured profile with no running engine: the credential is refused
    // before any connection is attempted.
    let data_root = temporary.path().join("engine");
    let set = run_cli(
        &profile,
        &[
            "--json",
            "config",
            "set",
            "connection.data_root",
            data_root.to_str().expect("utf8"),
        ],
    );
    assert_eq!(set.status.code(), Some(0));
    let readable = credential_file(temporary.path(), "readable", 0o644);
    let link = temporary.path().join("link");
    std::os::unix::fs::symlink(credential_file(temporary.path(), "private", 0o600), &link)
        .expect("symlink");
    let missing = temporary.path().join("missing");
    for (group, path) in [
        ("models", &readable),
        ("runtimes", &link),
        ("models", &missing),
    ] {
        let output = run_cli(
            &profile,
            &[
                "--json",
                group,
                "prepare",
                "target",
                "--acquisition-credentials-file",
                path.to_str().expect("utf8"),
            ],
        );
        assert_eq!(output.status.code(), Some(6), "{path:?}");
        let value = envelope(&output);
        assert_eq!(value["command"], format!("{group} prepare"));
        assert!(
            value["error"]["category"]
                .as_str()
                .expect("category")
                .starts_with("acquisition_credentials_")
        );
        assert_no_canary(&output);
        assert!(!String::from_utf8_lossy(&output.stdout).contains(path.to_str().expect("utf8")));
    }
    // An empty stdin line is malformed input, refused before any contact.
    let empty = run_cli_with_stdin(
        &profile,
        &[
            "--json",
            "models",
            "prepare",
            "m",
            "--acquisition-credentials-stdin",
        ],
        "\n",
    );
    assert_eq!(empty.status.code(), Some(2));
}

#[test]
fn normal_engine_authorizes_preparation_and_reports_an_empty_catalog() {
    let engine_path = std::env::var_os("DISSECT3D_TEST_ENGINE")
        .map(PathBuf::from)
        .expect("build dissect3d-engine and set DISSECT3D_TEST_ENGINE to its absolute path");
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

    // Before authorization the preflight refuses locally with exit 4.
    let forbidden = run_cli(&profile, &["--json", "models", "prepare", "anything"]);
    assert_eq!(forbidden.status.code(), Some(4));
    assert_eq!(envelope(&forbidden)["error"]["category"], "forbidden");

    let authorized = run_cli(
        &profile,
        &["--json", "auth", "authorize", "--preparation-access"],
    );
    assert_eq!(
        authorized.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&authorized.stdout)
    );
    let receipt = envelope(&authorized);
    let granted = receipt["data"]["granted_operations"]
        .as_array()
        .expect("granted operations");
    for grant in [
        "models.prepare",
        "models.verify",
        "runtimes.prepare",
        "runtimes.verify",
    ] {
        assert!(granted.iter().any(|g| g == grant), "{grant}");
    }
    assert!(!granted.iter().any(|g| g == "evaluation.qualify"));
    // Repeating the same request recovers the same authorization.
    let again = run_cli(
        &profile,
        &["--json", "auth", "authorize", "--preparation-access"],
    );
    assert_eq!(again.status.code(), Some(0));
    assert_eq!(
        envelope(&again)["data"]["authorization_id"],
        receipt["data"]["authorization_id"]
    );
    let qualified = run_cli(
        &profile,
        &[
            "--json",
            "auth",
            "authorize",
            "--preparation-access",
            "--qualification-access",
        ],
    );
    assert_eq!(qualified.status.code(), Some(0));
    assert!(
        envelope(&qualified)["data"]["granted_operations"]
            .as_array()
            .expect("granted")
            .iter()
            .any(|g| g == "evaluation.qualify")
    );

    // The normal catalog is empty: selection fails with not_found (exit 19),
    // with or without a credential, and the secret never appears.
    let private = credential_file(temporary.path(), "private", 0o600);
    for args in [
        &["--json", "models", "prepare", "absent-model", "--detach"][..],
        &["--json", "runtimes", "verify", "absent-runtime"],
        &[
            "--json",
            "models",
            "prepare",
            "absent-model",
            "--acquisition-credentials-file",
            private.to_str().expect("utf8"),
        ],
    ] {
        let output = run_cli(&profile, args);
        assert_eq!(output.status.code(), Some(19), "{args:?}");
        assert_eq!(
            envelope(&output)["error"]["category"],
            "not_found",
            "{args:?}"
        );
        assert_no_canary(&output);
    }
    let stdin_secret = run_cli_with_stdin(
        &profile,
        &[
            "--json",
            "runtimes",
            "prepare",
            "absent-runtime",
            "--acquisition-credentials-stdin",
        ],
        &format!("{CANARY}\n"),
    );
    assert_eq!(stdin_secret.status.code(), Some(19));
    assert_no_canary(&stdin_secret);

    let guided = run_cli(
        &profile,
        &[
            "--json",
            "--non-interactive",
            "run",
            "--prepare",
            "--allow-network-prepare",
            "--model",
            "absent-model",
            "--input",
            "mesh=not-opened.obj",
        ],
    );
    assert_eq!(guided.status.code(), Some(19));
    let guided = envelope(&guided);
    assert_eq!(guided["accepted"], false);
    assert_eq!(guided["data"]["run_phase"], "preparation");
    assert_eq!(guided["error"]["category"], "not_found");
    assert!(guided.get("job_id").is_none());
    assert!(guided.get("operation_id").is_none());

    let listed = run_cli(&profile, &["--json", "operations", "list", "--limit", "5"]);
    assert_eq!(listed.status.code(), Some(0));
    let value = envelope(&listed);
    assert_eq!(value["command"], "operations list");
    assert_eq!(value["data"]["items"], serde_json::json!([]));
    let unknown = "op_00000000000000000000000000000000";
    for command in ["show", "watch"] {
        let output = run_cli(&profile, &["--json", "operations", command, unknown]);
        assert_eq!(output.status.code(), Some(19), "{command}");
        assert_eq!(envelope(&output)["error"]["category"], "not_found");
    }
    for name in std::fs::read_dir(&data_root).expect("data root").flatten() {
        if name.path().is_file() {
            let bytes = std::fs::read(name.path()).unwrap_or_default();
            assert!(
                !bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
                "{:?}",
                name.path()
            );
        }
    }
}
