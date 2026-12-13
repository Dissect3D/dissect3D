//! Offline version output with a selected local configuration.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const JSON_CONFIG: &[u8] = br#"{"preferences":{"output":"json"}}"#;
const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[test]
fn version_uses_selected_file_without_creating_state() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    let contents = json!({
        "preferences": {"output": "json"},
        "connection": {
            "data_root": root.path().join("engine-data"),
            "engine_binary": root.path().join("absent-engine"),
            "credential_file": root.path().join("absent-credential"),
            "installation_id": "ins_00000000000000000000000000000000"
        }
    })
    .to_string();
    fs::write(&config, &contents)?;

    assert_json_version(
        version(root.path())
            .env("DISSECT3D_CONFIG_FILE", &config)
            .output()?,
    )?;
    assert_eq!(fs::read_to_string(&config)?, contents);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn version_uses_platform_default_file() -> TestResult {
    let root = tempfile::tempdir()?;
    #[cfg(target_os = "linux")]
    let relative = "dissect3d/client.json";
    #[cfg(target_os = "macos")]
    let relative = "Library/Application Support/Dissect3D-CLI/client.json";
    #[cfg(target_os = "windows")]
    let relative = "Dissect3D-CLI/client.json";
    let config = root.path().join(relative);
    fs::create_dir_all(config.with_file_name(""))?;
    fs::write(&config, JSON_CONFIG)?;

    assert_json_version(version(root.path()).output()?)?;
    assert_eq!(fs::read(&config)?, JSON_CONFIG);
    Ok(())
}

#[test]
fn version_prefers_flag_then_environment_over_file() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, JSON_CONFIG)?;

    let mut command = version(root.path());
    command
        .env("DISSECT3D_CONFIG_FILE", &config)
        .env("DISSECT3D_OUTPUT", "human");
    assert_plain_version(command.output()?);
    assert_json_version(command.arg("--json").output()?)?;
    assert_eq!(fs::read(&config)?, JSON_CONFIG);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn invalid_environment_retains_plain_version_output() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, JSON_CONFIG)?;
    assert_plain_version(
        version(root.path())
            .env("DISSECT3D_CONFIG_FILE", &config)
            .env("DISSECT3D_OUTPUT", "invalid")
            .output()?,
    );
    Ok(())
}

#[test]
fn relative_config_selection_falls_back_without_error() -> TestResult {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("client.json"), JSON_CONFIG)?;
    assert_plain_version(
        version(root.path())
            .current_dir(root.path())
            .env("DISSECT3D_CONFIG_FILE", "client.json")
            .output()?,
    );
    Ok(())
}

#[test]
fn version_rejects_unsupported_or_oversized_file_preferences() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    let mut oversized = JSON_CONFIG.to_vec();
    oversized.resize(65_537, b' ');
    for contents in [
        br#"{"preferences":{"output":"json","unknown":true}}"#.as_slice(),
        br#"{"preferences":{"output":"JSON"}}"#,
        &oversized,
    ] {
        fs::write(&config, contents)?;
        assert_plain_version(
            version(root.path())
                .env("DISSECT3D_CONFIG_FILE", &config)
                .output()?,
        );
        assert_eq!(fs::read(&config)?, contents);
        assert_eq!(root.path().read_dir()?.count(), 1);
    }
    Ok(())
}

#[test]
fn out_of_range_file_preferences_fall_back_even_with_a_valid_numeric_override() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    for (key, invalid, env_key, valid) in [
        (
            "connect_timeout_ms",
            0,
            "DISSECT3D_CONNECT_TIMEOUT_MS",
            "100",
        ),
        (
            "read_timeout_ms",
            60_001,
            "DISSECT3D_READ_TIMEOUT_MS",
            "60000",
        ),
        ("read_attempts", 4, "DISSECT3D_READ_ATTEMPTS", "3"),
        (
            "start_timeout_ms",
            999,
            "DISSECT3D_START_TIMEOUT_MS",
            "1000",
        ),
        (
            "stop_timeout_ms",
            60_001,
            "DISSECT3D_STOP_TIMEOUT_MS",
            "60000",
        ),
    ] {
        let contents = json!({"preferences": {"output": "json", (key): invalid}}).to_string();
        fs::write(&config, &contents)?;
        for include_override in [false, true] {
            let mut command = version(root.path());
            command.env("DISSECT3D_CONFIG_FILE", &config);
            if include_override {
                command.env(env_key, valid);
            }
            assert_plain_version(command.output()?);
        }
        assert_eq!(fs::read_to_string(&config)?, contents);
        assert_eq!(root.path().read_dir()?.count(), 1);
    }
    Ok(())
}

#[test]
fn valid_file_preferences_remain_usable_with_an_invalid_numeric_override() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    let contents = br#"{"preferences":{"output":"json","connect_timeout_ms":100}}"#;
    fs::write(&config, contents)?;

    assert_json_version(
        version(root.path())
            .env("DISSECT3D_CONFIG_FILE", &config)
            .env("DISSECT3D_CONNECT_TIMEOUT_MS", "0")
            .output()?,
    )?;
    assert_eq!(fs::read(&config)?, contents);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[cfg(windows)]
#[test]
fn version_reads_ordinary_and_verbatim_windows_disk_paths() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, JSON_CONFIG)?;
    for path in [
        root.path().join(r"unused\..\client.json"),
        fs::canonicalize(&config)?,
    ] {
        assert_json_version(
            version(root.path())
                .env("DISSECT3D_CONFIG_FILE", &path)
                .output()?,
        )?;
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn version_does_not_follow_a_windows_directory_junction() -> TestResult {
    let root = tempfile::tempdir()?;
    let target = root.path().join("target");
    fs::create_dir(&target)?;
    fs::write(target.join("client.json"), JSON_CONFIG)?;
    let junction = root.path().join("junction");
    let result = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()?;
    assert!(
        result.status.success(),
        "could not create junction: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_plain_version(
        version(root.path())
            .env("DISSECT3D_CONFIG_FILE", junction.join("client.json"))
            .output()?,
    );
    assert_eq!(fs::read(target.join("client.json"))?, JSON_CONFIG);
    Ok(())
}

#[cfg(windows)]
#[test]
fn unreadable_file_falls_back_without_error() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;

    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, JSON_CONFIG)?;
    let _exclusive = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&config)?;

    assert_plain_version(
        version(root.path())
            .env("DISSECT3D_CONFIG_FILE", &config)
            .output()?,
    );
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn version_falls_back_without_waiting_for_a_fifo_writer() -> TestResult {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    assert!(Command::new("mkfifo").arg(&config).status()?.success());
    let mut child = version(root.path())
        .env("DISSECT3D_CONFIG_FILE", &config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            panic!("version waited for a FIFO writer");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_plain_version(child.wait_with_output()?);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

fn version(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dissect3d"));
    command
        .env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .env("LOCALAPPDATA", root)
        .arg("--version");
    command
}

fn assert_plain_version(output: Output) {
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("dissect3d {PACKAGE_VERSION}\n").as_bytes()
    );
}

fn assert_json_version(output: Output) -> TestResult {
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.first(),
        Some(&b'{'),
        "got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let response: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(response["command"], "version");
    assert_eq!(response["ok"], true);
    assert_eq!(response.get("accepted"), Some(&Value::Null));
    assert_eq!(response.get("error"), Some(&Value::Null));
    assert_eq!(response["warnings"], json!([]));
    assert_eq!(response["cli_output_version"], "1.0");
    assert_eq!(response["data"]["cli_output_version"], "1.0");
    assert_eq!(response["data"]["cli_version"], PACKAGE_VERSION);
    Ok(())
}
