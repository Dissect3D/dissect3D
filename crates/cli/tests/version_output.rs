//! Offline version output and its flag/environment precedence.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");
const OUTPUT_VERSION: &str = "1.0";
const MALFORMED_CONFIG: &[u8] = b"{\"preferences\":";

#[test]
fn environment_selects_json_without_a_config() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let output = run(root.path(), &["--version"], Some("json"))?;
    assert_json_version(output)?;
    assert_eq!(root.path().read_dir()?.count(), 0);
    Ok(())
}

#[test]
fn environment_selects_json_with_a_malformed_config() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, MALFORMED_CONFIG)?;

    let output = run(root.path(), &["--version"], Some("json"))?;
    assert_json_version(output)?;
    assert_eq!(fs::read(&config)?, MALFORMED_CONFIG);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn explicit_json_overrides_human_environment_with_a_malformed_config()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let config = root.path().join("client.json");
    fs::write(&config, MALFORMED_CONFIG)?;

    let output = run(root.path(), &["--json", "--version"], Some("human"))?;
    assert_json_version(output)?;
    assert_eq!(fs::read(&config)?, MALFORMED_CONFIG);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn default_version_is_plain_with_missing_or_malformed_config()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    assert_plain_version(run(root.path(), &["--version"], None)?);
    assert_eq!(root.path().read_dir()?.count(), 0);

    let config = root.path().join("client.json");
    fs::write(&config, MALFORMED_CONFIG)?;
    assert_plain_version(run(root.path(), &["--version"], None)?);
    assert_eq!(fs::read(&config)?, MALFORMED_CONFIG);
    assert_eq!(root.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn trailing_json_literal_keeps_plain_version_output() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let output = run(
        root.path(),
        &["--version", "models", "update", "model", "--json"],
        None,
    )?;
    assert_plain_version(output);
    assert_eq!(root.path().read_dir()?.count(), 0);
    Ok(())
}

fn run(root: &Path, args: &[&str], output: Option<&str>) -> std::io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dissect3d"));
    command
        .env_clear()
        .env("DISSECT3D_CONFIG_FILE", root.join("client.json"))
        .env("HOME", root)
        .env("LOCALAPPDATA", root)
        .args(args);
    if let Some(output) = output {
        command.env("DISSECT3D_OUTPUT", output);
    }
    command.output()
}

fn assert_success(output: &Output) {
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
}

fn assert_plain_version(output: Output) {
    assert_success(&output);
    assert_eq!(
        output.stdout,
        format!("dissect3d {PACKAGE_VERSION}\n").as_bytes()
    );
}

fn assert_json_version(output: Output) -> serde_json::Result<()> {
    assert_success(&output);
    assert_eq!(
        output.stdout.first(),
        Some(&b'{'),
        "expected JSON version, got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let response: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(response["cli_output_version"], OUTPUT_VERSION);
    assert_eq!(response["command"], "version");
    assert_eq!(response["ok"], true);
    assert_eq!(response.get("accepted"), Some(&Value::Null));
    assert_eq!(response.get("error"), Some(&Value::Null));
    assert_eq!(response["warnings"], json!([]));
    assert_eq!(response["data"]["cli_output_version"], OUTPUT_VERSION);
    assert_eq!(response["data"]["cli_version"], PACKAGE_VERSION);
    Ok(())
}
