//! Controlled engine proof for the independent Python client.

use std::path::Path;
use std::process::Command;

#[test]
fn python_and_cli_share_the_controlled_engine_contract() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python = std::env::var_os("DISSECT3D_TEST_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let status = Command::new(python)
        .args(["-B", "-m", "dissect3d_client.tests.integration"])
        .arg(env!("CARGO_BIN_EXE_dissect3d"))
        .current_dir(checkout)
        .status()
        .expect("run the stdlib Python client witness");
    assert!(status.success(), "Python client witness failed: {status}");
}
