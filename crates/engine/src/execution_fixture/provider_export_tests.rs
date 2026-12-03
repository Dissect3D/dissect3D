use super::*;
use std::path::{Path, PathBuf};

fn os_abs(suffix: &str) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(format!(r"C:\{}", suffix.replace('/', r"\")))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("/{suffix}"))
    }
}

#[test]
fn build_fixture_manifest_includes_hold_keys_when_present() {
    let out_dir = os_abs("tmp/dissect3d-out");
    let cli_cfg = out_dir.join("client-a.json");
    let cli_bin = os_abs("tmp/bin/dissect3d");
    let pre_hold = out_dir.join("pre-receipt-hold.json");
    let cancel_hold = out_dir.join("client-a.json");

    let base = build_fixture_manifest(
        "https://127.0.0.1:49152",
        &out_dir,
        &cli_cfg,
        &cli_bin,
        None,
        None,
    );
    assert_eq!(base["fixture_revision"], "execution-fixture-r1");
    assert_eq!(base["isolated_test_engine"], true);
    assert!(base.get("pre_receipt_hold_cli_config_file").is_none());
    assert!(base.get("cancel_wait_hold_cli_config_file").is_none());

    let full = build_fixture_manifest(
        "https://127.0.0.1:49152",
        &out_dir,
        &cli_cfg,
        &cli_bin,
        Some(&pre_hold),
        Some(&cancel_hold),
    );
    assert_eq!(
        full["pre_receipt_hold_cli_config_file"],
        json!(pre_hold.as_path())
    );
    assert_eq!(
        full["cancel_wait_hold_cli_config_file"],
        json!(cancel_hold.as_path())
    );
}

#[test]
fn enroll_and_export_rejects_relative_paths() {
    let rel = Path::new("relative/path");
    let abs = os_abs("tmp/does-not-exist-d3d");
    assert_eq!(
        enroll_and_export_execution_fixture(rel, &abs, None, &abs, &abs),
        Err(FixtureError::InvalidRoot)
    );
    assert_eq!(
        enroll_and_export_execution_fixture(&abs, rel, None, &abs, &abs),
        Err(FixtureError::InvalidRoot)
    );
    assert_eq!(
        enroll_and_export_execution_fixture(&abs, &abs, Some(rel), &abs, &abs),
        Err(FixtureError::InvalidRoot)
    );
    assert_eq!(
        enroll_and_export_execution_fixture(&abs, &abs, None, rel, &abs),
        Err(FixtureError::InvalidRoot)
    );
    assert_eq!(
        enroll_and_export_execution_fixture(&abs, &abs, None, &abs, rel),
        Err(FixtureError::InvalidRoot)
    );
}

#[test]
fn strip_windows_verbatim_disk_prefix_normalizes_drive_paths_only() {
    let disk = PathBuf::from(r"\\?\C:\Users\tester\root");
    let unc = PathBuf::from(r"\\?\UNC\server\share\root");
    let plain = PathBuf::from(r"C:\Users\tester\root");
    #[cfg(windows)]
    {
        assert_eq!(strip_windows_verbatim_disk_prefix(disk), plain);
        assert_eq!(
            strip_windows_verbatim_disk_prefix(unc.clone()),
            unc,
            "UNC verbatim prefix must remain intact"
        );
        assert_eq!(strip_windows_verbatim_disk_prefix(plain.clone()), plain);
    }
    #[cfg(not(windows))]
    {
        assert_eq!(strip_windows_verbatim_disk_prefix(disk.clone()), disk);
        assert_eq!(strip_windows_verbatim_disk_prefix(unc.clone()), unc);
        assert_eq!(strip_windows_verbatim_disk_prefix(plain.clone()), plain);
    }
}
