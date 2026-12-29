use dissect3d_platform::{INSTALLATION_LOCK_FILE, InstallationLock, PlatformError};
use std::fs;

#[test]
fn unmanaged_source_directory_is_a_noop_and_creates_no_lock_file() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bin_dir = temp.path().join("target").join("debug");
    fs::create_dir_all(&bin_dir).expect("create bin dir");

    let guard = InstallationLock::shared_for_deployment(&bin_dir).expect("unmanaged guard");
    assert!(!guard.is_locked());
    assert!(
        !temp
            .path()
            .join("target")
            .join(INSTALLATION_LOCK_FILE)
            .exists()
    );
}

#[test]
fn managed_deployment_enforces_shared_vs_exclusive_contention() {
    let temp = tempfile::tempdir().expect("tempdir");
    let install_root = temp.path().join("Dissect3D");
    let bin_dir = install_root.join("bin");
    fs::create_dir_all(&bin_dir).expect("create managed bin dir");
    fs::write(
        install_root.join("install.json"),
        br#"{"schema_version":"1.0","version":"0.1.0","install_source":"inno_setup","installed_at":"2026-12-29T00:00:00Z"}"#,
    )
    .expect("write install receipt");

    // Multiple engines can hold shared locks concurrently (e.g. different data roots).
    let shared_one = InstallationLock::shared_for_deployment(&bin_dir).expect("first shared lock");
    let shared_two = InstallationLock::shared_for_deployment(&bin_dir).expect("second shared lock");
    assert!(shared_one.is_locked());
    assert!(shared_two.is_locked());

    // Installer/uninstaller exclusive lock must fail with Busy while any engine holds shared lock.
    assert_eq!(
        InstallationLock::exclusive(&install_root).err(),
        Some(PlatformError::Busy)
    );

    drop(shared_one);
    assert_eq!(
        InstallationLock::exclusive(&install_root).err(),
        Some(PlatformError::Busy)
    );

    // Once all engines stop, exclusive maintenance lock succeeds and blocks new engine starts.
    drop(shared_two);
    let exclusive = InstallationLock::exclusive(&install_root).expect("exclusive maintenance lock");
    assert!(exclusive.is_locked());
    assert_eq!(
        InstallationLock::shared_for_deployment(&bin_dir).err(),
        Some(PlatformError::Busy)
    );
    assert_eq!(
        InstallationLock::exclusive(&install_root).err(),
        Some(PlatformError::Busy)
    );

    // After maintenance completes, engine startup succeeds again and lock file remains persistent.
    drop(exclusive);
    let reopened = InstallationLock::shared_for_deployment(&bin_dir).expect("reacquire shared");
    assert!(reopened.is_locked());
    assert!(install_root.join(INSTALLATION_LOCK_FILE).is_file());
}
