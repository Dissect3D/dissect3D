use super::*;

#[test]
fn sidecar_paths_isolate_custom_profiles_and_keep_client_json_siblings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let standard = dir.path().join("client.json");
    assert_eq!(
        sidecar_preferences_path(&standard),
        dir.path().join("update-preferences.json")
    );
    assert_eq!(
        sidecar_cache_path(&standard),
        dir.path().join("update-check-cache.json")
    );

    let custom = dir.path().join("other.json");
    assert_eq!(
        sidecar_preferences_path(&custom),
        dir.path()
            .join("other.json.state")
            .join("update-preferences.json")
    );
    assert_eq!(
        sidecar_cache_path(&custom),
        dir.path()
            .join("other.json.state")
            .join("update-check-cache.json")
    );
}

#[test]
fn sidecar_preferences_leave_client_json_untouched_and_validate_semver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.json");
    fs::write(&config, b"{\"preferences\":{\"output\":\"human\"}}").expect("write client.json");
    let original = fs::read(&config).expect("read original");

    let defaults = effective_update_preferences(&config, false).expect("defaults");
    assert_eq!(defaults[0].1, serde_json::json!(true));
    assert_eq!(defaults[0].2.as_str(), "default");
    assert_eq!(defaults[1].1, serde_json::Value::Null);
    assert!(!sidecar_preferences_path(&config).exists());

    assert!(set_update_preference(&config, "skipped_update_version", "0.1.1-rc.1").is_err());
    assert!(set_update_preference(&config, "update_check", "maybe").is_err());

    set_update_preference(&config, "update_check", "false").expect("set update_check");
    set_update_preference(&config, "skipped_update_version", "0.1.1").expect("set skip");
    let from_cfg = effective_update_preferences(&config, false).expect("from cfg");
    assert_eq!(from_cfg[0].1, serde_json::json!(false));
    assert_eq!(from_cfg[0].2.as_str(), "configuration");
    assert_eq!(from_cfg[1].1, serde_json::json!("0.1.1"));
    assert_eq!(from_cfg[1].2.as_str(), "configuration");

    let from_env = effective_update_preferences(&config, true).expect("from env");
    assert_eq!(from_env[0].2.as_str(), "environment");

    unset_update_preference(&config, "skipped_update_version").expect("unset skip");
    let after_unset = effective_update_preferences(&config, false).expect("after unset");
    assert_eq!(after_unset[1].1, serde_json::Value::Null);
    assert_eq!(after_unset[1].2.as_str(), "default");
    assert_eq!(after_unset[0].1, serde_json::json!(false));
    assert_eq!(after_unset[0].2.as_str(), "configuration");

    unset_update_preference(&config, "update_check").expect("unset update_check");
    assert!(
        !sidecar_preferences_path(&config).exists(),
        "removing the last preference removes the sidecar file"
    );
    let restored = effective_update_preferences(&config, false).expect("restored defaults");
    assert_eq!(restored[0].1, serde_json::json!(true));
    assert_eq!(restored[0].2.as_str(), "default");
    assert_eq!(fs::read(&config).expect("client.json unchanged"), original);
}

#[test]
fn custom_profile_sidecar_uses_owner_private_state_dir_compatible_with_profile_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let custom = dir.path().join("other.json");
    fs::write(&custom, b"{}").expect("write other.json");

    // Preferences can be the first operation to create the private state directory.
    set_update_preference(&custom, "skipped_update_version", "0.1.1").expect("set skip");
    let prefs = effective_update_preferences(&custom, false).expect("read custom prefs");
    assert_eq!(prefs[0].1, serde_json::json!(true));
    assert_eq!(
        prefs[0].2.as_str(),
        "default",
        "unconfigured update_check stays default when only skipped_update_version is set"
    );
    assert_eq!(prefs[1].1, serde_json::json!("0.1.1"));
    assert_eq!(prefs[1].2.as_str(), "configuration");

    // The profile must accept the directory created by the preferences writer.
    let profile = crate::connection::Profile::open(&custom).expect("Profile::open succeeds");
    assert!(profile.load().expect("load credential").is_none());
}

#[test]
fn cached_update_available_reevaluates_to_up_to_date_after_upgrade() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.json");
    let record = UpdateCacheRecord {
        schema_version: "1.0".to_owned(),
        check_state: "update_available".to_owned(),
        channel: "stable".to_owned(),
        checked_at_ms: 1_798_156_800_000,
        target: Some("windows-x86_64".to_owned()),
        latest_version: Some("0.1.1".to_owned()),
        release_notes_url: Some(
            "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1".to_owned(),
        ),
    };
    write_cache_file_locked(&config, &record).expect("write cache");

    let rt_upgraded = UpdateCheckRuntime {
        current_version: "0.1.1".to_owned(),
        host_target: "windows-x86_64".to_owned(),
        host_os: "windows".to_owned(),
        feed_url: DEFAULT_MANIFEST_URL.to_owned(),
        no_update_check_env: false,
        install_root: None,
        custom_ca_der: None,
        now_ms: 1_798_156_900_000,
    };
    let result = check_updates_with_runtime(&config, false, &rt_upgraded)
        .map_err(|error| error.category)
        .expect("re-evaluated cached check");
    assert_eq!(result["check_state"], "up_to_date");
    assert!(result.get("upgrade_guidance").is_none());
}

#[test]
fn concurrent_cache_writers_serialize_cleanly_under_profile_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.json");
    let mut handles = Vec::new();
    for i in 0..8u64 {
        let cfg = config.clone();
        handles.push(std::thread::spawn(move || {
            let record = UpdateCacheRecord {
                schema_version: "1.0".to_owned(),
                check_state: "update_available".to_owned(),
                channel: "stable".to_owned(),
                checked_at_ms: 1_798_156_800_000 + i,
                target: Some("windows-x86_64".to_owned()),
                latest_version: Some("0.1.1".to_owned()),
                release_notes_url: Some(
                    "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1".to_owned(),
                ),
            };
            write_cache_file_locked(&cfg, &record)
        }));
    }
    let mut successes = 0usize;
    for handle in handles {
        if handle.join().expect("thread join").is_ok() {
            successes += 1;
        }
    }
    assert!(successes >= 1);
    let final_cache = read_cache_file(&config).expect("final cache is valid JSON");
    assert_eq!(final_cache.latest_version.as_deref(), Some("0.1.1"));
}

#[test]
fn tty_hint_respects_skip_dev_opt_out_and_reuses_fresh_engine_info() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.json");
    let install_root = dir.path().join("install");
    fs::create_dir_all(&install_root).expect("install root");
    fs::write(
        install_root.join("install.json"),
        br#"{"schema_version":"1.0","version":"0.1.0","install_source":"install_script"}"#,
    )
    .expect("write install.json");

    let rt = UpdateCheckRuntime {
        current_version: "0.1.0".to_owned(),
        host_target: "windows-x86_64".to_owned(),
        host_os: "windows".to_owned(),
        feed_url: DEFAULT_MANIFEST_URL.to_owned(),
        no_update_check_env: false,
        install_root: Some(install_root),
        custom_ca_der: None,
        now_ms: 1_798_156_900_000,
    };

    // An empty cache produces no hint.
    assert_eq!(compute_tty_hint(&config, &rt, None), None);

    // Reuse fresh authenticated engine info with original timestamp.
    let engine_status = UpdateStatus {
        check_state: UpdateCheckState::UpdateAvailable,
        channel: "stable".to_owned(),
        latest_version: Some("0.1.1".to_owned()),
        checked_at_ms: Some(1_798_156_800_000),
        release_notes_url: Some(
            "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1".to_owned(),
        ),
    };
    let hint = compute_tty_hint(&config, &rt, Some(&engine_status)).expect("fresh hint");
    assert_eq!(
        hint,
        "Update available: Dissect3D 0.1.1 (current 0.1.0). Run: irm https://dissect3d.com/install.ps1 | iex"
    );

    // Subsequent run reads cached result without engine info.
    assert_eq!(compute_tty_hint(&config, &rt, None), Some(hint));

    // Skipping 0.1.1 suppresses hint.
    set_update_preference(&config, "skipped_update_version", "0.1.1").expect("skip 0.1.1");
    assert_eq!(compute_tty_hint(&config, &rt, None), None);

    // Malformed sidecar is non-fatal and suppresses hint.
    fs::write(sidecar_preferences_path(&config), b"{").expect("corrupt sidecar");
    assert_eq!(compute_tty_hint(&config, &rt, None), None);
}
