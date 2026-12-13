use super::*;

#[tokio::test]
async fn sweeps_preparation_staging_before_serving_readiness() {
    let tmp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&tmp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let stage = RelativePath::parse("staging/prep/op_crash/fragment").unwrap();
    root.write_atomic(&stage, b"unfinished").unwrap();
    let untouched = RelativePath::parse("installations/models/fixture/active/asset").unwrap();
    root.write_atomic(&untouched, b"active").unwrap();

    crate::preparation::recovery::sweep_before_readiness(Arc::new(root))
        .await
        .unwrap();

    let root = OwnedRoot::open(&tmp.path().join("engine"), RootPurpose::EngineData).unwrap();
    assert!(matches!(
        root.open_read_only(&stage),
        Err(PlatformError::NotFound)
    ));
    assert_eq!(
        std::fs::read(root.path_for_native_vfs(&untouched)).unwrap(),
        b"active"
    );
}
#[tokio::test]
async fn http_failure_is_observed_without_a_shutdown_request() {
    let mut http = tokio::spawn(async { Err(HttpError::Accept) });
    let end = tokio::time::timeout(
        Duration::from_secs(1),
        supervise_http(std::future::pending(), &mut http),
    )
    .await
    .unwrap();
    assert!(matches!(end, LifetimeEnd::HttpEnded));
}

#[tokio::test]
async fn invalid_deployment_pin_fails_before_readiness_with_safe_diagnostics() {
    let tmp = tempfile::tempdir().unwrap();
    let deployment = tmp.path().join("catalog-deployment");
    std::fs::create_dir(&deployment).unwrap();
    std::fs::write(
        deployment.join(crate::support::intake::CATALOG_PIN_FILE),
        b"untrusted-pin-sentinel",
    )
    .unwrap();
    let data_root = tmp.path().join("engine");

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        run_engine_with_deployment(&data_root, Some(&deployment), ResourceMonitor::disabled()),
    )
    .await;
    assert_eq!(
        result.expect("invalid catalog pin must refuse startup"),
        Err(StartupError::Discovery)
    );

    assert!(!data_root.join(DISCOVERY_FILE).exists());
    for entry in std::fs::read_dir(&data_root).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.to_string_lossy().starts_with("metadata.sqlite3"));
    }
    let diagnostics = std::fs::read(data_root.join("run/diagnostics.json")).unwrap();
    let records: Vec<serde_json::Value> = serde_json::from_slice(&diagnostics).unwrap();
    let [record] = records.as_slice() else {
        panic!("expected one startup diagnostic");
    };
    let timestamp = record["timestamp_ms"].as_u64().unwrap();
    assert_eq!(
        *record,
        serde_json::json!({
            "timestamp_ms": timestamp,
            "phase": "discovery",
            "code": "discovery_unavailable",
            "correlation_id": null
        })
    );
}
