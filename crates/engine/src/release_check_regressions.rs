use super::*;

#[tokio::test]
async fn unwritable_cache_does_not_trigger_immediate_rechecks() {
    for (body, expected, interval) in [
        (
            "{}",
            UpdateCheckState::CheckFailed,
            Duration::from_secs(900),
        ),
        (
            r#"{"manifest_version":"1.0","channel":"stable","version":"0.1.0","release_notes_url":"https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.0","artifacts":{}}"#,
            UpdateCheckState::UpToDate,
            Duration::from_secs(86_400),
        ),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = Arc::new(
            OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData)
                .expect("root"),
        );
        root.ensure_private_directory(&RelativePath::parse("run").expect("run"))
            .expect("run directory");
        root.ensure_private_directory(&RelativePath::parse(ENGINE_CACHE_FILE).expect("cache"))
            .expect("block file replacement");
        let (url, ca, hits, server) = spawn_manifest_server(body.into(), Duration::ZERO).await;
        let checker = ReleaseChecker::new(
            root.clone(),
            ReleaseCheckConfig {
                current_version: "0.1.0".into(),
                host_target: current_target(),
                feed_url: url,
                opt_out: false,
                custom_ca_der: Some(ca),
                now_ms_override: None,
            },
        );
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(checker.clone().run_background(rx));
        tokio::time::timeout(Duration::from_secs(5), async {
            while checker.status().check_state == UpdateCheckState::Unchecked {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("first check");
        assert_eq!(checker.status().check_state, expected);
        assert!(read_cache_record(&root).is_none());
        tokio::time::sleep(Duration::from_millis(150)).await;
        stop.send(()).expect("stop");
        task.await.expect("shutdown");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "{expected:?}");
        // Exercise a second explicit attempt without sleeping through a full interval.
        assert_eq!(checker.refresh_once().await, interval);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        server.abort();
    }
}
