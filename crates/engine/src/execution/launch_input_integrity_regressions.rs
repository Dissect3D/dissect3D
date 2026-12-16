use super::*;

static CAPTURE_CHANGED: AtomicBool = AtomicBool::new(false);

pub(in crate::execution::production_source::tests) fn change_captured_input(
    source: &ProductionAttemptSource,
    record: &DispatchRecord,
) {
    let resolved = source.captured(&record.resolved_json).unwrap();
    let input = &resolved.inputs["image"][0];
    let relative =
        RelativePath::parse(format!("inputs/data/{}.bin", input.input_id.as_str())).unwrap();
    let path = source.root.path_for_native_vfs(&relative);
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(hex(&Sha256::digest(&bytes)), input.sha256.as_str());
    bytes[0] ^= 1;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::metadata(&path).unwrap().permissions();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, permissions).unwrap();
    }
    #[cfg(windows)]
    std::fs::write(&path, &bytes).unwrap();
    assert!(source.root.open_immutable_input(&relative).is_ok());
    CAPTURE_CHANGED.store(true, Ordering::Release);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a managed runtime fixture archive and its exact interpreter version"]
#[expect(
    clippy::disallowed_methods,
    reason = "disposable Store inspected after shutdown"
)]
async fn changed_captured_input_after_dispatch_refuses_launch() {
    let origin = start_origin(Case::Quiet, fixture_interpreter()).await;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let held = Arc::new(AtomicBool::new(true));
    let provider = start_provider(
        store,
        &origin,
        bearer,
        Some(held.clone()),
        Some(change_captured_input),
    )
    .await;
    let client = &provider.client;
    assert_eq!(
        prepare_model(client, "models.prepare", "prepare-for-input-integrity").await["phase"],
        "activated"
    );
    let body = submit_body(client).await;
    let accepted = client
        .post(
            "/v1/jobs",
            "submit-before-input-change",
            body,
            StatusCode::CREATED,
        )
        .await;
    let job = format!("/v1/jobs/{}", accepted["job_id"].as_str().unwrap());
    observe_job(client, &job, |job| queued_with(job, HELD)).await;
    held.store(false, Ordering::Release);
    provider.handle.wake();
    let failed = settled(client, &job, &["queued", "running"]).await;
    assert!(CAPTURE_CHANGED.load(Ordering::Acquire));
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["outcome"]["code"], "worker_launch_failed");
    assert_eq!(failed["cleanup"]["status"], "confirmed");
    assert_eq!(failed["result_ids"], json!([]));
    provider.finish().await;
    let db = rusqlite::Connection::open_with_flags(
        path.join("metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let launches: i64 = db
        .query_row(
            "SELECT count(*) FROM job_attempts WHERE native_identity_json IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(launches, 0);
    assert_eq!(durable_counts(&path), (1, 0, 0));
}
