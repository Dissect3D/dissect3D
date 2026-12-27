use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a managed CPython archive and its exact interpreter version"]
async fn stopped_model_removal_preserves_authenticated_download_and_export() {
    let interpreter = fixture_interpreter();
    let (wheel, _) = wheel(Case::Quiet);
    let local_files = [interpreter.1.as_slice(), wheel.as_slice(), WEIGHTS];
    let set_dir = tempfile::tempdir().unwrap();
    for bytes in local_files {
        std::fs::write(set_dir.path().join(hex(&Sha256::digest(bytes))), bytes).unwrap();
    }
    let local_set = Arc::new(dissect3d_platform::DeploymentDir::open(set_dir.path()).unwrap());
    let mut origin = start_origin(Case::Quiet, interpreter.clone()).await;
    origin.server.abort();
    assert!((&mut origin.server).await.unwrap_err().is_cancelled());

    let engine_dir = tempfile::tempdir().unwrap();
    let data_root = engine_dir.path().join("engine");
    let root = OwnedRoot::create_private(&data_root, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let service = start_provider_with_local_set(
        store,
        &origin,
        bearer.clone(),
        None,
        None,
        Some(local_set.clone()),
    )
    .await;
    let client = &service.client;
    let request = submit_body(client).await;
    let active = prepare_model(client, "models.prepare", "before-removal").await;
    assert_eq!(active["phase"], "activated");
    let weights_path = set_dir.path().join(hex(&Sha256::digest(WEIGHTS)));
    std::fs::write(&weights_path, vec![0; WEIGHTS.len()]).unwrap();
    let refused = prepare_model(client, "models.prepare", "altered-local-weight").await;
    assert_eq!(refused["state"], "failed", "{refused}");
    assert_eq!(refused["error"], "integrity_check_failed", "{refused}");
    let verified = prepare_model(client, "models.verify", "preserved-installation").await;
    assert_eq!(verified["phase"], "verified", "{verified}");
    assert_eq!(
        verified["active_realization_id"],
        active["active_realization_id"]
    );
    let job = client
        .post(
            "/v1/jobs",
            "before-removal",
            request.clone(),
            StatusCode::CREATED,
        )
        .await;
    let job_id = job["job_id"].as_str().unwrap();
    let terminal = settled(
        client,
        &format!("/v1/jobs/{job_id}"),
        &["queued", "running", "cancel_requested"],
    )
    .await;
    assert_eq!(terminal["state"], "succeeded", "{terminal}");
    assert_eq!(terminal["cleanup"]["status"], "confirmed");
    assert_eq!(
        std::fs::read(&weights_path).unwrap(),
        vec![0; WEIGHTS.len()]
    );
    std::fs::write(weights_path, WEIGHTS).unwrap();
    let result_id = terminal["result_ids"][0].as_str().unwrap();
    let manifest_route = format!("/v1/results/{result_id}/manifest");
    let manifest = client.get(&manifest_route).await;
    let export = tempfile::tempdir().unwrap();
    let mut exported = Vec::new();
    for (index, file) in manifest["files"].as_array().unwrap().iter().enumerate() {
        let bytes = download(client, file).await;
        let destination = export.path().join(format!("artifact-{index}"));
        std::fs::write(&destination, &bytes).unwrap();
        exported.push((destination, bytes));
    }
    assert!(!exported.is_empty());

    let open_root = || OwnedRoot::open(&data_root, RootPurpose::EngineData).unwrap();
    let model_id = &origin.catalog.model(MODEL).unwrap().id;
    assert_eq!(
        crate::remove_installation(open_root(), "model", model_id, false),
        Err(crate::CoreError::Platform(
            dissect3d_platform::PlatformError::Busy
        ))
    );
    service.finish().await;
    // The in-process provider drains attempts before its detached controller
    // drops the Store. The authority lease confirms that final handoff.
    let remove_after_stop = || async {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match crate::remove_installation(open_root(), "model", model_id, true) {
                Err(crate::CoreError::Platform(dissect3d_platform::PlatformError::Busy))
                    if Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                outcome => break outcome.unwrap(),
            }
        }
    };
    let removed = remove_after_stop().await;
    assert_eq!(removed["blocked"], false, "{removed}");
    assert!(
        removed["reclaimed_bytes"].as_u64().unwrap() > 0,
        "{removed}"
    );

    let root = open_root();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let reopened =
        start_provider_with_local_set(store, &origin, bearer, None, None, Some(local_set)).await;
    let refusal = reopened
        .client
        .post("/v1/jobs", "after-removal", request, StatusCode::CONFLICT)
        .await;
    assert_eq!(refusal["error"]["code"], "not_prepared", "{refusal}");
    assert_eq!(reopened.client.get(&manifest_route).await, manifest);
    for (file, (destination, original)) in
        manifest["files"].as_array().unwrap().iter().zip(exported)
    {
        assert_eq!(download(&reopened.client, file).await, original);
        assert_eq!(std::fs::read(destination).unwrap(), original);
    }
    let fresh = prepare_model(&reopened.client, "models.prepare", "after-removal").await;
    assert_eq!(fresh["phase"], "activated", "{fresh}");
    assert_ne!(
        fresh["active_realization_id"],
        active["active_realization_id"]
    );
    for bytes in local_files {
        assert_eq!(
            std::fs::read(set_dir.path().join(hex(&Sha256::digest(bytes)))).unwrap(),
            bytes
        );
    }
    reopened.finish().await;
    assert_eq!(remove_after_stop().await["blocked"], false);
    engine_dir.close().unwrap();
}

async fn download(client: &TestClient, file: &Value) -> Vec<u8> {
    let artifact = file["artifact_id"].as_str().unwrap();
    let response = client
        .request(Method::GET, &format!("/v1/artifacts/{artifact}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.bytes().await.unwrap();
    assert_eq!(file["sha256"], hex(&Sha256::digest(&bytes)));
    assert_eq!(file["byte_length"], bytes.len() as u64);
    bytes.to_vec()
}
