use super::*;

#[tokio::test]
async fn cold_local_import_rejects_missing_or_altered_components_even_with_a_warm_cache() {
    let fixture = fixture();
    let provided = tempfile::tempdir().unwrap();
    let set = Arc::new(DeploymentDir::open_external_local(provided.path(), &fixture.root).unwrap());
    let engine = AcquisitionEngine::with_source(
        fixture.root.clone(),
        fixture.store.clone(),
        AcquisitionSource::Local(set),
        AcquisitionConfig::default(),
        fixture.shutdown.subscribe(),
    );
    let original = b"known pinned blob";
    let declared = spec(original);
    let component = provided.path().join(&declared.sha256);
    assert_eq!(
        engine.acquire_blob_dedup(declared.clone(), None).await,
        Err(AcquisitionError::NotFound),
    );
    assert_eq!(
        engine
            .resolve_immutable_revision_once(
                &Url::parse("https://example.invalid").unwrap(),
                "publisher/model",
                "main",
                None,
            )
            .await,
        Err(AcquisitionError::InvalidSource),
    );
    std::fs::write(&component, b"short").unwrap();
    assert_eq!(
        engine.acquire_blob_dedup(declared.clone(), None).await,
        Err(AcquisitionError::LengthMismatch),
    );
    let altered = vec![b'X'; original.len()];
    std::fs::write(&component, &altered).unwrap();
    assert_eq!(
        engine.acquire_blob_dedup(declared.clone(), None).await,
        Err(AcquisitionError::DigestMismatch),
    );
    assert!(blob_files(&fixture).is_empty());
    std::fs::write(&component, original).unwrap();
    engine
        .acquire_blob_dedup(declared.clone(), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&component).unwrap(), original);
    assert_eq!(blob_files(&fixture), std::slice::from_ref(&declared.sha256));
    std::fs::write(&component, &altered).unwrap();
    assert_eq!(
        engine.acquire_blob_dedup(declared.clone(), None).await,
        Err(AcquisitionError::DigestMismatch),
    );
    assert_eq!(std::fs::read(&component).unwrap(), altered);
    std::fs::remove_file(&component).unwrap();
    assert_eq!(
        engine.acquire_blob_dedup(declared.clone(), None).await,
        Err(AcquisitionError::NotFound),
    );
    assert_eq!(blob_files(&fixture), [declared.sha256]);
}

#[test]
fn offline_set_path_excludes_engine_managed_directories() {
    let fixture = fixture();
    let path = fixture.root.path().join("external-set");
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        DeploymentDir::open_external_local(&path, &fixture.root),
        Err(dissect3d_platform::PlatformError::InvalidPath),
    ));
}
