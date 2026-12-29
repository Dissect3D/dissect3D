use super::*;

#[test]
fn default_cleanup_is_retryable_and_preserves_results_and_identity() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("data"), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let mut db = schema::open_database(&root, &CorePolicy::default()).unwrap();
    db.execute_batch("
        INSERT INTO credentials VALUES('client','enrollment',zeroblob(32),'cli','core-v1',1,NULL);
        INSERT INTO captured_inputs(input_id,client_id,media_type,byte_length,sha256,completed_at_ms,expires_at_ms)
        VALUES('inp_0123456789abcdef0123456789abcdef','client','image/png',1,zeroblob(32),1,9223372036854775807);
        INSERT INTO storage_delete_claims VALUES('input','test','token',1);
    ").unwrap();
    let input =
        RelativePath::parse("inputs/data/inp_0123456789abcdef0123456789abcdef.bin").unwrap();
    let result =
        RelativePath::parse("results/objects/art_0123456789abcdef0123456789abcdef").unwrap();
    root.write_atomic(&input, b"i").unwrap();
    root.write_atomic(&result, b"result").unwrap();
    let state = |db: &Connection| {
        db.query_row(
        "SELECT installation_id, (SELECT revoked_at_ms FROM credentials), (SELECT count(*) FROM captured_inputs) FROM engine_identity",
        [],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,i64>(2)?))
    ).unwrap()
    };
    let before = state(&db);
    assert!(matches!(
        run(&root, &mut db, false, true),
        Err(CoreError::Busy)
    ));
    assert_eq!(state(&db), before);
    db.execute("DELETE FROM storage_delete_claims", []).unwrap();
    run(&root, &mut db, false, false).unwrap();
    assert_eq!(state(&db), before);
    run(&root, &mut db, false, true).unwrap();
    let after = state(&db);
    assert_eq!(before.0, after.0);
    assert!(after.1.is_some());
    assert_eq!(after.2, 0);
    assert!(!root.path().join(input.as_str()).exists());
    run(&root, &mut db, false, true).unwrap();
    assert_eq!(state(&db), after);
    assert_eq!(root.read_file(&result, 64).unwrap(), b"result");
}

#[test]
fn a_failed_tree_sweep_keeps_the_retry_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("data"), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let mut db = schema::open_database(&root, &CorePolicy::default()).unwrap();
    let bytes = b"inventory";
    let key = digest_hex(&Sha256::digest(bytes).into());
    let blob = RelativePath::parse(format!("blobs/sha256/{key}")).unwrap();
    root.write_atomic(&blob, bytes).unwrap();
    db.execute("INSERT INTO prepared_blobs VALUES(?1,9,1)", [&key])
        .unwrap();
    let target = crate::domain::preparation::ResolvedPreparationTarget::Runtime {
        runtime_id: "rtp_example".into(),
    };
    db.execute(
        "INSERT INTO prepared_realizations VALUES('rel_a','runtime','rtp_example',?1,?2)",
        [serde_json::to_string(&target).unwrap(), "1".repeat(64)],
    )
    .unwrap();
    db.execute("INSERT INTO prepared_blob_refs VALUES('rel_a',?1)", [&key])
        .unwrap();
    db.execute_batch(
        "INSERT INTO prepared_realizations
            SELECT 'rel_old',target_kind,target_id,target_json,sha256 FROM prepared_realizations;
         INSERT INTO prepared_blob_refs SELECT 'rel_old',sha256 FROM prepared_blob_refs;
         INSERT INTO active_installations VALUES('runtime','rtp_example','rel_a',1);",
    )
    .unwrap();
    run(&root, &mut db, false, false).unwrap();
    let path = crate::preparation::installation_path(&target, "rel_a").unwrap();
    // Simulate a replacement between preflight and removal. A file is never a tree.
    root.write_atomic(&path, b"foreign").unwrap();
    assert!(run(&root, &mut db, false, true).is_err());
    let active: i64 = db
        .query_row("SELECT count(*) FROM active_installations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(active, 0);
    assert_eq!(root.read_file(&path, 64).unwrap(), b"foreign");
    assert_eq!(root.read_file(&blob, 64).unwrap(), bytes);
    root.remove_file(&path).unwrap();
    run(&root, &mut db, false, false).unwrap();
    run(&root, &mut db, false, true).unwrap();
    assert!(!root.path().join(blob.as_str()).exists());
}
