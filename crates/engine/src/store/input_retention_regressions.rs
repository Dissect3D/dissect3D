use super::*;

#[test]
fn retention_defaults_only_when_the_database_is_initialized() {
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("new");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Days(30)));
    let preview = Store::preview_input_retention(
        OwnedRoot::open(&path, RootPurpose::EngineData).unwrap(),
        Some(InputRetention::Days(7)),
    )
    .unwrap();
    assert_eq!(preview.current, InputRetention::Days(30));
    assert_eq!((preview.eligible_captures, preview.eligible_bytes), (0, 0));
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Days(30)));
    assert_eq!(
        Store::set_input_retention(&root, InputRetention::Keep),
        Err(CoreError::Platform(PlatformError::Busy))
    );
    drop(store);

    // Reproduce the persisted shape of an existing database predating this policy.
    root.remove_durable(&RelativePath::parse("input-retention.json").unwrap())
        .unwrap();
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Keep));
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Keep));
    assert!(matches!(
        root.file_metadata(&RelativePath::parse("input-retention.json").unwrap()),
        Err(PlatformError::NotFound)
    ));
    drop(store);

    Store::set_input_retention(&root, InputRetention::Days(7)).unwrap();
    assert_eq!(
        Store::set_input_retention(&root, InputRetention::Days(0)),
        Err(CoreError::Conflict)
    );
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Days(7)));
    root.write_atomic(&RelativePath::parse("input-retention.json").unwrap(), b"{")
        .unwrap();
    assert_eq!(Store::input_retention(&root), Err(CoreError::InvalidStore));
    Store::set_input_retention(&root, InputRetention::Keep).unwrap();
    assert_eq!(Store::input_retention(&root), Ok(InputRetention::Keep));
}

#[test]
fn retention_honors_references_and_pins_and_resumes_an_interrupted_removal() {
    const JOB: &str = "job_11111111111111111111111111111111";
    let mut fixture = InputFixture::new();
    let captured = fixture.capture(b"captured retry input");
    let input = &captured.identity.input_id;
    let capture_time = i64::try_from(captured.completed_at_ms.get()).unwrap();
    let due = capture_time + 30 * UPLOAD_TTL_MS;
    let db = Connection::open(fixture.root_path.join(DATABASE_NAME)).unwrap();
    db.execute(
        "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
         VALUES(?1,?2,1,?3,'{}','verified')",
        rusqlite::params![JOB, fixture.context.client_id.as_str(), capture_time],
    )
    .unwrap();
    db.execute(
        "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
         VALUES(?1,1,'queued','queued','pending',?2)",
        rusqlite::params![JOB, capture_time],
    )
    .unwrap();
    db.execute(
        "INSERT INTO job_inputs(job_id,input_id) VALUES(?1,?2)",
        rusqlite::params![JOB, input.as_str()],
    )
    .unwrap();
    assert!(
        fixture
            .store()
            .claim_input_cleanup_at(due)
            .unwrap()
            .is_empty()
    );
    let preview = |requested| retention::preview(&db, InputRetention::Days(30), requested).unwrap();
    assert_eq!(preview(InputRetention::Days(30)).active_job_captures, 1);
    db.execute(
        "UPDATE job_execution SET state='failed',phase='failed',cleanup_status='fault' WHERE job_id=?1",
        [JOB],
    )
    .unwrap();
    assert!(
        fixture
            .store()
            .claim_input_cleanup_at(due)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        preview(InputRetention::Days(30)).unconfirmed_cleanup_captures,
        1
    );
    db.execute(
        "UPDATE job_execution SET cleanup_status='confirmed' WHERE job_id=?1",
        [JOB],
    )
    .unwrap();
    let eligible = preview(InputRetention::Days(30));
    assert_eq!(eligible.eligible_captures, 1);
    assert_eq!(eligible.eligible_bytes, captured.identity.byte_length);
    assert_eq!(preview(InputRetention::Keep).eligible_captures, 0);
    let pins = fixture
        .store()
        .pin_verified_inputs(fixture.context.clone(), vec![input.clone()])
        .unwrap();
    assert!(
        fixture
            .store()
            .claim_input_cleanup_at(due)
            .unwrap()
            .is_empty()
    );
    drop(pins);

    let pending = fixture.store().claim_input_cleanup_at(due).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(&pending[0].input_id, input);
    let path = RelativePath::parse(format!("inputs/data/{}.bin", input.as_str())).unwrap();
    fixture.root.remove_durable(&path).unwrap();
    // An audit that started before the claim can report the now-missing file.
    fixture.store().mark_job_input_fault(input.clone()).unwrap();
    drop(fixture.store.take());
    Store::set_input_retention(&fixture.root, InputRetention::Keep).unwrap();
    let preview = Store::preview_input_retention(
        OwnedRoot::open(&fixture.root_path, RootPurpose::EngineData).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(preview.requested, InputRetention::Keep);
    assert_eq!(preview.eligible_captures, 0);
    assert_eq!(preview.pending_deletion_captures, 1);
    fixture.restart();
    let resumed = fixture.store().claim_input_cleanup_at(due).unwrap();
    assert_eq!(resumed, pending);
    fixture
        .store()
        .confirm_input_cleanup(resumed[0].clone())
        .unwrap();
    assert!(
        fixture
            .store()
            .claim_input_cleanup_at(due)
            .unwrap()
            .is_empty()
    );
    assert!(!fixture.store().input_file_known(input.clone()).unwrap());
    assert!(matches!(
        fixture
            .store()
            .pin_verified_inputs(fixture.context.clone(), vec![input.clone()]),
        Err(CoreError::DataDeleted)
    ));
    let persisted: (String, String, String, i64) = db
        .query_row(
            "SELECT e.state,c.cleanup_state,j.storage_status,e.snapshot_revision FROM job_execution e
             JOIN jobs j USING(job_id) JOIN job_inputs ji USING(job_id) JOIN captured_inputs c USING(input_id)
             WHERE e.job_id=?1",
            [JOB],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        persisted,
        ("failed".into(), "deleted".into(), "verified".into(), 1)
    );
}
