use super::*;
use dissect3d_platform::RootPurpose;

struct Fixture {
    _parent: tempfile::TempDir,
    root: OwnedRoot,
    db: Connection,
    _lease: AuthorityLease,
}

impl Fixture {
    fn new() -> Self {
        let parent = tempfile::tempdir().unwrap();
        let root =
            OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData)
                .unwrap();
        let lease = AuthorityLease::acquire(&root).unwrap();
        let db = crate::store::schema::open_database(&root, &CorePolicy::default()).unwrap();
        Self {
            _parent: parent,
            root,
            db,
            _lease: lease,
        }
    }

    fn install(&self, target: ResolvedPreparationTarget, realization: &str) -> RelativePath {
        let (kind, id) = target.key();
        self.db
            .execute(
                "INSERT INTO prepared_realizations VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params![
                    realization,
                    kind,
                    id,
                    serde_json::to_string(&target).unwrap(),
                    "1".repeat(64)
                ],
            )
            .unwrap();
        self.db
            .execute(
                "INSERT INTO active_installations VALUES(?1,?2,?3,1)",
                [kind, id, realization],
            )
            .unwrap();
        let destination = installation_path(&target, realization).unwrap();
        self.publish(&destination, b"content");
        destination
    }

    fn publish(&self, destination: &RelativePath, bytes: &[u8]) {
        use dissect3d_platform::preparation_files::publish_immutable_dir;
        let staged = RelativePath::parse("staging/prep/op_fixture").unwrap();
        let file = RelativePath::parse("staging/prep/op_fixture/content").unwrap();
        self.root.write_recovery_record(&file, bytes).unwrap();
        publish_immutable_dir(&self.root, &staged, destination).unwrap();
    }

    fn blob(&self, data: &[u8], references: &[&str]) -> String {
        let digest: String = Sha256::digest(data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut writer = self.root.begin_blob(&digest, data.len() as u64).unwrap();
        writer.write_chunk(data).unwrap();
        writer.finish().unwrap();
        self.db
            .execute(
                "INSERT INTO prepared_blobs VALUES(?1,?2,1)",
                rusqlite::params![digest, i64::try_from(data.len()).unwrap()],
            )
            .unwrap();
        for reference in references {
            self.db
                .execute(
                    "INSERT INTO prepared_blob_refs VALUES(?1,?2)",
                    [*reference, digest.as_str()],
                )
                .unwrap();
        }
        digest
    }

    fn remove(&mut self, kind: &str, id: &str, apply: bool) -> Value {
        super::remove(&self.root, &mut self.db, kind, id, apply).unwrap()
    }
}

fn model(model: &str, runtime: &str) -> ResolvedPreparationTarget {
    ResolvedPreparationTarget::Model {
        model_id: model.into(),
        runtime_id: runtime.into(),
        variant: Some("default".into()),
    }
}

#[test]
fn offline_preview_requires_exclusive_authority_and_preserves_session_history() {
    let f = Fixture::new();
    f.install(model("mdl_first", "rtp_a"), "rel_first");
    let open = || OwnedRoot::open(f.root.path(), RootPurpose::EngineData).unwrap();
    assert!(matches!(
        remove_installation(open(), "model", "mdl_first", false),
        Err(CoreError::Platform(PlatformError::Busy))
    ));
    let session =
        f.db.query_row("SELECT instance_id FROM service_sessions", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap();
    let Fixture {
        _parent,
        root,
        db,
        _lease,
    } = f;
    drop(db);
    drop(_lease);
    let open = || OwnedRoot::open(root.path(), RootPurpose::EngineData).unwrap();
    assert_eq!(
        remove_installation(open(), "model", "mdl_first", false).unwrap()["active"],
        true
    );
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let db = crate::store::schema::open_for_maintenance(
        &root,
        &CorePolicy::default(),
        &crate::store::migrations::Plan::default(),
    )
    .unwrap();
    let sessions: (i64, String, String) = db
        .query_row(
            "SELECT count(*),instance_id,termination FROM service_sessions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(sessions, (1, session, "active".into()));
    drop(db);
    drop(_lease);
    let removed = remove_installation(open(), "model", "mdl_first", true).unwrap();
    assert_eq!(removed["reclaimed_bytes"], 7);
}

#[test]
fn removal_resumes_from_inactive_rows_and_keeps_shared_blobs_and_external_results() {
    let mut f = Fixture::new();
    let path = f.install(model("mdl_first", "rtp_a"), "rel_first");
    let other = f.install(model("mdl_second", "rtp_a"), "rel_second");
    let shared = f.blob(b"shared", &["rel_first", "rel_second"]);
    let dedicated = f.blob(b"dedicated", &["rel_first"]);
    let result = RelativePath::parse("results/export.obj").unwrap();
    f.root.write_atomic(&result, b"mesh").unwrap();
    let preview = f.remove("model", "mdl_first", false);
    assert_eq!(preview["reclaimable_bytes"], 16);
    assert_eq!(preview["active"], true);
    assert_eq!(f.root.reclaim_installation(&path, false).unwrap(), 7);

    // Model a crash after the deactivation transaction, before the file sweep.
    f.db.execute(
        "DELETE FROM active_installations WHERE target_id='mdl_first'",
        [],
    )
    .unwrap();
    let applied = f.remove("model", "mdl_first", true);
    assert_eq!(applied["blocked"], false);
    assert_eq!(applied["reclaimed_bytes"], 16);
    assert_eq!(f.root.reclaim_installation(&other, false).unwrap(), 7);
    assert_eq!(f.root.reclaim_blob(&shared, false).unwrap(), 6);
    assert_eq!(f.root.reclaim_blob(&dedicated, false).unwrap(), 0);
    assert_eq!(f.root.read_file(&result, 8).unwrap(), b"mesh");
    assert_eq!(f.remove("model", "mdl_first", true)["reclaimed_bytes"], 0);
    let retained: i64 =
        f.db.query_row("SELECT count(*) FROM prepared_blob_refs", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(retained, 3);
    assert_eq!(f.remove("model", "mdl_second", true)["reclaimed_bytes"], 13);
}

#[test]
fn runtime_removal_preserves_active_dependents_and_handles_both_layouts() {
    let mut f = Fixture::new();
    let runtime = ResolvedPreparationTarget::Runtime {
        runtime_id: "rtp_a".into(),
    };
    let current = f.install(runtime.clone(), "rel_runtime");
    let legacy = legacy_installation_path(&runtime, "rel_runtime").unwrap();
    f.publish(&legacy, b"old");
    f.install(model("mdl_first", "rtp_a"), "rel_first");
    let blocked = f.remove("runtime", "rtp_a", true);
    assert_eq!(blocked["blockers"], json!(["active_model_dependency"]));
    assert_eq!(f.root.reclaim_installation(&current, false).unwrap(), 7);
    assert_eq!(f.remove("model", "mdl_first", true)["blocked"], false);
    assert_eq!(f.remove("runtime", "rtp_a", true)["reclaimed_bytes"], 10);
    assert_eq!(f.root.reclaim_installation(&legacy, false).unwrap(), 0);
}

#[test]
fn queued_resolution_and_terminal_cleanup_hold_protect_the_target() {
    let mut f = Fixture::new();
    let path = f.install(model("mdl_first", "rtp_a"), "rel_first");
    f.db.execute_batch(
        "INSERT INTO credentials VALUES('owner','enroll',zeroblob(32),'cli','core-v1',1,NULL);
         INSERT INTO jobs VALUES('job','owner',1,1,
             '{\"selection\":{\"support_id\":\"mdl_first\",\"runtime_id\":\"rtp_a\"}}','verified');",
    ).unwrap();
    assert_eq!(
        f.remove("model", "mdl_first", true)["blockers"],
        json!(["active_jobs"])
    );
    f.db.execute_batch(
        "INSERT INTO service_sessions VALUES('inst',1,NULL,'active');
         INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
             VALUES('job',1,'failed','failed','fault',1);
         INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,dispatched_at_ms,cleanup_status)
             VALUES('attempt','job','inst','session','grant',1,'fault');",
    ).unwrap();
    assert_eq!(
        f.remove("model", "mdl_first", true)["blockers"],
        json!(["cleanup_unconfirmed"])
    );
    assert_eq!(f.root.reclaim_installation(&path, false).unwrap(), 7);
    f.db.execute("UPDATE job_attempts SET cleanup_status='confirmed'", [])
        .unwrap();
    f.db.execute("UPDATE job_execution SET cleanup_status='confirmed'", [])
        .unwrap();
    assert_eq!(f.remove("model", "mdl_first", true)["reclaimed_bytes"], 7);
}

#[test]
fn removed_target_can_activate_again_using_reacquired_content() {
    use crate::domain::preparation::{ReadinessFreshness, ReadinessStatus};

    let mut f = Fixture::new();
    let target = model("mdl_first", "rtp_a");
    f.install(target.clone(), "rel_first");
    let data = b"retained identity";
    let digest = f.blob(data, &["rel_first"]);
    assert_eq!(f.remove("model", "mdl_first", true)["blocked"], false);
    assert!(read_active(&f.db, &target).unwrap().is_none());
    assert_eq!(f.root.reclaim_blob(&digest, false).unwrap(), 0);

    // Acquisition can publish the same digest again without replacing its
    // historical metadata. Activation uses a fresh operation-owned realization.
    let mut writer = f.root.begin_blob(&digest, data.len() as u64).unwrap();
    writer.write_chunk(data).unwrap();
    writer.finish().unwrap();
    let digest = ContentDigest::parse(digest).unwrap();
    record_blob(
        &mut f.db,
        PreparedBlobRecord {
            digest: digest.clone(),
            byte_length: data.len() as u64,
        },
    )
    .unwrap();
    f.db.execute_batch(
        "INSERT INTO credentials VALUES('owner','enroll',zeroblob(32),'cli','core-v1',1,NULL);",
    )
    .unwrap();
    let operation = OperationId::parse(format!("op_{}", "1".repeat(32))).unwrap();
    f.db.execute(
        "INSERT INTO core_operations(operation_id, client_id, idempotency_key, kind, instance_id, fingerprint,
                 state, phase, created_at_ms, updated_at_ms, target_json)
         SELECT ?1, 'owner', 'fresh', 'models.prepare', instance_id, zeroblob(32), 'running', 'activating', 1, 1, ?2
          FROM service_sessions WHERE termination='active'",
        [operation.as_str(), &serde_json::to_string(&target.wire()).unwrap()],
    ).unwrap();
    f.db.execute(
        "INSERT INTO preparation_operations(operation_id,resolved_target_json) VALUES(?1,?2)",
        [operation.as_str(), &serde_json::to_string(&target).unwrap()],
    )
    .unwrap();
    let realization = format!("rel_{}", operation.as_str());
    let ready = ReadinessRecord {
        check_id: "fresh_check".into(),
        configuration_id: "3".repeat(64),
        realization_id: realization.clone(),
        fingerprint: ContentDigest::parse("4".repeat(64)).unwrap(),
        scope: None,
        checked_at_ms: 10,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: Vec::new(),
        invalidation_reasons: Vec::new(),
    };
    let record = PreparedRealizationRecord {
        realization_id: realization,
        target: target.clone(),
        digest: ContentDigest::parse("2".repeat(64)).unwrap(),
        blobs: vec![digest],
    };
    assert_eq!(
        activate(&mut f.db, &operation, record.clone(), ready, None, false).unwrap(),
        ActivationOutcome::Activated
    );
    assert_eq!(read_active(&f.db, &target).unwrap(), Some(record));
    let historical: bool =
        f.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM prepared_realizations WHERE realization_id='rel_first')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(historical);
}
