use super::{remove, tests::empty_db};
use dissect3d_platform::{
    AuthorityLease, BOOTSTRAP_SOCKET_PATH, BootstrapListener, OwnedRoot, RelativePath, RootPurpose,
};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;

#[test]
fn purge_removes_only_the_private_engine_bootstrap_socket() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("data"), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let db = empty_db();
    let policy = RelativePath::parse("input-retention.json").unwrap();
    root.write_atomic(&policy, b"policy").unwrap();
    let listener = BootstrapListener::bind(&root, "eng_0123456789abcdef0123456789abcdef").unwrap();
    drop(listener);
    let socket = root.path().join(BOOTSTRAP_SOCKET_PATH);
    assert!(socket.exists());

    let foreign = root.path().join("run/foreign.sock");
    drop(UnixListener::bind(&foreign).unwrap());
    assert!(remove(&root, &db).is_err());
    assert!(socket.exists() && foreign.exists() && root.path().join(policy.as_str()).exists());
    std::fs::remove_file(&foreign).unwrap();

    remove(&root, &db).unwrap();
    assert!(!socket.exists());
    assert!(root.path().join("authority.lock").exists());
    remove(&root, &db).unwrap();

    let expected = RelativePath::parse(BOOTSTRAP_SOCKET_PATH).unwrap();
    root.write_atomic(&expected, b"foreign file").unwrap();
    assert!(remove(&root, &db).is_err());
    assert_eq!(std::fs::read(&socket).unwrap(), b"foreign file");
    root.remove_file(&expected).unwrap();

    let target = parent.path().join("foreign");
    std::fs::write(&target, b"linked file").unwrap();
    symlink(&target, &socket).unwrap();
    assert!(remove(&root, &db).is_err());
    assert!(std::fs::symlink_metadata(&socket).unwrap().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"linked file");
}

#[cfg(target_os = "macos")]
#[test]
fn purge_requires_guardian_record_to_match_the_recorded_launch() {
    use dissect3d_platform::{
        GUARDIAN_VERDICT_FILE, GuardianVerdictKind, GuardianVerdictRecord, ProcessIdentity,
        WorkerIdentity,
    };

    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("data"), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let db = empty_db();
    db.execute("ALTER TABLE job_attempts ADD native_identity_json TEXT", [])
        .unwrap();
    let identity = WorkerIdentity {
        process: ProcessIdentity {
            pid: 5432,
            start_marker: "macos-start-123-456".into(),
        },
        guardian: Some(ProcessIdentity {
            pid: 5431,
            start_marker: "macos-start-123-455".into(),
        }),
        session_nonce: [3; 16],
    };
    let launch = super::super::launch_identity::encode(&identity).unwrap();
    db.execute("INSERT INTO job_attempts VALUES('att_abcd', ?1)", [launch])
        .unwrap();
    let attempt = "execution/attempts/att_abcd";
    let verdict = RelativePath::parse(format!("{attempt}/{GUARDIAN_VERDICT_FILE}")).unwrap();
    let parameters = RelativePath::parse(format!("{attempt}/parameters.json")).unwrap();
    root.write_atomic(&parameters, b"{}").unwrap();
    let mut record = GuardianVerdictRecord {
        session_nonce: [4; 16],
        worker: identity.process,
        kind: GuardianVerdictKind::Clean,
    };
    root.write_atomic(&verdict, &record.encode().unwrap())
        .unwrap();
    assert!(remove(&root, &db).is_err());
    assert!(root.path().join(parameters.as_str()).exists());
    assert!(root.path().join(verdict.as_str()).exists());

    record.session_nonce = identity.session_nonce;
    root.write_atomic(&verdict, &record.encode().unwrap())
        .unwrap();
    remove(&root, &db).unwrap();
    assert!(!root.path().join(attempt).exists());
    remove(&root, &db).unwrap();
}
