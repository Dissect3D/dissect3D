//! Real Store format and zero-write downgrade witnesses.

use super::*;
use dissect3d_platform::RootPurpose;

const STORE_FILES: [&str; 3] = [
    "metadata.sqlite3",
    "metadata.sqlite3-wal",
    "metadata.sqlite3-shm",
];

fn private_root(parent: &tempfile::TempDir) -> OwnedRoot {
    OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData).unwrap()
}

fn version(db: &Connection) -> i64 {
    db.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn installation_key(db: &Connection) -> Vec<u8> {
    db.query_row(
        "SELECT hmac_key FROM installation_secrets WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn fresh_v3_keeps_one_private_installation_key_across_reopen() {
    let parent = tempfile::tempdir().unwrap();
    let root = private_root(&parent);
    let policy = CorePolicy::default();
    let db = schema::open_database(&root, &policy).unwrap();
    assert_eq!(version(&db), 4);
    let key = installation_key(&db);
    assert_eq!(key.len(), 32);
    drop(db);
    let reopened = schema::open_database(&root, &policy).unwrap();
    assert_eq!(version(&reopened), 4);
    assert!(installation_key(&reopened) == key);
    drop(reopened);
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &policy).unwrap();
    assert!(store.installation_hmac_key().unwrap().as_bytes() == key);

    let other = tempfile::tempdir().unwrap();
    let other_root = private_root(&other);
    let other_db = schema::open_database(&other_root, &policy).unwrap();
    assert!(installation_key(&other_db) != key);
}

#[test]
fn expected_v2_preflight_refuses_a_real_v3_without_changing_database_or_sidecars() {
    let parent = tempfile::tempdir().unwrap();
    let root = private_root(&parent);
    let db = schema::open_database(&root, &CorePolicy::default()).unwrap();
    assert_eq!(version(&db), 4);
    let snapshot = || {
        STORE_FILES.map(|name| {
            let path = root.path_for_native_vfs(&RelativePath::parse(name).unwrap());
            match std::fs::read(path) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("snapshot {name}: {error}"),
            }
        })
    };
    let before = snapshot();
    assert!(before.iter().all(Option::is_some));
    assert!(matches!(
        preflight::verify_store_format(&root, APPLICATION_ID, 2),
        Err(CoreError::StoreIncompatible)
    ));
    assert!(snapshot() == before);
}

#[test]
fn readiness_reader_preserves_the_legacy_preimage_and_reads_version_two() {
    use crate::domain::preparation::{InstallationHmacKey, ReadinessRecord, StoredReadinessScope};
    use serde_json::json;

    let realization = ContentDigest::parse("2".repeat(64)).unwrap();
    let mut payload = json!({
        "check_id": "check_existing",
        "configuration_id": "1".repeat(64),
        "realization_id": "realization_existing",
        "fingerprint": "c8f11c3851c744079dfa3f9e946a5946597b2e6920e38864c26a11c0bfcbafca",
        "scope": {
            "host_os_build":"19045",
            "accelerator_identity":"cuda:0",
            "driver_version":"552.0",
            "offline_policy_revision":"old-policy",
            "offline_coverage_revision":"old-coverage",
            "conformance_kit_version":"1.2"
        },
        "checked_at_ms":1,
        "status":"ready",
        "freshness":"fresh",
        "findings":[{"code":"old_finding","field":"readiness","guidance":"verify"}],
        "invalidation_reasons":[]
    });
    let decode = |payload: &serde_json::Value| {
        dissect3d_api::decode_json::<ReadinessRecord>(&serde_json::to_vec(payload).unwrap())
    };
    let historical = payload.clone();
    let old = decode(&payload).unwrap();
    assert_eq!(old.check_id, "check_existing");
    assert!(old.requires_physical_reverification());
    assert_eq!(old.findings[0].code, "old_finding");
    let Some(StoredReadinessScope::V1(scope)) = old.scope else {
        panic!("expected v1 scope")
    };
    assert_eq!(scope.fingerprint(&realization).unwrap(), old.fingerprint);
    assert_eq!(
        serde_json::to_value(&old.findings).unwrap(),
        payload["findings"]
    );
    payload["scope"] = json!({
        "scope_version":2,
        "os":"windows",
        "os_build":"19045",
        "arch":"x86_64",
        "active_kit_version":"1.3",
        "accelerator_kind":"cuda",
        "selected_ordinal":"cuda:0",
        "driver_scope":"552.0",
        "keyed_physical_device_hmac":"3".repeat(64)
    });
    payload["fingerprint"] =
        json!("2a4ae61a93402133ab25c12f63c00909eba5dbceabd9c1d9400bf12ea220ca6a");
    let new = decode(&payload).unwrap();
    assert!(!new.requires_physical_reverification());
    assert_eq!(serde_json::to_value(&new).unwrap(), payload);
    let Some(StoredReadinessScope::V2(scope)) = new.scope else {
        panic!("expected v2 scope")
    };
    assert_eq!(
        scope
            .fingerprint(&realization, &InstallationHmacKey::new([0x42; 32]))
            .unwrap(),
        new.fingerprint
    );
    // Put both revisions in the same v3 Store using the durable wire shape,
    // then reopen through its actor and read each by configuration.
    payload["check_id"] = json!("check_scoped");
    payload["configuration_id"] = json!("4".repeat(64));
    let parent = tempfile::tempdir().unwrap();
    let root = private_root(&parent);
    let db = schema::open_database(&root, &CorePolicy::default()).unwrap();
    db.execute(
        "INSERT INTO prepared_realizations VALUES (?1, 'runtime', 'runtime_fixture', '{}', ?2)",
        ["realization_existing", realization.as_str()],
    )
    .unwrap();
    for row in [&historical, &payload] {
        db.execute(
            "INSERT INTO readiness_records(check_id,configuration_id,realization_id,checked_at_ms,record_json)
             VALUES (?1,?2,'realization_existing',1,?3)",
            [row["check_id"].as_str().unwrap(), row["configuration_id"].as_str().unwrap(), &row.to_string()],
        ).unwrap();
    }
    drop(db);
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    for row in [&historical, &payload] {
        let read = store
            .query_latest_readiness(row["configuration_id"].as_str().unwrap().to_owned())
            .unwrap()
            .unwrap();
        assert_eq!(&serde_json::to_value(read).unwrap(), row);
    }

    payload["scope"]["scope_version"] = json!(3);
    assert!(decode(&payload).is_err());
}

#[test]
fn physical_binding_matches_domain_separated_hmac_sha256_vector() {
    use crate::domain::preparation::InstallationHmacKey;
    use dissect3d_api::AcceleratorKind;

    let key = InstallationHmacKey::new([0x42; 32]);
    let binding = key.bind_device(AcceleratorKind::Cuda, "GPU-1234").unwrap();
    assert_eq!(
        binding.as_str(),
        "1a76a307ba4ca1374921560fd2af461720bbe7faf2099cdc5f2d62be6c71b999"
    );
    assert_ne!(
        key.bind_device(AcceleratorKind::Cuda, "GPU-5678").unwrap(),
        binding
    );
    assert_ne!(
        InstallationHmacKey::new([0x43; 32])
            .bind_device(AcceleratorKind::Cuda, "GPU-1234")
            .unwrap(),
        binding
    );
    assert!(key.bind_device(AcceleratorKind::Cuda, "").is_err());
}
