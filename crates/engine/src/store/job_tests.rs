//! Reopening a Store preserves an existing recovery image.
use super::*;

#[test]
fn reopening_v1_keeps_an_existing_recovery_image() {
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("engine");
    let root =
        OwnedRoot::create_private(&path, dissect3d_platform::RootPurpose::EngineData).unwrap();
    let prior = RelativePath::parse("recovery/metadata-v5-upgrade.sqlite3").unwrap();
    root.write_atomic(&prior, b"immutable earlier upgrade image")
        .unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let initial = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let identity = initial.identity().unwrap();
    drop(initial);
    let root = OwnedRoot::open(&path, dissect3d_platform::RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    assert_eq!(
        store.identity().unwrap().installation_id,
        identity.installation_id
    );
    assert_eq!(
        std::fs::read(path.join(prior.as_str())).unwrap(),
        b"immutable earlier upgrade image"
    );
}
