use dissect3d_platform::{
    OwnedRoot, RelativePath, RootPurpose, preparation_files::publish_immutable_dir,
};
use sha2::{Digest, Sha256};

#[test]
fn preview_is_read_only_and_reclaim_is_scoped_and_repeatable() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData).unwrap();
    let staged = RelativePath::parse("staging/prep/op_first").unwrap();
    let installed = RelativePath::parse("installations/models/model/rel_op_first").unwrap();
    for index in 0..70 {
        root.write_recovery_record(
            &RelativePath::parse(format!("staging/prep/op_first/nested/file{index}")).unwrap(),
            b"abc",
        )
        .unwrap();
    }
    publish_immutable_dir(&root, &staged, &installed).unwrap();
    let digest: String = Sha256::digest(b"abc")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut writer = root.begin_blob(&digest, 3).unwrap();
    writer.write_chunk(b"abc").unwrap();
    writer.finish().unwrap();
    let export = parent.path().join("export");
    std::fs::write(&export, b"abc").unwrap();
    assert!(
        root.reclaim_installation(
            &RelativePath::parse("installations/models/model").unwrap(),
            true
        )
        .is_err()
    );
    assert_eq!(root.reclaim_installation(&installed, false).unwrap(), 210);
    assert_eq!(root.reclaim_installation(&installed, true).unwrap(), 210);
    assert_eq!(root.reclaim_installation(&installed, true).unwrap(), 0);
    assert_eq!(root.reclaim_blob(&digest, false).unwrap(), 3);
    assert_eq!(root.reclaim_blob(&digest, true).unwrap(), 3);
    assert_eq!(root.reclaim_blob(&digest, true).unwrap(), 0);
    assert_eq!(std::fs::read(export).unwrap(), b"abc");
}
