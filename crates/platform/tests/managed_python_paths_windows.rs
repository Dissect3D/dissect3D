#![cfg(windows)]

use dissect3d_platform::preparation_files::{
    installation_exists, preparation_probe_executable, publish_immutable_dir,
};
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, Prefix};

#[test]
fn managed_probe_passes_a_verbatim_path_below_max_path() {
    let temp = tempfile::tempdir().expect("create temporary directory");
    let root = OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData)
        .expect("create private engine root");
    let executable = RelativePath::parse("staging/prep/op_fixture/runtime/python.exe")
        .expect("parse managed executable");
    let launch = preparation_probe_executable(&root, &executable).expect("prepare launch path");

    assert!(matches!(
        launch.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
    ));
    assert!(launch.ends_with(Path::new(executable.as_str())));
}

#[test]
fn publish_model_realization_beyond_max_path() {
    let temp = tempfile::tempdir().expect("create temporary directory");
    let parent_len = temp.path().as_os_str().encode_wide().count();
    let name = "a".repeat(139usize.saturating_sub(parent_len + 1).max(1));
    let root = OwnedRoot::create_private(&temp.path().join(name), RootPurpose::EngineData)
        .expect("create deep private engine root");
    let staged = RelativePath::parse("staging/prep/op_fixture").expect("parse staging path");
    let artifact = RelativePath::parse("staging/prep/op_fixture/artifact").expect("parse artifact");
    root.write_recovery_record(&artifact, b"fixture")
        .expect("write staged artifact");
    let installed = RelativePath::parse(format!(
        "installations/models/mdl_{}/rel_op_{}",
        "b".repeat(64),
        "c".repeat(32)
    ))
    .expect("parse realization path");

    publish_immutable_dir(&root, &staged, &installed).expect("publish the deep realization");
    assert!(installation_exists(&root, &installed).expect("open the sealed realization"));
    assert_eq!(
        root.reclaim_installation(&installed, false)
            .expect("measure the deep realization"),
        7
    );
    assert_eq!(
        root.reclaim_installation(&installed, true)
            .expect("reclaim the deep realization"),
        7
    );
    assert!(!installation_exists(&root, &installed).expect("check for removed realization"));
}
