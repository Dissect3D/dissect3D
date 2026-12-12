//! FEAT-08a T-06 blob staging through the public platform API (`DS-G04`).
#![expect(
    clippy::unwrap_used,
    reason = "integration test setup; engineering.md Rule 9 allows unwrap in tests"
)]

use dissect3d_platform::preparation_files::{
    BLOB_DIRECTORY, BlobError, StagedPreparationFile, StagingSweep, discard_preparation_candidate,
    publish_immutable_dir, return_short_runtime_candidate, runtime_short_id,
    sweep_staging_dir_bounded, verify_installed_preparation_file,
    verify_installed_preparation_membership,
};
use dissect3d_platform::{OwnedRoot, PlatformError, RelativePath, RootPurpose};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn exists(root: &OwnedRoot, relative: &str) -> bool {
    root.file_metadata(&RelativePath::parse(relative).unwrap())
        .is_ok()
}

#[test]
fn staged_blobs_publish_once_and_refuse_wrong_bytes() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let bytes = b"public blob".as_slice();
    let length = bytes.len() as u64;
    let sha = sha256_hex(bytes);
    let mut wrong = root.begin_blob(&sha, length).unwrap();
    wrong.write_chunk(b"PUBLIC BLOB").unwrap();
    assert_eq!(wrong.finish(), Err(BlobError::DigestMismatch));
    assert!(!exists(&root, &format!("{BLOB_DIRECTORY}/{sha}.partial")));
    assert_eq!(root.verified_blob(&sha, length), Ok(None));

    let mut stager = root.begin_blob(&sha, length).unwrap();
    stager.write_chunk(bytes).unwrap();
    let blob = stager.finish().unwrap();
    assert_eq!(
        blob.relative_path().as_str(),
        format!("{BLOB_DIRECTORY}/{sha}")
    );
    assert_eq!(root.verified_blob(&sha, length), Ok(Some(blob.clone())));
    // A later stager of the same digest keeps the published blob.
    let mut again = root.begin_blob(&sha, length).unwrap();
    again.write_chunk(bytes).unwrap();
    assert_eq!(again.finish(), Ok(blob));
    assert!(!exists(&root, &format!("{BLOB_DIRECTORY}/{sha}.partial")));
}

#[test]
fn activation_is_read_only_and_sweep_is_bounded_and_confined() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let staging = RelativePath::parse("staging/prep/op_first").unwrap();
    let installed = RelativePath::parse("installations/models/model/realization").unwrap();
    let shard = RelativePath::parse("staging/prep/op_first/nested/shard").unwrap();
    root.write_recovery_record(&shard, b"first").unwrap();
    publish_immutable_dir(&root, &staging, &installed).unwrap();

    let installed_path = root.path().join(installed.as_str());
    let installed_shard = installed_path.join("nested/shard");
    use std::io::Read;
    let mut checked = root
        .open_read_only(
            &RelativePath::parse("installations/models/model/realization/nested/shard").unwrap(),
        )
        .unwrap();
    let mut bytes = Vec::new();
    checked.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"first");
    drop(checked);
    assert!(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&installed_shard)
            .is_err()
    );
    assert!(std::fs::write(installed_path.join("forbidden"), b"new file").is_err());

    root.write_recovery_record(&shard, b"second").unwrap();
    assert!(matches!(
        publish_immutable_dir(&root, &staging, &installed),
        Err(PlatformError::Busy | PlatformError::UnsafeRoot)
    ));
    assert_eq!(std::fs::read(&installed_shard).unwrap(), b"first");

    let staging_bulk = RelativePath::parse("staging/prep/bulk").unwrap();
    root.ensure_private_directory(&staging_bulk).unwrap();
    for index in 0..65 {
        root.write_atomic(
            &RelativePath::parse(format!("staging/prep/bulk/member-{index}")).unwrap(),
            b"x",
        )
        .unwrap();
    }
    let mut sweep = StagingSweep::default();
    let first = sweep_staging_dir_bounded(&root, &mut sweep).unwrap();
    assert_eq!(first.visited, 64);
    assert!(!first.exhausted);
    let second = sweep_staging_dir_bounded(&root, &mut sweep).unwrap();
    assert!(second.exhausted);
    assert_eq!(first.refused + second.refused, 0);
    assert!(!root.path().join(staging_bulk.as_str()).exists());
    assert!(!root.path().join(staging.as_str()).exists());
    assert_eq!(std::fs::read(&installed_shard).unwrap(), b"first");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [installed_path.clone(), installed_path.join("nested")] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

#[test]
fn a_sealed_installation_is_listed_and_verified_in_place() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let staged = RelativePath::parse("staging/prep/op_sealed").unwrap();
    let installed = RelativePath::parse("installations/runtimes/runtime/rel_sealed").unwrap();
    let names = ["runtime/python", "runtime/lib/native"];
    for name in names {
        let path = RelativePath::parse(format!("{}/{name}", staged.as_str())).unwrap();
        root.write_recovery_record(&path, name.as_bytes()).unwrap();
    }
    publish_immutable_dir(&root, &staged, &installed).unwrap();

    let files: Vec<_> = names
        .iter()
        .map(|name| {
            StagedPreparationFile::new(
                RelativePath::parse(format!("{}/{name}", installed.as_str())).unwrap(),
                sha256_hex(name.as_bytes()),
                name.len() as u64,
                false,
            )
        })
        .collect();
    for file in &files {
        verify_installed_preparation_file(&root, file, &cancelled).unwrap();
    }
    verify_installed_preparation_membership(&root, &installed, &files, &cancelled).unwrap();
    // An installed file the declaration does not name is a finding.
    assert_eq!(
        verify_installed_preparation_membership(&root, &installed, &files[..1], &cancelled),
        Err(PlatformError::InvalidFile)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in ["", "/runtime", "/runtime/lib"] {
            let path = root
                .path()
                .join(format!("{}{directory}", installed.as_str()));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

#[cfg(windows)]
#[test]
fn sealed_model_verification_opens_long_nested_paths() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let staging = RelativePath::parse("staging/prep/op_long").unwrap();
    let installed = RelativePath::parse(format!(
        "installations/models/mdl_{}/rel_op_{}",
        "a".repeat(64),
        "b".repeat(32)
    ))
    .unwrap();
    use std::os::windows::ffi::OsStrExt;
    let installed_units = root
        .path()
        .join(installed.as_str())
        .as_os_str()
        .encode_wide()
        .count();
    // Stage below the legacy limit, then publish with a longer model identity.
    let nested = "n".repeat(263_usize.saturating_sub(installed_units + 1).max(1));
    let staged_file = RelativePath::parse(format!("{}/{nested}/member", staging.as_str())).unwrap();
    let installed_file =
        RelativePath::parse(format!("{}/{nested}/member", installed.as_str())).unwrap();
    let bytes = b"sealed runtime member";
    root.write_recovery_record(&staged_file, bytes).unwrap();
    publish_immutable_dir(&root, &staging, &installed).unwrap();
    let expected =
        StagedPreparationFile::new(installed_file, sha256_hex(bytes), bytes.len() as u64, false);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    verify_installed_preparation_file(&root, &expected, &cancelled).unwrap();
    verify_installed_preparation_membership(&root, &installed, [&expected], &cancelled).unwrap();
}

#[test]
fn shortened_runtime_publication_seals_and_refuses_prefix_collisions() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let staged = RelativePath::parse("staging/prep/op_short").unwrap();
    let file = RelativePath::parse("staging/prep/op_short/runtime/interpreter").unwrap();
    root.write_recovery_record(&file, b"original").unwrap();
    for bad in ["123", "Abcdef0123456789", "gggggggggggggggg"] {
        let target = RelativePath::parse(format!("installations/r/{bad}")).unwrap();
        assert_eq!(
            publish_immutable_dir(&root, &staged, &target),
            Err(PlatformError::InvalidPath)
        );
    }
    let short_id = runtime_short_id("rtp_short", "rel_op_short");
    assert_eq!(short_id, "60983963e8aa09b0");
    let installed = RelativePath::parse(format!("installations/r/{short_id}")).unwrap();
    publish_immutable_dir(&root, &staged, &installed).unwrap();
    let installed_file =
        RelativePath::parse(format!("{}/runtime/interpreter", installed.as_str())).unwrap();
    let expected =
        StagedPreparationFile::new(installed_file.clone(), sha256_hex(b"original"), 8, false);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    verify_installed_preparation_file(&root, &expected, &cancelled).unwrap();
    verify_installed_preparation_membership(&root, &installed, [&expected], &cancelled).unwrap();
    root.write_recovery_record(&file, b"contender").unwrap();
    assert!(publish_immutable_dir(&root, &staged, &installed).is_err());
    assert_eq!(
        return_short_runtime_candidate(&root, &installed, &staged, "rtp_short"),
        Err(PlatformError::Busy)
    );
    verify_installed_preparation_file(&root, &expected, &cancelled).unwrap();
    discard_preparation_candidate(&root, &staged).unwrap();
    assert_eq!(
        return_short_runtime_candidate(&root, &installed, &staged, "rtp_other"),
        Err(PlatformError::InvalidPath)
    );
    return_short_runtime_candidate(&root, &installed, &staged, "rtp_short").unwrap();
    assert!(!root.path().join(installed.as_str()).exists());
    assert_eq!(
        std::fs::read(root.path().join(file.as_str())).unwrap(),
        b"original"
    );
    discard_preparation_candidate(&root, &staged).unwrap();
}

#[cfg(unix)]
#[test]
fn staging_sweep_refuses_links_and_retains_their_targets() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let kept = parent.path().join("retained");
    std::fs::write(&kept, b"untouched").unwrap();
    let dir = RelativePath::parse("staging/prep/orphan").unwrap();
    root.ensure_private_directory(&dir).unwrap();
    let link = root.path().join(dir.as_str()).join("escape");
    std::os::unix::fs::symlink(&kept, &link).unwrap();
    let turn = sweep_staging_dir_bounded(&root, &mut StagingSweep::default()).unwrap();
    assert_eq!(turn.refused, 1);
    assert!(turn.exhausted);
    assert!(std::fs::symlink_metadata(link).unwrap().is_symlink());
    assert_eq!(std::fs::read(kept).unwrap(), b"untouched");
}
