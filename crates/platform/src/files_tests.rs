//! `OwnedRoot::open_read_only`: a no-follow, owner-validated read handle that
//! never creates, writes or truncates the opened file or anything beside it.
use crate::{OwnedRoot, PlatformError, RelativePath, RootPurpose};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::time::SystemTime;

fn private_root() -> (tempfile::TempDir, OwnedRoot) {
    let parent = tempfile::TempDir::new().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    (parent, root)
}

/// Every entry beside the opened file: name, length, modification time, bytes.
fn listing(path: &Path) -> BTreeMap<String, (u64, SystemTime, Vec<u8>)> {
    std::fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
            let bytes = if metadata.is_file() {
                std::fs::read(entry.path()).unwrap()
            } else {
                Vec::new()
            };
            (
                entry.file_name().to_string_lossy().into_owned(),
                (metadata.len(), metadata.modified().unwrap(), bytes),
            )
        })
        .collect()
}

#[test]
fn a_private_regular_file_opens_for_reading_without_any_mutation() {
    let (_parent, root) = private_root();
    let path = RelativePath::parse("metadata.sqlite3").unwrap();
    root.write_atomic(&path, b"SQLite format 3\0 and more")
        .unwrap();
    let before = listing(root.path());

    let mut file = root.open_read_only(&path).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"SQLite format 3\0 and more");
    // The handle cannot write: the file is not opened for writing at all.
    assert!(file.write_all(b"x").is_err());
    drop(file);

    assert_eq!(listing(root.path()), before);
}

#[test]
fn a_missing_file_is_not_found_and_nothing_is_created() {
    let (_parent, root) = private_root();
    let before = listing(root.path());
    for name in ["metadata.sqlite3-wal", "recovery/metadata.sqlite3"] {
        let path = RelativePath::parse(name).unwrap();
        assert_eq!(
            root.open_read_only(&path).map(drop),
            Err(PlatformError::NotFound)
        );
    }
    assert_eq!(listing(root.path()), before);
}

#[test]
fn a_hard_linked_file_is_refused_without_touching_either_name() {
    let (parent, root) = private_root();
    let path = RelativePath::parse("metadata.sqlite3").unwrap();
    root.write_atomic(&path, b"owned bytes").unwrap();
    std::fs::hard_link(
        root.path().join("metadata.sqlite3"),
        parent.path().join("other"),
    )
    .unwrap();
    let before = listing(root.path());

    assert_eq!(
        root.open_read_only(&path).map(drop),
        Err(PlatformError::InvalidFile)
    );
    assert_eq!(listing(root.path()), before);
    assert_eq!(
        std::fs::read(parent.path().join("other")).unwrap(),
        b"owned bytes"
    );
}

#[test]
fn a_directory_is_refused() {
    let (_parent, root) = private_root();
    std::fs::create_dir(root.path().join("metadata.sqlite3-wal")).unwrap();
    let path = RelativePath::parse("metadata.sqlite3-wal").unwrap();
    assert!(root.open_read_only(&path).is_err());
}

#[cfg(unix)]
#[test]
fn a_symlink_is_refused_without_reading_or_touching_its_target() {
    let (parent, root) = private_root();
    let target = parent.path().join("outside.sqlite3");
    std::fs::write(&target, b"caller-owned bytes").unwrap();
    std::os::unix::fs::symlink(&target, root.path().join("metadata.sqlite3")).unwrap();
    let before = listing(root.path());

    let refused = root.open_read_only(&RelativePath::parse("metadata.sqlite3").unwrap());
    assert!(matches!(refused, Err(error) if error != PlatformError::NotFound));
    assert_eq!(listing(root.path()), before);
    assert_eq!(std::fs::read(target).unwrap(), b"caller-owned bytes");
}

#[cfg(unix)]
#[test]
fn a_file_readable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let (_parent, root) = private_root();
    let path = RelativePath::parse("metadata.sqlite3-shm").unwrap();
    root.write_atomic(&path, b"shared memory").unwrap();
    let native = root.path().join("metadata.sqlite3-shm");
    std::fs::set_permissions(&native, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert_eq!(
        root.open_read_only(&path).map(drop),
        Err(PlatformError::InvalidFile)
    );
}
