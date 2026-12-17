use crate::{DeploymentDir, PlatformError, RelativePath, current_executable_dir};
use std::{fs, path::Path};

#[test]
fn executable_directory_is_absolute_and_exists() {
    let path = current_executable_dir().unwrap();
    assert!(path.is_absolute());
    assert!(path.is_dir());
    assert_eq!(
        std::env::current_exe().unwrap().parent(),
        Some(path.as_path())
    );
}

#[test]
fn opening_requires_an_absolute_existing_directory() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("file");
    fs::write(&file, []).unwrap();
    assert!(matches!(
        DeploymentDir::open(Path::new(".")),
        Err(PlatformError::InvalidPath)
    ));
    assert!(matches!(
        DeploymentDir::open(&file),
        Err(PlatformError::InvalidFile)
    ));
    assert!(matches!(
        DeploymentDir::open(&temp.path().join("absent")),
        Err(PlatformError::NotFound)
    ));
}

#[test]
fn absence_distinguishes_optional_from_required_reads() {
    let temp = tempfile::tempdir().unwrap();
    let dir = DeploymentDir::open(temp.path()).unwrap();
    for path in ["pin.json", "absent/index.json"] {
        let path = RelativePath::parse(path).unwrap();
        assert_eq!(dir.read_optional_file(&path, 8), Ok(None));
        assert_eq!(dir.read_file(&path, 8), Err(PlatformError::NotFound));
    }
}

#[test]
fn reading_stays_bound_to_the_opened_directory_after_path_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("deployment");
    fs::create_dir_all(original.join("bundle")).unwrap();
    fs::write(original.join("bundle/index.json"), b"opened").unwrap();
    let dir = DeploymentDir::open(&original).unwrap();
    fs::rename(&original, temp.path().join("moved")).unwrap();
    fs::create_dir_all(original.join("bundle")).unwrap();
    fs::write(original.join("bundle/index.json"), b"replacement").unwrap();

    let path = RelativePath::parse("bundle/index.json").unwrap();
    assert_eq!(dir.read_file(&path, 16), Ok(b"opened".to_vec()));
}

#[test]
fn nested_regular_file_can_be_read_at_the_exact_limit() {
    let temp = tempfile::tempdir().unwrap();
    let nested = temp.path().join("bundle/blobs");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("document"), b"catalog").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [temp.path(), nested.parent().unwrap(), nested.as_path()] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let dir = DeploymentDir::open(temp.path()).unwrap();
    let path = RelativePath::parse("bundle/blobs/document").unwrap();
    assert_eq!(dir.read_file(&path, 7), Ok(b"catalog".to_vec()));
    assert_eq!(
        dir.read_optional_file(&path, 6),
        Err(PlatformError::InvalidFile)
    );
}

#[test]
fn directory_leaf_and_regular_parent_are_invalid() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("bundle")).unwrap();
    fs::write(temp.path().join("file"), []).unwrap();
    let dir = DeploymentDir::open(temp.path()).unwrap();
    for path in ["bundle", "file/document"] {
        let path = RelativePath::parse(path).unwrap();
        assert_eq!(
            dir.read_optional_file(&path, 8),
            Err(PlatformError::InvalidFile)
        );
    }
}

#[cfg(unix)]
#[test]
fn fifo_is_rejected_without_waiting_for_a_writer() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::{sync::mpsc, time::Duration};

    let temp = tempfile::tempdir().unwrap();
    let fifo = CString::new(temp.path().join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: the path is terminated and points inside the isolated test directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let dir = DeploymentDir::open(temp.path()).unwrap();
    let path = RelativePath::parse("fifo").unwrap();
    let (result, observed) = mpsc::channel();
    let reader = std::thread::spawn(move || result.send(dir.read_optional_file(&path, 8)));
    assert_eq!(
        observed.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(PlatformError::InvalidFile)
    );
    reader.join().unwrap().unwrap();
}

#[cfg(any(unix, windows))]
#[test]
fn links_are_rejected_as_root_leaf_and_parent() {
    let temp = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("index.json"), b"outside").unwrap();
    let link = temp.path().join("bundle");
    #[cfg(unix)]
    std::os::unix::fs::symlink(target.path(), &link).unwrap();
    #[cfg(windows)]
    {
        let result = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(target.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "junction setup failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    for path in [&link, &link.join(".")] {
        assert!(matches!(
            DeploymentDir::open(path),
            Err(PlatformError::InvalidFile)
        ));
    }
    let dir = DeploymentDir::open(temp.path()).unwrap();
    for path in ["bundle", "bundle/index.json", "bundle/missing.json"] {
        let path = RelativePath::parse(path).unwrap();
        assert_eq!(
            dir.read_optional_file(&path, 8),
            Err(PlatformError::InvalidFile)
        );
    }
}

#[cfg(unix)]
#[test]
fn root_may_be_below_an_ancestor_alias_but_dangling_leaves_are_invalid() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let child = target.path().join("deployment");
    fs::create_dir(&child).unwrap();
    symlink(child.join("missing"), child.join("pin.json")).unwrap();
    symlink(target.path(), temp.path().join("alias")).unwrap();
    let dir = DeploymentDir::open(&temp.path().join("alias/deployment")).unwrap();
    let path = RelativePath::parse("pin.json").unwrap();
    assert_eq!(
        dir.read_optional_file(&path, 8),
        Err(PlatformError::InvalidFile)
    );
}
