use super::Library;

#[cfg(windows)]
#[test]
fn missing_library_returns_none_without_dropping_a_null_handle() {
    let library = Library::open_system("dissect3d-native-loader-regression-813cc07f.dll");
    assert!(library.is_none());
}

#[cfg(unix)]
#[test]
fn missing_library_returns_none_without_dropping_a_null_handle()
-> Result<(), Box<dyn std::error::Error>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let root = tempfile::tempdir()?;
    let missing = root.path().join("missing-accelerator-library");
    let path = CString::new(missing.as_os_str().as_bytes())?;
    assert!(Library::open(&path).is_none());
    Ok(())
}
