use super::*;
use std::os::unix::fs::PermissionsExt;

const CANARY: &str = "d3d_canary_secret_file_123";

fn write(dir: &Path, name: &str, contents: &[u8], mode: u32) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn an_owner_private_file_is_read_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "cred", format!("{CANARY}\n").as_bytes(), 0o600);
    let secret = read_owner_private_secret(&path).unwrap();
    assert_eq!(secret.expose(), format!("{CANARY}\n").as_bytes());
    assert!(!format!("{secret:?}").contains(CANARY));
}

#[test]
fn a_missing_file_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        read_owner_private_secret(&dir.path().join("absent")).unwrap_err(),
        SecretFileError::Missing
    );
}

#[test]
fn group_or_world_access_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for (index, mode) in [0o644, 0o640, 0o604, 0o660, 0o606].into_iter().enumerate() {
        let path = write(dir.path(), &format!("cred{index}"), CANARY.as_bytes(), mode);
        assert_eq!(
            read_owner_private_secret(&path).unwrap_err(),
            SecretFileError::NotOwnerPrivate,
            "{mode:o}"
        );
    }
}

#[test]
fn a_final_symlink_is_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let target = write(dir.path(), "real", CANARY.as_bytes(), 0o600);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        read_owner_private_secret(&link).unwrap_err(),
        SecretFileError::NotRegular
    );
}

#[test]
fn a_hard_linked_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "real", CANARY.as_bytes(), 0o600);
    std::fs::hard_link(&path, dir.path().join("alias")).unwrap();
    assert_eq!(
        read_owner_private_secret(&path).unwrap_err(),
        SecretFileError::NotOwnerPrivate
    );
}

#[test]
fn directories_and_fifos_are_not_regular() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        read_owner_private_secret(&sub).unwrap_err(),
        SecretFileError::NotRegular
    );
    let fifo = dir.path().join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `name` is a NUL-terminated path live for the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    // Opening never blocks on a FIFO without a writer.
    assert_eq!(
        read_owner_private_secret(&fifo).unwrap_err(),
        SecretFileError::NotRegular
    );
}

#[test]
fn the_size_bound_is_inclusive() {
    let dir = tempfile::tempdir().unwrap();
    let exact = write(dir.path(), "exact", &[b'a'; MAX_SECRET_FILE_BYTES], 0o600);
    assert_eq!(
        read_owner_private_secret(&exact).unwrap().expose().len(),
        MAX_SECRET_FILE_BYTES
    );
    let over = write(
        dir.path(),
        "over",
        &[b'a'; MAX_SECRET_FILE_BYTES + 1],
        0o600,
    );
    assert_eq!(
        read_owner_private_secret(&over).unwrap_err(),
        SecretFileError::TooLarge
    );
}

#[test]
fn a_stdin_line_stops_at_its_terminator_and_is_bounded() {
    let mut input: &[u8] = b"secret-one\r\nignored";
    assert_eq!(
        read_secret_line(&mut input).unwrap().expose(),
        b"secret-one"
    );
    let mut eof: &[u8] = b"no-newline";
    assert_eq!(read_secret_line(&mut eof).unwrap().expose(), b"no-newline");
    let exact = vec![b'a'; MAX_SECRET_FILE_BYTES];
    assert_eq!(
        read_secret_line(&mut exact.as_slice())
            .unwrap()
            .expose()
            .len(),
        MAX_SECRET_FILE_BYTES
    );
    let over = vec![b'a'; MAX_SECRET_FILE_BYTES + 1];
    assert_eq!(
        read_secret_line(&mut over.as_slice()).unwrap_err(),
        SecretFileError::TooLarge
    );
    let mut empty: &[u8] = b"\n";
    assert!(read_secret_line(&mut empty).unwrap().expose().is_empty());
}
