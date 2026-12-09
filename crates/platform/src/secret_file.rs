//! Owner-private secret files supplied by a user (FEAT-08a C-06).
//!
//! An acquisition credential may be read only from an existing regular file
//! that the current user owns and nobody else can read: mode `0600`-style on
//! Unix (no group or other bits, one link), the owner-only DACL on Windows.
//! The final component is never followed through a symlink or reparse point,
//! and the file is bounded by [`MAX_SECRET_FILE_BYTES`]. Contents are returned
//! in a buffer that is zeroed on drop and never formatted.

use std::path::Path;

/// The largest accepted secret file.
pub const MAX_SECRET_FILE_BYTES: usize = 4096;

/// Secret bytes zeroed when dropped; `Debug` never shows them.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Borrow the secret for one immediate use.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretBytes([redacted])")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: `byte` is a valid, aligned, exclusively borrowed u8; a
            // volatile write keeps the zeroing from being optimized away.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Why a secret file was refused. No variant carries file contents or the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFileError {
    /// The file does not exist.
    Missing,
    /// A symlink, reparse point, directory, device or FIFO.
    NotRegular,
    /// Readable by others, owned by someone else, or hard-linked.
    NotOwnerPrivate,
    /// Larger than [`MAX_SECRET_FILE_BYTES`].
    TooLarge,
    /// Any other operating-system failure.
    Unavailable,
}

/// Read an owner-private secret file without following its final component.
pub fn read_owner_private_secret(path: &Path) -> Result<SecretBytes, SecretFileError> {
    let file = open_private(path)?;
    read_bounded(file)
}

fn read_bounded(file: std::fs::File) -> Result<SecretBytes, SecretFileError> {
    use std::io::Read;
    let length = file
        .metadata()
        .map_err(|_| SecretFileError::Unavailable)?
        .len();
    if length > MAX_SECRET_FILE_BYTES as u64 {
        return Err(SecretFileError::TooLarge);
    }
    let mut bytes = SecretBytes(Vec::with_capacity(MAX_SECRET_FILE_BYTES + 1));
    file.take(MAX_SECRET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes.0)
        .map_err(|_| SecretFileError::Unavailable)?;
    if bytes.0.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge);
    }
    Ok(bytes)
}

/// Read one secret line from standard input, at most
/// [`MAX_SECRET_FILE_BYTES`] bytes before the line end. When standard input is
/// a terminal, echo is turned off for the read and restored afterwards. The
/// returned bytes exclude the line terminator.
pub fn read_secret_line_from_stdin() -> Result<SecretBytes, SecretFileError> {
    let _echo = EchoGuard::disable();
    read_secret_line(&mut std::io::stdin().lock())
}

fn read_secret_line(input: &mut impl std::io::Read) -> Result<SecretBytes, SecretFileError> {
    let mut bytes = SecretBytes(Vec::with_capacity(MAX_SECRET_FILE_BYTES + 2));
    let mut byte = [0_u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if bytes.0.len() > MAX_SECRET_FILE_BYTES {
                    wipe(&mut byte);
                    return Err(SecretFileError::TooLarge);
                }
                bytes.0.push(byte[0]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(SecretFileError::Unavailable),
        }
    }
    wipe(&mut byte);
    if bytes.0.last() == Some(&b'\r') {
        bytes.0.pop();
    }
    if bytes.0.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge);
    }
    Ok(bytes)
}

fn wipe(byte: &mut [u8; 1]) {
    // SAFETY: `byte` is a valid, exclusively borrowed u8; the volatile write
    // keeps the last secret byte from lingering on the stack.
    unsafe { std::ptr::write_volatile(&mut byte[0], 0) };
}

/// Turns terminal echo off on standard input until dropped.
struct EchoGuard {
    #[cfg(unix)]
    original: Option<libc::termios>,
    #[cfg(windows)]
    original: Option<u32>,
}

impl EchoGuard {
    #[cfg(unix)]
    fn disable() -> Self {
        let stdin = libc::STDIN_FILENO;
        // SAFETY: `isatty` only inspects the descriptor number.
        if unsafe { libc::isatty(stdin) } != 1 {
            return Self { original: None };
        }
        // SAFETY: all-zero is a valid `termios`; `tcgetattr` overwrites it.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `original` is a valid, exclusively borrowed `termios`.
        if unsafe { libc::tcgetattr(stdin, &mut original) } != 0 {
            return Self { original: None };
        }
        let mut quiet = original;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        // SAFETY: `quiet` derives from the current settings of a live terminal.
        if unsafe { libc::tcsetattr(stdin, libc::TCSANOW, &quiet) } != 0 {
            return Self { original: None };
        }
        Self {
            original: Some(original),
        }
    }

    #[cfg(windows)]
    fn disable() -> Self {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        // SAFETY: querying the process's standard input handle has no preconditions.
        let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0;
        // SAFETY: `mode` is a writable output; a non-console handle fails harmlessly.
        if unsafe { GetConsoleMode(input, &mut mode) } == 0 {
            return Self { original: None };
        }
        // SAFETY: `input` is a console input handle validated by `GetConsoleMode`.
        if unsafe { SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) } == 0 {
            return Self { original: None };
        }
        Self {
            original: Some(mode),
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn disable() -> Self {
        Self {}
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(original) = self.original.take() {
            // SAFETY: restores the settings read from this same terminal.
            let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &original) };
        }
        #[cfg(windows)]
        if let Some(mode) = self.original.take() {
            use windows_sys::Win32::System::Console::{
                GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
            };
            // SAFETY: restores the mode read from this same console input handle.
            let _ = unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode) };
        }
    }
}

#[cfg(unix)]
fn open_private(path: &Path) -> Result<std::fs::File, SecretFileError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let descriptor = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT => SecretFileError::Missing,
        // O_NOFOLLOW reports a final symlink as ELOOP (EMLINK on some BSDs).
        rustix::io::Errno::LOOP | rustix::io::Errno::MLINK => SecretFileError::NotRegular,
        _ => SecretFileError::Unavailable,
    })?;
    let file = std::fs::File::from(descriptor);
    let metadata = file.metadata().map_err(|_| SecretFileError::Unavailable)?;
    if !metadata.is_file() {
        return Err(SecretFileError::NotRegular);
    }
    if metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(SecretFileError::NotOwnerPrivate);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_private(path: &Path) -> Result<std::fs::File, SecretFileError> {
    use crate::PlatformError;
    crate::windows::open_private_secret(path).map_err(|error| match error {
        PlatformError::NotFound => SecretFileError::Missing,
        PlatformError::InvalidPath => SecretFileError::NotRegular,
        PlatformError::InvalidFile | PlatformError::UnsafeRoot => SecretFileError::NotOwnerPrivate,
        _ => SecretFileError::Unavailable,
    })
}

#[cfg(not(any(unix, windows)))]
fn open_private(_path: &Path) -> Result<std::fs::File, SecretFileError> {
    Err(SecretFileError::Unavailable)
}

#[cfg(test)]
#[cfg(unix)]
#[path = "secret_file_tests.rs"]
mod tests;
