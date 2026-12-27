//! Prevent explicit machine-only secret handoffs from reaching files or terminals.

#[cfg(unix)]
pub fn stdout_is_pipe() -> bool {
    use rustix::fs::{FileType, fstat};

    fstat(std::io::stdout())
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Fifo)
}

#[cfg(windows)]
pub fn stdout_is_pipe() -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};

    // The process stdout handle is borrowed, never closed here.
    unsafe { GetFileType(std::io::stdout().as_raw_handle().cast()) == FILE_TYPE_PIPE }
}
