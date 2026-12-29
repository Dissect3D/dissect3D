//! Compare the live image with the guarded deployment before startup.

use crate::{DeploymentDir, PlatformError, RelativePath};
use std::fs::{self, File};
use std::path::Path;

pub(super) fn guard(executable: &Path, expected: &Path) -> Result<File, PlatformError> {
    let parent = expected.parent().ok_or(PlatformError::InvalidPath)?;
    let name = expected
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(PlatformError::InvalidPath)?;
    let directory = DeploymentDir::open(parent)?;
    let file = directory.open_file(&RelativePath::parse(name)?)?;
    let actual = fs::canonicalize(executable).map_err(|_| PlatformError::InvalidFile)?;
    let expected = fs::canonicalize(expected).map_err(|_| PlatformError::InvalidFile)?;
    if actual != expected {
        return Err(PlatformError::InvalidFile);
    }
    compare_loaded_image(file, &expected)
}

#[cfg(target_os = "linux")]
fn compare_loaded_image(file: File, _expected: &Path) -> Result<File, PlatformError> {
    use std::os::unix::fs::MetadataExt;

    let loaded = fs::metadata("/proc/self/exe").map_err(|_| PlatformError::Io)?;
    let installed = file.metadata().map_err(|_| PlatformError::Io)?;
    if (loaded.dev(), loaded.ino()) != (installed.dev(), installed.ino()) {
        return Err(PlatformError::InvalidFile);
    }
    Ok(file)
}

#[cfg(windows)]
fn compare_loaded_image(file: File, expected: &Path) -> Result<File, PlatformError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetFinalPathNameByHandleW, VOLUME_NAME_NT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // Deny write and delete sharing for the guarded image until engine exit.
    let pinned = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(expected)
        .map_err(|_| PlatformError::InvalidFile)?;
    crate::windows::verify_installation_image_files(&file, &pinned)?;
    let mut loaded = vec![0_u16; 32_768];
    let mut installed = vec![0_u16; loaded.len()];
    // SAFETY: a null name requests the current process's main module.
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    if module.is_null() {
        return Err(PlatformError::Io);
    }
    // SAFETY: the process and module are live and both buffers are writable.
    let (loaded_len, installed_len) = unsafe {
        (
            K32GetMappedFileNameW(
                GetCurrentProcess(),
                module.cast(),
                loaded.as_mut_ptr(),
                loaded.len() as u32,
            ) as usize,
            GetFinalPathNameByHandleW(
                pinned.as_raw_handle(),
                installed.as_mut_ptr(),
                installed.len() as u32,
                VOLUME_NAME_NT,
            ) as usize,
        )
    };
    if loaded_len == 0
        || loaded_len >= loaded.len()
        || installed_len >= installed.len()
        || loaded[..loaded_len] != installed[..installed_len]
    {
        return Err(PlatformError::InvalidFile);
    }
    Ok(pinned)
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::io::Read;

    const HEADER_BYTES: usize = 32;
    const MAX_LOAD_COMMAND_BYTES: usize = 1024 * 1024;
    const MH_MAGIC_64: u32 = 0xfeedfacf;
    const CPU_TYPE_ARM64: u32 = 0x0100000c;
    const LC_UUID: u32 = 0x1b;

    unsafe extern "C" {
        fn _dyld_get_image_header(image_index: u32) -> *const u8;
    }

    pub(super) fn compare_loaded_image(
        mut file: File,
        _expected: &Path,
    ) -> Result<File, PlatformError> {
        // SAFETY: dyld's image index zero identifies the process's main Mach-O,
        // whose header and load commands remain mapped for its lifetime.
        let image = unsafe { _dyld_get_image_header(0) };
        if image.is_null() {
            return Err(PlatformError::InvalidFile);
        }
        // SAFETY: this native target's main executable has a 64-bit header.
        let header = unsafe { std::slice::from_raw_parts(image, HEADER_BYTES) };
        let (count, size) = load_commands(header)?;
        // SAFETY: dyld has validated and mapped the load-command bytes described
        // by the main image header, whose size was also bounded above.
        let commands = unsafe { std::slice::from_raw_parts(image.add(HEADER_BYTES), size) };
        let loaded = uuid(commands, count)?;

        let mut header = [0; HEADER_BYTES];
        file.read_exact(&mut header)
            .map_err(|_| PlatformError::InvalidFile)?;
        let (count, size) = load_commands(&header)?;
        let mut commands = vec![0; size];
        file.read_exact(&mut commands)
            .map_err(|_| PlatformError::InvalidFile)?;
        if uuid(&commands, count)? != loaded {
            return Err(PlatformError::InvalidFile);
        }
        Ok(file)
    }

    fn load_commands(header: &[u8]) -> Result<(usize, usize), PlatformError> {
        if integer(header, 0)? != MH_MAGIC_64 || integer(header, 4)? != CPU_TYPE_ARM64 {
            return Err(PlatformError::InvalidFile);
        }
        let count = integer(header, 16)? as usize;
        let bytes = integer(header, 20)? as usize;
        if bytes > MAX_LOAD_COMMAND_BYTES || count > bytes / 8 {
            return Err(PlatformError::InvalidFile);
        }
        Ok((count, bytes))
    }

    fn uuid(mut commands: &[u8], count: usize) -> Result<[u8; 16], PlatformError> {
        let mut uuid = None;
        for _ in 0..count {
            let command = integer(commands, 0)?;
            let size = integer(commands, 4)? as usize;
            if size < 8 || !size.is_multiple_of(8) || size > commands.len() {
                return Err(PlatformError::InvalidFile);
            }
            if command == LC_UUID {
                if size != 24 || uuid.is_some() {
                    return Err(PlatformError::InvalidFile);
                }
                uuid = commands[8..24].try_into().ok();
            }
            commands = &commands[size..];
        }
        if !commands.is_empty() {
            return Err(PlatformError::InvalidFile);
        }
        uuid.ok_or(PlatformError::InvalidFile)
    }

    fn integer(bytes: &[u8], offset: usize) -> Result<u32, PlatformError> {
        let value = bytes
            .get(offset..offset + 4)
            .and_then(|value| value.try_into().ok())
            .ok_or(PlatformError::InvalidFile)?;
        Ok(u32::from_le_bytes(value))
    }
}

#[cfg(target_os = "macos")]
use macos::compare_loaded_image;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn compare_loaded_image(_file: File, _expected: &Path) -> Result<File, PlatformError> {
    Err(PlatformError::UnsupportedRoot)
}
