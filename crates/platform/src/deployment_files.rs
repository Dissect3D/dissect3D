//! Read-only access to files beneath an opened deployment directory.

use crate::{OwnedRoot, PlatformError, RelativePath};
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Resolve the directory of the running executable.
pub fn current_executable_dir() -> Result<PathBuf, PlatformError> {
    let executable = std::env::current_exe().map_err(map_io)?;
    executable
        .parent()
        .filter(|parent| parent.is_absolute())
        .map(Path::to_path_buf)
        .ok_or(PlatformError::InvalidPath)
}

/// An opened deployment directory for bounded, no-follow reads.
pub struct DeploymentDir {
    directory: File,
}

impl DeploymentDir {
    /// Open an absolute directory without following a link at its final component.
    pub fn open(dir: &Path) -> Result<Self, PlatformError> {
        if !dir.is_absolute() || dir.components().any(|part| part == Component::ParentDir) {
            return Err(PlatformError::InvalidPath);
        }
        // Strip trailing separators and dots so the directory itself is checked.
        let dir: PathBuf = dir.components().collect();
        let directory = native::open_directory(&dir)?;
        checked_metadata(&directory, true)?;
        Ok(Self { directory })
    }

    /// Open a selected component set outside storage managed by this engine.
    pub fn open_external_local(
        dir: &Path,
        managed_root: &OwnedRoot,
    ) -> Result<Self, PlatformError> {
        if !dir.is_absolute() || dir.components().any(|part| part == Component::ParentDir) {
            return Err(PlatformError::InvalidPath);
        }
        #[cfg(windows)]
        let set = Self {
            directory: native::open_local_path(dir, true)?,
        };
        #[cfg(not(windows))]
        let set = Self::open(dir)?;
        let directory = dir.canonicalize().map_err(map_io)?;
        let managed = managed_root.path().canonicalize().map_err(map_io)?;
        if directory.starts_with(managed) {
            return Err(PlatformError::InvalidPath);
        }
        Ok(set)
    }

    /// Read a regular file, returning `None` only when a component is missing.
    pub fn read_optional_file(
        &self,
        path: &RelativePath,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, PlatformError> {
        match self.read_bounded(path, max_bytes) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(PlatformError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read a required regular file within the supplied byte limit.
    pub fn read_file(
        &self,
        path: &RelativePath,
        max_bytes: usize,
    ) -> Result<Vec<u8>, PlatformError> {
        self.read_bounded(path, max_bytes)
    }

    /// Open a regular file below this retained directory for streaming reads.
    pub fn open_file(&self, path: &RelativePath) -> Result<File, PlatformError> {
        self.open_descendant_file(path).map(|(file, _)| file)
    }

    fn open_descendant_file(&self, path: &RelativePath) -> Result<(File, Metadata), PlatformError> {
        if path.as_str().contains('\0') {
            return Err(PlatformError::InvalidPath);
        }
        open_descendant(&self.directory, path.components().map(OsStr::new), false)
    }

    fn read_bounded(
        &self,
        path: &RelativePath,
        max_bytes: usize,
    ) -> Result<Vec<u8>, PlatformError> {
        let (file, metadata) = self.open_descendant_file(path)?;

        let limit = max_bytes as u64;
        if metadata.len() > limit {
            return Err(PlatformError::InvalidFile);
        }
        // The file can grow after the metadata check. Read one extra byte to detect it.
        let mut bytes = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| PlatformError::Io)?;
        if bytes.len() > max_bytes {
            return Err(PlatformError::InvalidFile);
        }
        Ok(bytes)
    }
}

fn open_descendant<'a>(
    directory: &File,
    components: impl Iterator<Item = &'a OsStr>,
    final_directory: bool,
) -> Result<(File, Metadata), PlatformError> {
    let mut components = components.peekable();
    let mut parent = None;
    loop {
        let name = components.next().ok_or(PlatformError::InvalidPath)?;
        let last = components.peek().is_none();
        let is_directory = final_directory || !last;
        let entry = native::open_entry(parent.as_ref().unwrap_or(directory), name, is_directory)?;
        let metadata = checked_metadata(&entry, is_directory)?;
        if last {
            return Ok((entry, metadata));
        }
        parent = Some(entry);
    }
}

#[cfg(windows)]
pub(crate) fn open_local_file(path: &Path) -> io::Result<File> {
    native::open_local_file(path).map_err(|error| {
        let kind = match error {
            PlatformError::NotFound => io::ErrorKind::NotFound,
            PlatformError::InvalidFile | PlatformError::InvalidPath => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::Other,
        };
        io::Error::from(kind)
    })
}

fn checked_metadata(file: &File, is_directory: bool) -> Result<Metadata, PlatformError> {
    #[cfg(windows)]
    native::check_disk_handle(file)?;
    let metadata = file.metadata().map_err(|_| PlatformError::Io)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        if metadata.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        {
            return Err(PlatformError::InvalidFile);
        }
    }
    if (is_directory && metadata.is_dir()) || (!is_directory && metadata.is_file()) {
        Ok(metadata)
    } else {
        Err(PlatformError::InvalidFile)
    }
}

fn map_io(error: io::Error) -> PlatformError {
    if error.kind() == io::ErrorKind::NotFound {
        PlatformError::NotFound
    } else {
        PlatformError::Io
    }
}

#[cfg(unix)]
mod native {
    use super::{File, OsStr, Path, PlatformError};
    use rustix::fs::{Mode, OFlags, open, openat};
    use rustix::io::Errno;

    const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    pub(super) fn open_directory(path: &Path) -> Result<File, PlatformError> {
        open(path, DIRECTORY_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(map_open_error)
    }

    pub(super) fn open_entry(
        parent: &File,
        name: &OsStr,
        is_directory: bool,
    ) -> Result<File, PlatformError> {
        let flags = if is_directory {
            DIRECTORY_FLAGS
        } else {
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC
        };
        openat(parent, name, flags, Mode::empty())
            .map(File::from)
            .map_err(map_open_error)
    }

    fn map_open_error(error: Errno) -> PlatformError {
        match error {
            // A no-follow directory open can report NOTDIR for a symlink.
            // Unix-domain sockets cannot be opened as files and report NXIO.
            Errno::LOOP | Errno::NOTDIR | Errno::NXIO => PlatformError::InvalidFile,
            _ => crate::root::map_errno(error),
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{Component, File, OsStr, Path, PathBuf, PlatformError, checked_metadata, map_io};
    use std::fs::OpenOptions;
    use std::mem::size_of;
    use std::os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use std::path::Prefix;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
        STATUS_FILE_IS_A_DIRECTORY, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
        STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
        FILE_TYPE_DISK, GetFileType, QueryDosDeviceW, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const SHARE_ACCESS: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    // These WDK declarations are unavailable in the enabled Win32 bindings.
    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: HANDLE,
        object_name: *const UNICODE_STRING,
        attributes: u32,
        security_descriptor: *const std::ffi::c_void,
        security_quality_of_service: *const std::ffi::c_void,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtOpenFile(
            handle: *mut HANDLE,
            access: u32,
            attributes: *const ObjectAttributes,
            status: *mut IO_STATUS_BLOCK,
            share_access: u32,
            options: u32,
        ) -> NTSTATUS;
    }

    pub(super) fn open_directory(path: &Path) -> Result<File, PlatformError> {
        OpenOptions::new()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(SHARE_ACCESS)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(map_io)
    }

    pub(super) fn open_local_file(path: &Path) -> Result<File, PlatformError> {
        open_local_path(path, false)
    }

    pub(super) fn open_local_path(path: &Path, directory: bool) -> Result<File, PlatformError> {
        // Windows ordinary paths use Win32 lexical normalization. This
        // resolves . and .. without opening any path component.
        let path = std::path::absolute(path).map_err(map_io)?;
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(PlatformError::InvalidPath);
        };
        let letter = match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(PlatformError::InvalidPath),
        };
        if components.next() != Some(Component::RootDir)
            || !components.clone().all(|component| {
                matches!(component, Component::Normal(name) if !name
                    .as_encoded_bytes()
                    .iter()
                    .any(|byte| matches!(byte, b'/' | b':' | b'\0')))
            })
        {
            return Err(PlatformError::InvalidPath);
        }
        let root = open_directory(&drive_volume_root(letter)?)?;
        checked_metadata(&root, true)?;
        if directory && components.clone().next().is_none() {
            return Ok(root);
        }
        super::open_descendant(&root, components.map(|part| part.as_os_str()), directory)
            .map(|(file, _)| file)
    }

    fn drive_volume_root(letter: u8) -> Result<PathBuf, PlatformError> {
        let drive = [u16::from(letter), u16::from(b':'), 0];
        let mut targets = [0_u16; 1024];
        // SAFETY: the input drive name is NUL terminated and the target
        // buffer is writable for the advertised number of UTF-16 elements.
        let length =
            unsafe { QueryDosDeviceW(drive.as_ptr(), targets.as_mut_ptr(), targets.len() as u32) };
        if length == 0 {
            return Err(PlatformError::InvalidPath);
        }
        // QueryDosDeviceW returns the current mapping before any older ones.
        let target = targets[..length as usize]
            .split(|element| *element == 0)
            .next()
            .ok_or(PlatformError::InvalidPath)?;
        let target = String::from_utf16(target).map_err(|_| PlatformError::InvalidPath)?;
        local_disk_volume_root(&target).ok_or(PlatformError::InvalidPath)
    }

    fn local_disk_volume_root(target: &str) -> Option<PathBuf> {
        let normalized = target.to_ascii_lowercase();
        let volume = normalized.strip_prefix(r"\device\harddiskvolume")?;
        if volume.is_empty() || !volume.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // Use the checked volume directly. Opening the drive letter again
        // would allow a remap between validation and opening the root.
        Some(PathBuf::from(format!(r"\\?\GLOBALROOT{target}\")))
    }

    pub(super) fn open_entry(
        parent: &File,
        name: &OsStr,
        is_directory: bool,
    ) -> Result<File, PlatformError> {
        let mut name: Vec<u16> = name.encode_wide().collect();
        let length =
            u16::try_from(name.len() * size_of::<u16>()).map_err(|_| PlatformError::InvalidPath)?;
        let name = UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: name.as_mut_ptr(),
        };
        let attributes = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root_directory: parent.as_raw_handle(),
            object_name: &name,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            security_descriptor: null(),
            security_quality_of_service: null(),
        };
        let access = if is_directory {
            FILE_TRAVERSE
        } else {
            FILE_READ_DATA
        };
        let mut handle = null_mut();
        let mut io_status = IO_STATUS_BLOCK::default();
        // SAFETY: the parent, single-component UTF-16 name and output buffers
        // live through this synchronous open. No ancestor pathname is reopened.
        let status = unsafe {
            NtOpenFile(
                &mut handle,
                access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                &attributes,
                &mut io_status,
                SHARE_ACCESS,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            )
        };
        if status < 0 {
            return Err(match status {
                STATUS_NO_SUCH_FILE
                | STATUS_OBJECT_NAME_NOT_FOUND
                | STATUS_OBJECT_PATH_NOT_FOUND => PlatformError::NotFound,
                STATUS_NOT_A_DIRECTORY
                | STATUS_FILE_IS_A_DIRECTORY
                | STATUS_REPARSE_POINT_ENCOUNTERED => PlatformError::InvalidFile,
                _ => PlatformError::Io,
            });
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(PlatformError::Io);
        }
        // SAFETY: the successful open returned a unique owned file handle.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    pub(super) fn check_disk_handle(file: &File) -> Result<(), PlatformError> {
        // SAFETY: the file owns the handle through this call.
        if unsafe { GetFileType(file.as_raw_handle()) } == FILE_TYPE_DISK {
            Ok(())
        } else {
            Err(PlatformError::InvalidFile)
        }
    }

    #[cfg(test)]
    #[test]
    fn a_drive_mapping_must_name_a_local_disk_volume() {
        assert_eq!(
            local_disk_volume_root(r"\Device\HarddiskVolume17"),
            Some(PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolume17\"))
        );
        for target in [
            r"\Device\LanmanRedirector\;X:\server\share",
            r"\Device\Mup\server\share",
            r"\??\UNC\server\share",
            r"\??\C:\local-alias",
            r"\Device\HarddiskVolume17\unexpected",
        ] {
            assert_eq!(local_disk_volume_root(target), None);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod native {
    use super::{File, OsStr, Path, PlatformError};

    pub(super) fn open_directory(_path: &Path) -> Result<File, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }

    pub(super) fn open_entry(
        _parent: &File,
        _name: &OsStr,
        _is_directory: bool,
    ) -> Result<File, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
}

#[cfg(test)]
#[path = "deployment_files_tests.rs"]
mod tests;
