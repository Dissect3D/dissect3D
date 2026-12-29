//! Persistent lock coordinating engine startup with deployment maintenance.

use crate::{PlatformError, canonical_bin_dir};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Persistent lock filename stored in the physical installation root.
pub const INSTALLATION_LOCK_FILE: &str = ".maintenance.lock";
const INSTALL_RECEIPT_FILE: &str = "install.json";
const PENDING_FILE: &str = ".maintenance.pending";

/// Guard holding a native lock. Dropping it releases the lock without unlinking
/// the persistent lock file.
pub struct InstallationLock {
    image: Option<File>,
    _lock: Option<native::Lock>,
    root: Option<PathBuf>,
}

impl InstallationLock {
    /// Guard the managed deployment of the already loaded executable. Unmanaged
    /// source builds acquire a no-op guard and create no files.
    pub fn shared_for_current_exe() -> Result<Self, PlatformError> {
        let executable = std::env::current_exe().map_err(|_| PlatformError::Io)?;
        let bin = executable.parent().ok_or(PlatformError::InvalidPath)?;
        let mut guard = Self::shared_for_deployment(bin)?;
        if let Some(root) = &guard.root {
            let expected = root.join("bin").join(if cfg!(windows) {
                "dissect3d-engine.exe"
            } else {
                "dissect3d-engine"
            });
            guard.image = Some(super::installation_image::guard(&executable, &expected)?);
        }
        Ok(guard)
    }

    /// Acquire a shared lock for a managed deployment and refuse pending
    /// maintenance before allowing any work with that deployment.
    pub fn shared_for_deployment(bin_dir: &Path) -> Result<Self, PlatformError> {
        let Some(root) = managed_install_root(bin_dir)? else {
            return Ok(Self {
                image: None,
                _lock: None,
                root: None,
            });
        };
        let guard = Self::shared(root)?;
        if entry_exists(&root.join(PENDING_FILE))? {
            return Err(PlatformError::Busy);
        }
        Ok(guard)
    }

    /// Acquire a shared lock directly on the root's persistent lock file.
    pub fn shared(install_root: &Path) -> Result<Self, PlatformError> {
        Self::acquire(install_root, false)
    }

    /// Acquire an exclusive lock directly on the root's persistent lock file.
    pub fn exclusive(install_root: &Path) -> Result<Self, PlatformError> {
        Self::acquire(install_root, true)
    }

    fn acquire(install_root: &Path, exclusive: bool) -> Result<Self, PlatformError> {
        if !install_root.is_absolute()
            || install_root
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(PlatformError::InvalidPath);
        }
        let root_meta =
            fs::symlink_metadata(install_root).map_err(|_| PlatformError::UnsafeRoot)?;
        if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
            return Err(PlatformError::UnsafeRoot);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            if root_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(PlatformError::UnsafeRoot);
            }
        }
        let root = fs::canonicalize(install_root).map_err(|_| PlatformError::UnsafeRoot)?;
        let lock = native::acquire(&root, exclusive)?;
        Ok(Self {
            image: None,
            _lock: Some(lock),
            root: Some(root),
        })
    }

    /// Return the physical installation root protected by this guard.
    #[must_use]
    pub fn install_root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// Return whether this guard protects a managed root.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.root.is_some()
    }
}

fn managed_install_root(bin_dir: &Path) -> Result<Option<&Path>, PlatformError> {
    if !bin_dir.is_absolute() {
        return Err(PlatformError::InvalidPath);
    }
    let Some(parent) = bin_dir.parent() else {
        return Ok(None);
    };
    for name in [INSTALL_RECEIPT_FILE, INSTALLATION_LOCK_FILE, PENDING_FILE] {
        if entry_exists(&parent.join(name))? {
            return Ok(Some(parent));
        }
    }
    if let Ok(canonical_bin) = canonical_bin_dir()
        && (bin_dir == canonical_bin
            || fs::canonicalize(bin_dir).ok().is_some_and(|actual| {
                fs::canonicalize(canonical_bin).is_ok_and(|expected| actual == expected)
            }))
    {
        return Ok(Some(parent));
    }
    Ok(None)
}

fn entry_exists(path: &Path) -> Result<bool, PlatformError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(PlatformError::Io),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_unix_lock(root: &Path) -> Result<File, PlatformError> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use std::os::unix::fs::MetadataExt;

    let directory = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| PlatformError::UnsafeRoot)?;
    let owner = rustix::process::geteuid().as_raw();
    let metadata = directory.metadata().map_err(|_| PlatformError::Io)?;
    if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(PlatformError::UnsafeRoot);
    }
    let file = openat(
        &directory,
        INSTALLATION_LOCK_FILE,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map(File::from)
    .map_err(|_| PlatformError::UnsafeRoot)?;
    let metadata = file.metadata().map_err(|_| PlatformError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(PlatformError::UnsafeRoot);
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;

    pub(super) type Lock = File;

    pub(super) fn acquire(root: &Path, exclusive: bool) -> Result<Lock, PlatformError> {
        let file = open_unix_lock(root)?;
        let result = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match result {
            Ok(()) => Ok(file),
            Err(fs::TryLockError::WouldBlock) => Err(PlatformError::Busy),
            Err(fs::TryLockError::Error(_)) => Err(PlatformError::Io),
        }
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    pub(super) type Lock = File;

    pub(super) fn acquire(root: &Path, exclusive: bool) -> Result<Lock, PlatformError> {
        let file = crate::windows::open_installation_lock(root, INSTALLATION_LOCK_FILE)?;
        let flags = LOCKFILE_FAIL_IMMEDIATELY
            | if exclusive {
                LOCKFILE_EXCLUSIVE_LOCK
            } else {
                0
            };
        let mut offset = OVERLAPPED::default();
        // SAFETY: the synchronous file handle and byte-zero offset live through
        // the call. Closing the handle releases its one-byte lock.
        if unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut offset) } != 0 {
            return Ok(file);
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            Err(PlatformError::Busy)
        } else {
            Err(PlatformError::Io)
        }
    }
}

#[cfg(target_os = "macos")]
#[path = "installation_lock_macos.rs"]
mod native;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod native {
    use super::*;

    pub(super) type Lock = File;

    pub(super) fn acquire(_root: &Path, _exclusive: bool) -> Result<Lock, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
}
