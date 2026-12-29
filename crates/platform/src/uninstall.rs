//! Exclusive handoff from the offline data owner to the native uninstaller.
use crate::{DeploymentDir, InstallationLock, OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::io::Write;
use std::{fs::File, io::Seek, path::Path};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(value, "{b:02x}");
    }
    value
}

const MARKER: &str = ".maintenance.pending";

pub struct RemovalGuard {
    lock: InstallationLock,
    _image: File,
    scope: String,
    pub resuming: bool,
}

impl RemovalGuard {
    /// Match the running image to the same inventory the native uninstaller checked.
    pub fn acquire(data: &OwnedRoot, full: bool) -> Result<Self, PlatformError> {
        let exe = std::env::current_exe().map_err(|_| PlatformError::Io)?;
        let root = exe
            .parent()
            .and_then(Path::parent)
            .ok_or(PlatformError::InvalidPath)?;
        let lock = InstallationLock::exclusive(root)?;
        let root = lock.install_root().ok_or(PlatformError::InvalidPath)?;
        let mode = if full { "full" } else { "default" };
        let name = if full {
            "dissect3d-maintenance"
        } else {
            "dissect3d-engine"
        };
        let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        let mut image = crate::installation_image::guard(&exe, &root.join("bin").join(&name))?;
        let dir = DeploymentDir::open(root)?;
        let inventory =
            dir.read_file(&RelativePath::parse(".payload.inventory")?, 8 * 1024 * 1024)?;
        // Mach-O identity inspection reads the load commands on this same file.
        image.rewind().map_err(|_| PlatformError::Io)?;
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 65536];
        loop {
            use std::io::Read;
            let bytes = image.read(&mut buffer).map_err(|_| PlatformError::Io)?;
            if bytes == 0 {
                break;
            }
            hash.update(&buffer[..bytes]);
        }
        let digest = hex(&hash.finalize());
        let entry = if cfg!(windows) {
            format!("{digest}|{name}")
        } else {
            format!("{digest} bin/{name}")
        };
        if !std::str::from_utf8(&inventory)
            .map_err(|_| PlatformError::InvalidFile)?
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&entry))
        {
            return Err(PlatformError::InvalidFile);
        }
        let scope = format!(
            "{mode}|{}|{}|{}",
            env!("CARGO_PKG_VERSION"),
            hex(&Sha256::digest(&inventory)),
            root_id(data)?
        );
        let pending = dir.read_optional_file(&RelativePath::parse(MARKER)?, 1024)?;
        if let Some(marker) = &pending
            && marker != format!("pending|{scope}").as_bytes()
        {
            return Err(PlatformError::Busy);
        }
        Ok(Self {
            lock,
            _image: image,
            scope,
            resuming: pending.is_some(),
        })
    }

    pub fn lock(&self) -> &InstallationLock {
        &self.lock
    }

    pub fn mark_pending(&self) -> Result<(), PlatformError> {
        self.persist("pending")
    }

    pub fn settle(&self) -> Result<(), PlatformError> {
        self.persist("settled")
    }

    fn persist(&self, phase: &str) -> Result<(), PlatformError> {
        let root = self.lock.install_root().ok_or(PlatformError::InvalidPath)?;
        let bytes = format!("{phase}|{}", self.scope);
        #[cfg(unix)]
        {
            let dir = File::open(root).map_err(|_| PlatformError::Io)?;
            crate::files::write_atomic_at(&dir, MARKER, bytes.as_bytes())
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
            };
            let temp = root.join(format!(".pending-{}-{phase}", std::process::id()));
            let mut file = File::create_new(&temp).map_err(|_| PlatformError::Io)?;
            let write = file
                .write_all(bytes.as_bytes())
                .and_then(|()| file.sync_all());
            drop(file);
            let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
            let src = wide(&temp);
            let dst = wide(&root.join(MARKER));
            // SAFETY: both paths are live, NUL-terminated UTF-16 buffers.
            if write.is_err()
                || unsafe {
                    MoveFileExW(
                        src.as_ptr(),
                        dst.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                } == 0
            {
                let _ = std::fs::remove_file(temp);
                return Err(PlatformError::Io);
            }
            Ok(())
        }
    }
}

fn root_id(root: &OwnedRoot) -> Result<String, PlatformError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = root.directory().metadata().map_err(|_| PlatformError::Io)?;
        Ok(format!("{}:{}", meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        let id = crate::windows::file_identity(root.windows_root_handle())?;
        Ok(format!(
            "{:08X}:{:08X}:{:08X}",
            id.volume_serial,
            id.file_index >> 32,
            id.file_index & 0xffffffff
        ))
    }
}
