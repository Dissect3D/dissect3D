//! Exclusive maintenance. The Store proves ownership and deactivates the target
//! before any mutation. A partially unsealed tree can be visited again.
use super::*;

impl OwnedRoot {
    /// Count or remove a single Store-selected realization, never its parent.
    pub fn reclaim_installation(
        &self,
        path: &RelativePath,
        apply: bool,
    ) -> Result<u64, PlatformError> {
        let parts: Vec<_> = path.components().collect();
        if installation_depth(&parts) != Some(parts.len()) {
            return Err(PlatformError::InvalidPath);
        }
        match entry_is_directory(self, path) {
            Err(PlatformError::NotFound) => return Ok(0),
            Ok(true) => (),
            Ok(false) => return Err(PlatformError::InvalidFile),
            Err(error) => return Err(error),
        }
        let bytes = measure(self, path)?;
        if apply {
            make_writable(self, path, true)?;
            let mut sweep = StagingSweep {
                started: true,
                frames: vec![SweepFrame {
                    path: path.clone(),
                    scan: self.scan_owned_inputs(path)?,
                    retained: false,
                }],
            };
            loop {
                let turn = sweep_staging_dir_bounded(self, &mut sweep)?;
                if turn.refused > 0 {
                    return Err(PlatformError::InvalidFile);
                }
                if turn.exhausted {
                    break;
                }
            }
            remove_empty_dir(self, path)?;
        }
        Ok(bytes)
    }

    /// Caller must exclude all active references to this digest before removal.
    pub fn reclaim_blob(&self, digest: &str, apply: bool) -> Result<u64, PlatformError> {
        let (_, path) = super::super::blob_paths(digest).map_err(|_| PlatformError::InvalidPath)?;
        let bytes = match self.file_metadata(&path) {
            Ok(metadata) => metadata.length,
            Err(PlatformError::NotFound) => return Ok(0),
            Err(error) => return Err(error),
        };
        if apply {
            self.remove_durable(&path)?;
        }
        Ok(bytes)
    }
}

#[cfg(unix)]
fn measure(root: &OwnedRoot, path: &RelativePath) -> Result<u64, PlatformError> {
    let (parent, name) = root.open_parent(path, false)?;
    measure_entry(&parent, &name, 0)
}

#[cfg(unix)]
fn measure_entry(parent: &std::fs::File, name: &str, depth: usize) -> Result<u64, PlatformError> {
    use rustix::fs::{Dir, Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::File::from(
        openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(crate::root::map_errno)?,
    );
    let meta = file.metadata().map_err(|_| PlatformError::Io)?;
    if meta.is_file() && depth > 0 {
        crate::files::validate_private_file(&file)?;
        return Ok(meta.len());
    }
    if !meta.is_dir()
        || depth > 128
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !matches!(meta.mode() & 0o777, 0o500 | 0o700)
    {
        return Err(PlatformError::UnsafeRoot);
    }
    let mut bytes = 0u64;
    let mut entries = Dir::read_from(&file).map_err(crate::root::map_errno)?;
    while let Some(entry) = entries.read() {
        let entry = entry.map_err(crate::root::map_errno)?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| PlatformError::InvalidPath)?;
        if name != "." && name != ".." {
            bytes = bytes
                .checked_add(measure_entry(&file, name, depth + 1)?)
                .ok_or(PlatformError::InvalidFile)?;
        }
    }
    Ok(bytes)
}

#[cfg(windows)]
fn measure(root: &OwnedRoot, path: &RelativePath) -> Result<u64, PlatformError> {
    crate::windows::measure_installation(root, path)
}

#[cfg(not(any(unix, windows)))]
fn measure(_: &OwnedRoot, _: &RelativePath) -> Result<u64, PlatformError> {
    Err(PlatformError::UnsupportedRoot)
}
