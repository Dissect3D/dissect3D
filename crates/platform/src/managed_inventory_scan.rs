//! No-follow inventory for offline maintenance; names alone grant no ownership.
use crate::{OwnedRoot, PlatformError, RelativePath};

pub fn scan_managed_root(
    root: &OwnedRoot,
    installations: &std::collections::BTreeSet<String>,
) -> Result<Vec<(RelativePath, bool)>, PlatformError> {
    let mut pending = vec![String::new()];
    let mut result = Vec::new();
    while let Some(parent) = pending.pop() {
        let native = if parent.is_empty() {
            root.path().to_path_buf()
        } else {
            root.path().join(&parent)
        };
        for entry in std::fs::read_dir(native).map_err(|_| PlatformError::Io)? {
            let entry = entry.map_err(|_| PlatformError::Io)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| PlatformError::InvalidPath)?;
            let relative = if parent.is_empty() {
                name
            } else {
                format!("{parent}/{name}")
            };
            if relative.split('/').count() > 128 || result.len() >= 1_000_000 {
                return Err(PlatformError::InvalidPath);
            }
            let path = RelativePath::parse(relative.clone())?;
            #[cfg(unix)]
            if relative == crate::ipc::BOOTSTRAP_SOCKET_PATH {
                crate::ipc::inspect_bootstrap_socket(root, false)?;
                result.push((path, false));
                continue;
            }
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|_| PlatformError::Io)?;
            if meta.file_type().is_symlink() {
                return Err(PlatformError::InvalidFile);
            }
            if meta.is_dir() {
                if !installations.contains(&relative) {
                    drop(root.scan_owned_inputs(&path)?);
                    pending.push(relative);
                }
                result.push((path, true));
            } else if meta.is_file() {
                root.file_metadata(&path)?;
                result.push((path, false));
            } else {
                return Err(PlatformError::InvalidFile);
            }
        }
    }
    Ok(result)
}

/// Remove a checked empty directory; never removes its contents.
pub fn remove_empty_managed_directory(
    root: &OwnedRoot,
    path: &RelativePath,
) -> Result<(), PlatformError> {
    crate::preparation_files::remove_empty_managed_directory(root, path)
}
