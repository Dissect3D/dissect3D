//! Locate the current user's Dissect3D installation and its executables.

use crate::PlatformError;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// Resolve the installation directory for the current user.
/// - Windows: `%LOCALAPPDATA%\Dissect3D`
/// - macOS: `~/Library/Application Support/Dissect3D`
/// - Linux: `${XDG_DATA_HOME:-~/.local/share}/dissect3d` (relative or empty
///   `XDG_DATA_HOME` falls back to `~/.local/share`)
pub fn canonical_install_root() -> Result<PathBuf, PlatformError> {
    #[cfg(windows)]
    {
        let local_app_data = std::env::var_os("LOCALAPPDATA");
        canonical_windows_install_root(local_app_data.as_deref())
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME");
        canonical_macos_install_root(home.as_deref())
    }
    #[cfg(target_os = "linux")]
    {
        let xdg = std::env::var_os("XDG_DATA_HOME");
        let home = std::env::var_os("HOME");
        canonical_linux_install_root(xdg.as_deref(), home.as_deref())
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(PlatformError::UnsupportedRoot)
    }
}

/// Return the binary directory under the current user's installation root.
pub fn canonical_bin_dir() -> Result<PathBuf, PlatformError> {
    Ok(canonical_install_root()?.join("bin"))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn canonical_windows_install_root(
    local_app_data: Option<&OsStr>,
) -> Result<PathBuf, PlatformError> {
    let base = require_absolute_base(local_app_data)?;
    Ok(base.join("Dissect3D"))
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn canonical_macos_install_root(home: Option<&OsStr>) -> Result<PathBuf, PlatformError> {
    let base = require_absolute_base(home)?;
    Ok(base
        .join("Library")
        .join("Application Support")
        .join("Dissect3D"))
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn canonical_linux_install_root(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, PlatformError> {
    if let Some(xdg) = xdg_data_home.filter(|value| !value.is_empty())
        && let Ok(base) = validate_absolute_base(Path::new(xdg))
    {
        return Ok(base.join("dissect3d"));
    }
    let home_base = require_absolute_base(home)?;
    Ok(home_base.join(".local").join("share").join("dissect3d"))
}

fn require_absolute_base(raw: Option<&OsStr>) -> Result<PathBuf, PlatformError> {
    let value = raw
        .filter(|value| !value.is_empty())
        .ok_or(PlatformError::InvalidPath)?;
    validate_absolute_base(Path::new(value))
}

fn validate_absolute_base(path: &Path) -> Result<PathBuf, PlatformError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(PlatformError::InvalidPath);
    }
    Ok(path.to_path_buf())
}

#[cfg(test)]
#[path = "install_paths_tests.rs"]
mod tests;
