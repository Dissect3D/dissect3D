//! Sealed module access shared by task admission and the production launcher.
use super::PreparedExecution;
use dissect3d_api::ErrorCode;
use dissect3d_platform::{OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const HOST_PACKAGE: &str = "dissect3d_adapter_host";
pub(crate) const HOST_FILES: [&str; 6] = [
    "__init__.py",
    "__main__.py",
    "context.py",
    "gate.py",
    "host.py",
    "protocol.py",
];
const MODULE_MAX: u64 = 1 << 20;

pub(crate) fn sealed_host_digest(
    root: &OwnedRoot,
    installation: &PreparedExecution,
) -> Result<String, ErrorCode> {
    checked_host_digest(root, installation, &AtomicBool::new(false))
}

pub(crate) fn checked_host_digest(
    root: &OwnedRoot,
    installation: &PreparedExecution,
    cancelled: &AtomicBool,
) -> Result<String, ErrorCode> {
    let mut digest = Sha256::new();
    for name in HOST_FILES {
        if cancelled.load(Ordering::Acquire) {
            return Err(ErrorCode::EngineStopping);
        }
        let path = member_path(&installation.module_dir, &format!("{HOST_PACKAGE}/{name}"))
            .map_err(|()| ErrorCode::IntegrityCheckFailed)?;
        let (_, bytes) = read_module(root, installation, &path, None)?;
        digest.update(name.as_bytes());
        digest.update(b"\n");
        digest.update(bytes);
        digest.update(b"\n");
    }
    Ok(hex(&digest.finalize()))
}

pub(crate) fn read_module(
    root: &OwnedRoot,
    installation: &PreparedExecution,
    path: &RelativePath,
    declaration: Option<&str>,
) -> Result<(File, Vec<u8>), ErrorCode> {
    let member = installation
        .runtime_files
        .iter()
        .find(|file| file.path() == path)
        .filter(|member| member.length() <= MODULE_MAX)
        .ok_or(ErrorCode::IntegrityCheckFailed)?;
    if declaration.is_some_and(|expected| expected != member.sha256()) {
        return Err(ErrorCode::IntegrityCheckFailed);
    }
    let mut file = root.open_read_only(path).map_err(|error| match error {
        PlatformError::NotFound => ErrorCode::IntegrityCheckFailed,
        other => super::coordinator::platform_error(other),
    })?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MODULE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ErrorCode::StorageUnavailable)?;
    if bytes.len() as u64 != member.length() || hex(&Sha256::digest(&bytes)) != member.sha256() {
        return Err(ErrorCode::IntegrityCheckFailed);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::StorageUnavailable)?;
    Ok((file, bytes))
}

pub(crate) fn member_path(base: &RelativePath, suffix: &str) -> Result<RelativePath, ()> {
    RelativePath::parse(format!("{}/{suffix}", base.as_str())).map_err(|_| ())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
