//! Offline deployment verification for source builds and packaged layouts.

use crate::support::{DiscoveryLimits, intake};
use dissect3d_platform::{DeploymentDir, InstallationLock, PlatformError, RelativePath};
use serde::Deserialize;
use std::path::Path;

/// Safe failure category for offline deployment verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeploymentVerifyError {
    InvalidCatalog,
    MissingCatalogPin,
    MissingBinary,
    MissingNotices,
}

impl DeploymentVerifyError {
    pub const fn safe_code(self) -> &'static str {
        match self {
            Self::InvalidCatalog => "discovery_unavailable",
            Self::MissingCatalogPin => "missing_catalog_pin",
            Self::MissingBinary => "missing_deployment_binary",
            Self::MissingNotices => "missing_deployment_notices",
        }
    }
}

/// Verify the deployment adjacent to the running engine executable offline,
/// without creating a Tokio runtime, opening SQLite, or accessing the network.
///
/// Mirrors normal startup catalog intake (`DiscoveryLimits::default()`): an
/// absent `catalog-pin.json` succeeds for catalog-free source builds, while a
/// malformed pin or incomplete/corrupt closure fails closed.
pub fn verify_deployment() -> Result<(), DeploymentVerifyError> {
    intake::load_startup_catalog(DiscoveryLimits::default())
        .map(|_| ())
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)
}

/// Verify a specific deployment directory using the same offline source-build
/// rules as [`verify_deployment`].
#[cfg(test)]
pub(crate) fn verify_deployment_in(deploy_dir: &Path) -> Result<(), DeploymentVerifyError> {
    intake::load_deployment_catalog(deploy_dir, DiscoveryLimits::default())
        .map(|_| ())
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)
}

/// Verify the package adjacent to the running executable. The installer may
/// call this while holding its exclusive maintenance lock.
pub fn verify_current_packaged_deployment() -> Result<(), DeploymentVerifyError> {
    let directory = dissect3d_platform::current_executable_dir()
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)?;
    verify_packaged_deployment(&directory)
}

#[derive(Deserialize)]
struct InstallReceipt {
    schema_version: String,
    version: String,
    install_source: String,
    installed_at: String,
}

pub(crate) fn validate_install_receipt(lock: &InstallationLock) -> Result<(), PlatformError> {
    let Some(root) = lock.install_root() else {
        return Ok(());
    };
    let deployment = DeploymentDir::open(root)?;
    let bytes = deployment.read_file(&RelativePath::parse("install.json")?, 4096)?;
    let receipt: InstallReceipt =
        dissect3d_api::decode_json(&bytes).map_err(|_| PlatformError::InvalidFile)?;
    if receipt.schema_version != "1.0"
        || receipt.version != env!("CARGO_PKG_VERSION")
        || receipt.install_source.trim().is_empty()
        || receipt.installed_at.trim().is_empty()
    {
        return Err(PlatformError::InvalidFile);
    }
    Ok(())
}

/// Verify a packaged release deployment directory: requires `catalog-pin.json`
/// (absent pin fails), a valid content-addressed catalog closure, expected core
/// binaries, and required notice files (`notices/LICENSE`,
/// `notices/NOTICE`, `notices/THIRD_PARTY_NOTICES`).
pub(crate) fn verify_packaged_deployment(deploy_dir: &Path) -> Result<(), DeploymentVerifyError> {
    let deployment =
        DeploymentDir::open(deploy_dir).map_err(|_| DeploymentVerifyError::InvalidCatalog)?;
    intake::read_deployment_catalog(&deployment, DiscoveryLimits::default())
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)?
        .ok_or(DeploymentVerifyError::MissingCatalogPin)?;

    let required_binaries: &[&str] = if cfg!(windows) {
        &[
            "dissect3d.exe",
            "dissect3d-engine.exe",
            "dissect3d-maintenance.exe",
        ]
    } else {
        &[
            "dissect3d",
            "dissect3d-engine",
            "dissect3d-maintenance",
            "dissect3d-worker-guardian",
        ]
    };
    for binary in required_binaries {
        let path =
            RelativePath::parse(*binary).map_err(|_| DeploymentVerifyError::MissingBinary)?;
        let metadata = deployment
            .open_file(&path)
            .and_then(|file| file.metadata().map_err(|_| PlatformError::Io))
            .map_err(|_| DeploymentVerifyError::MissingBinary)?;
        if metadata.len() == 0 {
            return Err(DeploymentVerifyError::MissingBinary);
        }
    }

    for notice in [
        "notices/LICENSE",
        "notices/NOTICE",
        "notices/THIRD_PARTY_NOTICES",
    ] {
        let rel = RelativePath::parse(notice).map_err(|_| DeploymentVerifyError::MissingNotices)?;
        let bytes = deployment
            .read_file(&rel, 1_048_576)
            .map_err(|_| DeploymentVerifyError::MissingNotices)?;
        if bytes.is_empty() {
            return Err(DeploymentVerifyError::MissingNotices);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "deployment_tests.rs"]
mod tests;
