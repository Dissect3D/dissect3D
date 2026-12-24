//! Offline deployment verification for source builds and packaged layouts.

use crate::support::{DiscoveryLimits, intake};
use dissect3d_platform::{DeploymentDir, RelativePath};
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_deployment_in(deploy_dir: &Path) -> Result<(), DeploymentVerifyError> {
    intake::load_deployment_catalog(deploy_dir, DiscoveryLimits::default())
        .map(|_| ())
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)
}

/// Verify a packaged release deployment directory: requires `catalog-pin.json`
/// (absent pin fails), a valid content-addressed catalog closure, expected core
/// binaries, and required notice files (`notices/LICENSE`,
/// `notices/THIRD_PARTY_NOTICES`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_packaged_deployment(deploy_dir: &Path) -> Result<(), DeploymentVerifyError> {
    let deployment =
        DeploymentDir::open(deploy_dir).map_err(|_| DeploymentVerifyError::InvalidCatalog)?;
    let pin_path = RelativePath::parse(intake::CATALOG_PIN_FILE)
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)?;
    let pin_present = deployment
        .read_optional_file(&pin_path, intake::CATALOG_PIN_BYTES_MAX)
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)?
        .is_some();
    if !pin_present {
        return Err(DeploymentVerifyError::MissingCatalogPin);
    }

    intake::load_deployment_catalog(deploy_dir, DiscoveryLimits::default())
        .map_err(|_| DeploymentVerifyError::InvalidCatalog)?;

    let required_binaries: &[&str] = if cfg!(windows) {
        &["dissect3d.exe", "dissect3d-engine.exe"]
    } else {
        &["dissect3d", "dissect3d-engine", "dissect3d-worker-guardian"]
    };
    for binary in required_binaries {
        let path = deploy_dir.join(binary);
        let metadata =
            std::fs::symlink_metadata(&path).map_err(|_| DeploymentVerifyError::MissingBinary)?;
        if !metadata.is_file() {
            return Err(DeploymentVerifyError::MissingBinary);
        }
    }

    for notice in ["notices/LICENSE", "notices/THIRD_PARTY_NOTICES"] {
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
