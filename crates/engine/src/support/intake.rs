//! Load an immutable curated catalog from the selected local deployment.

use std::collections::BTreeSet;
use std::path::Path;

use dissect3d_api::{ContentDigest, decode_json};
use dissect3d_platform::{DeploymentDir, RelativePath, current_executable_dir};
use serde::Deserialize;

use super::declarations::Index;
use super::{Catalog, CatalogError, ControlledPackage, DiscoveryLimits, digest};

pub(crate) const CATALOG_PIN_FILE: &str = "catalog-pin.json";
pub(crate) const CATALOG_PIN_BYTES_MAX: usize = 16_384;
const MAX_SEQUENCE: u64 = (1 << 53) - 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogPin {
    schema_version: String,
    required_features: Vec<String>,
    catalog_dir: String,
    index: IndexPin,
    #[serde(default)]
    sequence: Option<u64>,
    // These reserved fields can only be omitted or null until a signed format is supported.
    #[serde(default, rename = "feed_provenance")]
    _feed_provenance: Option<()>,
    #[serde(default, rename = "signature")]
    _signature: Option<()>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexPin {
    sha256: ContentDigest,
    byte_length: u64,
}

pub(crate) fn load_startup_catalog(limits: DiscoveryLimits) -> Result<Catalog, CatalogError> {
    let directory = current_executable_dir().map_err(|_| CatalogError::InvalidPackage)?;
    load_deployment_catalog(&directory, limits)
}

pub(crate) fn load_deployment_catalog(
    deploy_dir: &Path,
    limits: DiscoveryLimits,
) -> Result<Catalog, CatalogError> {
    let deployment = DeploymentDir::open(deploy_dir).map_err(|_| CatalogError::InvalidPackage)?;
    Ok(read_deployment_catalog(&deployment, limits)?.unwrap_or_else(Catalog::empty))
}

pub(crate) fn read_deployment_catalog(
    deployment: &DeploymentDir,
    limits: DiscoveryLimits,
) -> Result<Option<Catalog>, CatalogError> {
    let pin_path =
        RelativePath::parse(CATALOG_PIN_FILE).map_err(|_| CatalogError::InvalidPackage)?;
    let Some(pin_bytes) = deployment
        .read_optional_file(&pin_path, CATALOG_PIN_BYTES_MAX)
        .map_err(|_| CatalogError::InvalidPackage)?
    else {
        return Ok(None);
    };
    let pin: CatalogPin = decode_json(&pin_bytes).map_err(|_| CatalogError::InvalidPackage)?;
    if pin.schema_version != "1.0"
        || !pin.required_features.is_empty()
        || pin.sequence.is_some_and(|sequence| sequence > MAX_SEQUENCE)
    {
        return Err(CatalogError::InvalidPackage);
    }
    let catalog_path =
        RelativePath::parse(pin.catalog_dir).map_err(|_| CatalogError::InvalidPackage)?;
    let mut remaining_bytes = limits.catalog_bytes_max;
    let index_length = reserve_bytes(&mut remaining_bytes, pin.index.byte_length)?;
    let index_bytes = read_exact(deployment, &catalog_path, "index.json", index_length)?;
    if digest(&index_bytes) != pin.index.sha256.as_str() {
        return Err(CatalogError::InvalidPackage);
    }

    let index = Index::decode(&index_bytes)?;
    // Preflight the entire closure's declared size before opening any of its blobs.
    let mut identities = BTreeSet::new();
    let lengths: Vec<usize> = index
        .documents
        .iter()
        .map(|entry| {
            if !identities.insert(entry.identity()) {
                return Err(CatalogError::ConflictingIdentity);
            }
            reserve_bytes(&mut remaining_bytes, entry.byte_length)
        })
        .collect::<Result<_, _>>()?;
    let document_bytes = index
        .documents
        .iter()
        .zip(lengths)
        .map(|(entry, length)| {
            read_exact(
                deployment,
                &catalog_path,
                &format!("blobs/sha256/{}", entry.sha256.as_str()),
                length,
            )
        })
        .collect::<Result<_, _>>()?;
    // The catalog builder verifies each blob hash before decoding its declaration.
    let catalog = Catalog::load_controlled_packages(
        vec![ControlledPackage {
            index_bytes,
            document_bytes,
        }],
        limits,
    )?;
    if catalog.models.values().any(|model| model.test_only)
        || catalog.runtimes.values().any(|runtime| runtime.test_only)
    {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(Some(catalog))
}

fn reserve_bytes(remaining: &mut usize, declared: u64) -> Result<usize, CatalogError> {
    let length = usize::try_from(declared).map_err(|_| CatalogError::LimitExceeded)?;
    *remaining = remaining
        .checked_sub(length)
        .ok_or(CatalogError::LimitExceeded)?;
    Ok(length)
}

fn read_exact(
    deployment: &DeploymentDir,
    directory: &RelativePath,
    name: &str,
    length: usize,
) -> Result<Vec<u8>, CatalogError> {
    let path = RelativePath::parse(format!("{}/{name}", directory.as_str()))
        .map_err(|_| CatalogError::InvalidPackage)?;
    let bytes = deployment
        .read_file(&path, length)
        .map_err(|_| CatalogError::InvalidPackage)?;
    if bytes.len() != length {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "intake_tests.rs"]
mod tests;
