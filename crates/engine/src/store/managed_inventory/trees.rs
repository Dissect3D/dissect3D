//! A realization directory alone is insufficient proof of nested ownership.
//! The recorded hybrid inventory survives partial deletion in the blob cache.
use super::*;
use crate::support::{Catalog, DiscoveryLimits, intake};

pub(super) fn check_trees(
    root: &OwnedRoot,
    db: &Connection,
    inventory: &ManagedInventory,
) -> Result<(), CoreError> {
    let mut catalog = None;
    for (name, (id, target)) in &inventory.installation_directories {
        let directory = path(name.clone())?;
        if !root.removal_tree_present(&directory).map_err(mapped)? {
            continue;
        }
        let catalog = catalog
            .get_or_insert_with(|| intake::load_startup_catalog(DiscoveryLimits::default()))
            .as_ref()
            .map_err(|_| CoreError::InvalidStore)?;
        let expected = members(root, db, catalog, id, target)?;
        inspect(root, &directory, &expected)?;
    }
    Ok(())
}

fn members(
    root: &OwnedRoot,
    db: &Connection,
    catalog: &Catalog,
    id: &str,
    target: &ResolvedPreparationTarget,
) -> Result<BTreeMap<String, bool>, CoreError> {
    let mut statement =
        sql(db.prepare("SELECT sha256 FROM prepared_blob_refs WHERE realization_id = ?1"))?;
    let mut refs = sql(
        sql(statement.query_map([id], |row| row.get::<_, String>(0)))?
            .collect::<rusqlite::Result<BTreeSet<_>>>(),
    )?;
    let mut files = Vec::new();
    let runtime = match target {
        ResolvedPreparationTarget::Model {
            model_id,
            runtime_id,
            ..
        } => {
            let model = catalog.model(model_id).ok_or(CoreError::InvalidStore)?;
            for asset in model.asset_closures.iter().flat_map(|a| &a.files) {
                let digest = asset.sha256.as_ref().ok_or(CoreError::InvalidStore)?;
                refs.remove(digest);
                files.push(format!("assets/{}", asset.relative_path.as_str()));
            }
            runtime_id
        }
        ResolvedPreparationTarget::Runtime { runtime_id } => runtime_id,
    };
    let descriptor = catalog
        .runtime(runtime)
        .and_then(|r| r.realization.as_ref())
        .ok_or(CoreError::InvalidStore)?;
    for component in &descriptor.components {
        refs.remove(&component.sha256);
    }
    // Hybrid activation records exactly one extra blob beyond the source set.
    if refs.len() != 1 {
        return Err(CoreError::InvalidStore);
    }
    let digest = refs.pop_first().ok_or(CoreError::InvalidStore)?;
    ContentDigest::parse(digest.clone()).map_err(|_| CoreError::InvalidStore)?;
    let bytes = root
        .read_file(&path(format!("blobs/sha256/{digest}"))?, 32 << 20)
        .map_err(mapped)?;
    if crate::store::digest_hex(&Sha256::digest(&bytes).into()) != digest {
        return Err(CoreError::InvalidStore);
    }
    files.extend(
        crate::preparation::removal_members(&bytes, descriptor).ok_or(CoreError::InvalidStore)?,
    );
    member_paths(files)
}

fn inspect(
    root: &OwnedRoot,
    directory: &RelativePath,
    expected: &BTreeMap<String, bool>,
) -> Result<(), CoreError> {
    root.inspect_removal_tree(directory, &mut |entry, is_dir| {
        if expected.get(entry) == Some(&is_dir) {
            Ok(())
        } else {
            Err(PlatformError::InvalidFile)
        }
    })
    .map_err(mapped)
}

fn member_paths(files: Vec<String>) -> Result<BTreeMap<String, bool>, CoreError> {
    let mut entries = BTreeMap::new();
    for file in files {
        let mut relative = file.as_str();
        while let Some((parent, _)) = relative.rsplit_once('/') {
            if entries.insert(parent.to_owned(), true) == Some(false) {
                return Err(CoreError::InvalidStore);
            }
            relative = parent;
        }
        if entries.insert(file, false).is_some() {
            return Err(CoreError::InvalidStore);
        }
    }
    Ok(entries)
}

#[cfg(test)]
#[path = "trees_regressions.rs"]
mod tests;
