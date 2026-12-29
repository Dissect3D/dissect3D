//! Realize pinned interpreter, wheels, overlays and Python modules in private staging.

use super::coordinator::platform_error;
use super::realizer::{
    RuntimeRealizer, StagedRuntime, StagingDir, VerifiedBlobSet, check_cancelled,
};
use crate::support::declarations::{
    HybridComponentRole as Role, PythonArchitecture, RealizationDescriptor, RealizationKind,
    validate_manifest_relative_path,
};
use dissect3d_api::{ContentDigest, ErrorCode, decode_json};
use dissect3d_platform::RelativePath;
use dissect3d_platform::preparation_files::{
    StagedPreparationFile, stage_preparation_entry, stage_preparation_entry_replace,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read, Seek, SeekFrom};

#[path = "hybrid_zip.rs"]
mod hybrid_zip;

pub(super) const INVENTORY_FILE: &str = "hybrid-manifest.json";
const MAX_ENTRIES: usize = 50_000;
const MAX_EXTRACTED_BYTES: u64 = 16 << 30;
const MAX_INVENTORY_BYTES: u64 = 32 << 20;
const MAX_TAR_EXTENSION_BYTES: u64 = 16 << 10;
// Charge block rounding, file metadata and private publication names.
pub(super) const STAGING_ENTRY_OVERHEAD: u64 = 64 << 10;
const INTEGRITY: ErrorCode = ErrorCode::IntegrityCheckFailed;

pub(super) struct HybridRealizer;

/// Read only a Store-anchored copy. The installed manifest can disappear
/// during an interrupted sweep, while its verified blob remains until last.
pub(crate) fn removal_members(
    bytes: &[u8],
    manifest: &RealizationDescriptor,
) -> Option<Vec<String>> {
    let inventory: Inventory = decode_json(bytes).ok()?;
    if inventory.version != 1
        || inventory.components != component_binding(manifest)
        || inventory.files.len() > MAX_ENTRIES
    {
        return None;
    }
    let mut paths = vec![INVENTORY_FILE.to_owned()];
    for member in inventory.files {
        if !member.path.starts_with("runtime/") {
            return None;
        }
        validate_manifest_relative_path(&member.path).ok()?;
        paths.push(member.path);
    }
    Some(paths)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    version: u8,
    components: Vec<String>,
    interpreter: String,
    libraries: String,
    files: Vec<Member>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    sha256: String,
    byte_length: u64,
    executable: bool,
}

impl RuntimeRealizer for HybridRealizer {
    fn kind(&self) -> RealizationKind {
        RealizationKind::Hybrid
    }

    fn staging_bytes(
        &self,
        manifest: &RealizationDescriptor,
        blobs: &VerifiedBlobSet,
        staging: &StagingDir<'_>,
    ) -> Result<u64, ErrorCode> {
        let tree = extract(manifest, blobs, staging, false)?;
        let metadata = staging_entry_reserve(staging)?
            .checked_mul((tree.entries + tree.directories.len() + 4) as u64)
            .ok_or(ErrorCode::CapacityExceeded)?;
        // One inventory in the installation and one anchored in the blob store.
        tree.bytes
            .checked_add(metadata)
            .and_then(|size| size.checked_add(2 * MAX_INVENTORY_BYTES))
            .ok_or(ErrorCode::CapacityExceeded)
    }

    fn realize(
        &self,
        manifest: &RealizationDescriptor,
        blobs: &VerifiedBlobSet,
        staging: &StagingDir<'_>,
    ) -> Result<StagedRuntime, ErrorCode> {
        let tree = extract(manifest, blobs, staging, true)?;
        let (interpreter, libraries) = runtime_paths(manifest, &tree);
        if !tree
            .files
            .get(&interpreter.to_ascii_lowercase())
            .is_some_and(|file| file.path == interpreter && file.executable)
        {
            return Err(INTEGRITY);
        }
        let inventory = Inventory {
            version: 1,
            components: component_binding(manifest),
            interpreter,
            libraries,
            files: tree.files.into_values().collect(),
        };
        let bytes = serde_json::to_vec(&inventory).map_err(|_| INTEGRITY)?;
        if bytes.len() as u64 > MAX_INVENTORY_BYTES {
            return Err(INTEGRITY);
        }
        let file = stage_preparation_entry(
            staging.root,
            &staging.child(INVENTORY_FILE)?,
            bytes.as_slice(),
            bytes.len() as u64,
            false,
            staging.cancelled,
        )
        .map_err(platform_error)?;
        inventory.runtime(staging, file)
    }

    fn inspect(
        &self,
        manifest: &RealizationDescriptor,
        installation: &StagingDir<'_>,
    ) -> Result<StagedRuntime, ErrorCode> {
        check_cancelled(installation.cancelled)?;
        let path = installation.child(INVENTORY_FILE)?;
        let bytes = read_inventory(installation, &path)?;
        let inventory: Inventory = decode_json(&bytes).map_err(|_| INTEGRITY)?;
        if inventory.version != 1 || inventory.components != component_binding(manifest) {
            return Err(INTEGRITY);
        }
        let mut tree = Extraction::default();
        for file in &inventory.files {
            check_cancelled(installation.cancelled)?;
            tree.account(file.byte_length)?;
            if !file.path.starts_with("runtime/") {
                return Err(INTEGRITY);
            }
            validate_manifest_relative_path(&file.path).map_err(|_| INTEGRITY)?;
            ContentDigest::parse(file.sha256.clone()).map_err(|_| INTEGRITY)?;
            tree.check_path(&file.path, false, false)?;
            tree.files.insert(
                file.path.to_ascii_lowercase(),
                Member {
                    path: file.path.clone(),
                    sha256: String::new(),
                    byte_length: 0,
                    executable: file.executable,
                },
            );
        }
        let (interpreter, libraries) = runtime_paths(manifest, &tree);
        if inventory.interpreter != interpreter
            || inventory.libraries != libraries
            || !tree
                .files
                .get(&interpreter.to_ascii_lowercase())
                .is_some_and(|file| file.path == interpreter && file.executable)
        {
            return Err(INTEGRITY);
        }
        let file = StagedPreparationFile::new(
            path,
            hex(&Sha256::digest(&bytes)),
            bytes.len() as u64,
            false,
        );
        inventory.runtime(installation, file)
    }
}

pub(super) fn staging_entry_reserve(staging: &StagingDir<'_>) -> Result<u64, ErrorCode> {
    let allocation = staging
        .root
        .allocation_unit_bytes()
        .map_err(platform_error)?;
    STAGING_ENTRY_OVERHEAD
        .checked_add(allocation)
        .ok_or(ErrorCode::CapacityExceeded)
}

fn extract(
    manifest: &RealizationDescriptor,
    blobs: &VerifiedBlobSet,
    staging: &StagingDir<'_>,
    write: bool,
) -> Result<Extraction, ErrorCode> {
    let mut tree = Extraction::default();
    for role in [
        Role::InterpreterArchive,
        Role::Wheel,
        Role::Overlay,
        Role::PythonModule,
    ] {
        for component in manifest
            .components
            .iter()
            .filter(|component| Role::parse(&component.role) == Some(role))
        {
            let blob = blobs
                .iter()
                .find(|blob| {
                    blob.sha256() == component.sha256 && blob.length() == component.byte_length
                })
                .ok_or(INTEGRITY)?;
            let source = staging
                .root
                .open_read_only(blob.relative_path())
                .map_err(platform_error)?;
            let mut source = BufReader::new(source);
            let (length, digest) = hash_reader(&mut source, blob.length(), staging)?;
            if length != blob.length() || digest != component.sha256 {
                return Err(INTEGRITY);
            }
            source.seek(SeekFrom::Start(0)).map_err(|_| INTEGRITY)?;
            let name = component.filename.to_ascii_lowercase();
            let mut extractor = Component {
                role,
                site_packages: site_packages(manifest),
                staging,
                tree: &mut tree,
                seen: BTreeSet::new(),
                write,
            };
            if role == Role::PythonModule {
                let path = component.python_module_path().ok_or(INTEGRITY)?;
                extractor.python_module(&path, length, source)?;
            } else if name.ends_with(".tar.gz") {
                extractor.tar(flate2::read::MultiGzDecoder::new(source))?;
            } else if name.ends_with(".tar.zst") {
                let mut decoder =
                    ruzstd::decoding::StreamingDecoder::new(source).map_err(|_| INTEGRITY)?;
                extractor.tar(&mut decoder)?;
                let (mut source, frame) = decoder.into_parts();
                if !frame.is_finished()
                    || source.read(&mut [0]).map_err(|_| INTEGRITY)? != 0
                    || frame
                        .get_checksum_from_data()
                        .is_some_and(|expected| frame.get_calculated_checksum() != Some(expected))
                {
                    return Err(INTEGRITY);
                }
            } else {
                extractor.zip(source)?;
            }
        }
    }
    Ok(tree)
}

impl Inventory {
    fn runtime(
        self,
        staging: &StagingDir<'_>,
        inventory: StagedPreparationFile,
    ) -> Result<StagedRuntime, ErrorCode> {
        let mut files = Vec::with_capacity(self.files.len() + 1);
        for member in self.files {
            files.push(StagedPreparationFile::new(
                staging.child(&member.path)?,
                member.sha256,
                member.byte_length,
                member.executable,
            ));
        }
        files.push(inventory);
        Ok(StagedRuntime {
            interpreter: staging.child(&self.interpreter)?,
            libraries: staging.child(&self.libraries)?,
            files,
        })
    }
}

/// Verify the manifest against the digest retained by the Store at activation.
/// Hashing only the installed manifest would permit the payload and its
/// inventory entry to be rewritten together.
pub(super) fn check_inventory_binding(
    runtime: &StagedRuntime,
    installation: &StagingDir<'_>,
    recorded: &[ContentDigest],
) -> Result<(), ErrorCode> {
    let path = installation.child(INVENTORY_FILE)?;
    if runtime.files.iter().any(|file| {
        file.path() == &path
            && recorded
                .iter()
                .any(|digest| digest.as_str() == file.sha256())
    }) {
        Ok(())
    } else {
        Err(INTEGRITY)
    }
}

fn component_binding(manifest: &RealizationDescriptor) -> Vec<String> {
    manifest
        .components
        .iter()
        .map(|entry| {
            let binding = format!(
                "{}:{}:{}:{}",
                entry.role, entry.filename, entry.sha256, entry.byte_length
            );
            if Role::parse(&entry.role) == Some(Role::PythonModule) {
                format!("{binding}:{}", entry.name)
            } else {
                binding
            }
        })
        .collect()
}

pub(super) fn site_packages(manifest: &RealizationDescriptor) -> String {
    match manifest.python_spec.architecture {
        PythonArchitecture::X86_64PcWindowsMsvc => "Lib/site-packages".into(),
        PythonArchitecture::Aarch64AppleDarwin => {
            let version = &manifest.python_spec.version;
            let major_minor = version
                .rsplit_once('.')
                .map_or(version.as_str(), |(short, _)| short);
            format!("lib/python{major_minor}/site-packages")
        }
    }
}

fn runtime_paths(manifest: &RealizationDescriptor, tree: &Extraction) -> (String, String) {
    let (interpreter, native) = match manifest.python_spec.architecture {
        PythonArchitecture::X86_64PcWindowsMsvc => ("runtime/python.exe", "runtime/DLLs"),
        PythonArchitecture::Aarch64AppleDarwin => ("runtime/bin/python3", "runtime/lib"),
    };
    let torch = format!("runtime/{}/torch/lib", site_packages(manifest));
    let libraries = [torch.as_str(), native]
        .into_iter()
        .find(|path| {
            let prefix = format!("{}/", path.to_ascii_lowercase());
            tree.files
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(name, _)| name.starts_with(&prefix))
        })
        .unwrap_or("runtime");
    (interpreter.into(), libraries.into())
}

#[derive(Default)]
struct Extraction {
    entries: usize,
    bytes: u64,
    files: BTreeMap<String, Member>,
    directories: BTreeMap<String, String>,
    overlays: BTreeSet<String>,
}

impl Extraction {
    fn account(&mut self, length: u64) -> Result<(), ErrorCode> {
        self.entries += 1;
        self.bytes = self.bytes.checked_add(length).ok_or(INTEGRITY)?;
        if self.entries > MAX_ENTRIES || self.bytes > MAX_EXTRACTED_BYTES {
            return Err(ErrorCode::CapacityExceeded);
        }
        Ok(())
    }

    fn check_path(&mut self, path: &str, directory: bool, overlay: bool) -> Result<(), ErrorCode> {
        for end in path
            .match_indices('/')
            .map(|(i, _)| i)
            .chain(directory.then_some(path.len()))
        {
            let prefix = &path[..end];
            let key = prefix.to_ascii_lowercase();
            if self.files.contains_key(&key) {
                return Err(INTEGRITY);
            }
            if self.directories.entry(key).or_insert_with(|| prefix.into()) != prefix {
                return Err(INTEGRITY);
            }
            if self.directories.len() > 2 * MAX_ENTRIES {
                return Err(ErrorCode::CapacityExceeded);
            }
        }
        if !directory {
            let key = path.to_ascii_lowercase();
            if self.directories.contains_key(&key)
                || self
                    .files
                    .get(&key)
                    .is_some_and(|prior| !overlay || prior.path != path)
                || (overlay && !self.overlays.insert(key))
            {
                return Err(INTEGRITY);
            }
        }
        Ok(())
    }

    fn check_module_target(&self, base: &str, module: &str) -> Result<(), ErrorCode> {
        let target = format!("{base}{module}").to_ascii_lowercase();
        if self.directories.contains_key(&target) {
            return Err(INTEGRITY);
        }
        let (parent, leaf) = target.rsplit_once('/').ok_or(INTEGRITY)?;
        // Python can read an existing bytecode cache even with writes disabled.
        let cache = format!("{parent}/__pycache__/{leaf}.");
        if self
            .files
            .range(cache.clone()..)
            .map_while(|(path, _)| path.strip_prefix(&cache))
            .any(|suffix| suffix == "pyc" || suffix.ends_with(".pyc"))
        {
            return Err(INTEGRITY);
        }
        // A source, bytecode or extension module at any segment can shadow
        // the imported module or one of its parent packages.
        for end in module
            .match_indices('/')
            .map(|(end, _)| end)
            .chain(std::iter::once(module.len()))
        {
            let prefix = format!("{base}{}.", &module[..end]).to_ascii_lowercase();
            let shadowed = self
                .files
                .range(prefix.clone()..)
                .map_while(|(path, _)| path.strip_prefix(&prefix))
                .any(|suffix| {
                    matches!(suffix, "py" | "pyc" | "pyd" | "so")
                        || suffix.ends_with(".pyd")
                        || suffix.ends_with(".so")
                });
            if shadowed {
                return Err(INTEGRITY);
            }
        }
        Ok(())
    }
}

struct Component<'a, 'root> {
    role: Role,
    site_packages: String,
    staging: &'a StagingDir<'root>,
    tree: &'a mut Extraction,
    seen: BTreeSet<String>,
    write: bool,
}

impl Component<'_, '_> {
    fn python_module(
        &mut self,
        member: &str,
        length: u64,
        reader: impl Read,
    ) -> Result<(), ErrorCode> {
        self.tree.account(length)?;
        let base = format!("runtime/{}/", self.site_packages);
        let module = member.strip_suffix(".py").ok_or(INTEGRITY)?;
        self.tree.check_module_target(&base, module)?;
        let path = format!("{base}{member}");
        self.tree.check_path(&path, false, false)?;
        self.stage_member(path, length, false, reader)
    }

    fn zip(&mut self, source: impl Read + Seek) -> Result<(), ErrorCode> {
        let mut archive = hybrid_zip::open(source, MAX_ENTRIES - self.tree.entries)?;
        for index in 0..archive.len() {
            check_cancelled(self.staging.cancelled)?;
            let mut entry = archive.by_index(index).map_err(|_| INTEGRITY)?;
            let name = std::str::from_utf8(entry.name_raw())
                .map_err(|_| INTEGRITY)?
                .to_owned();
            let directory = entry.is_dir();
            let mode = entry.unix_mode().unwrap_or(0);
            let entry_type = mode & 0o170000;
            if entry.is_symlink()
                || !matches!(entry_type, 0 | 0o100000 | 0o040000)
                || (entry_type == 0o040000 && !directory)
            {
                return Err(INTEGRITY);
            }
            self.member(&name, directory, entry.size(), mode, &mut entry)?;
        }
        Ok(())
    }

    fn tar(&mut self, source: impl Read) -> Result<(), ErrorCode> {
        let mut archive = tar::Archive::new(source);
        let mut extended_path = None;
        for entry in archive.entries().map_err(|_| INTEGRITY)?.raw(true) {
            check_cancelled(self.staging.cancelled)?;
            let mut entry = entry.map_err(|_| INTEGRITY)?;
            let kind = entry.header().entry_type();
            let length = entry.size();
            if kind.is_gnu_longname() || kind.is_pax_local_extensions() {
                self.tree.account(length)?;
                if length > MAX_TAR_EXTENSION_BYTES || extended_path.is_some() {
                    return Err(INTEGRITY);
                }
                if kind.is_gnu_longname() {
                    let mut name = Vec::new();
                    entry.read_to_end(&mut name).map_err(|_| INTEGRITY)?;
                    if name.pop() != Some(0) {
                        return Err(INTEGRITY);
                    }
                    extended_path = Some(name);
                } else {
                    let mut path = None;
                    for extension in entry
                        .pax_extensions()
                        .map_err(|_| INTEGRITY)?
                        .ok_or(INTEGRITY)?
                    {
                        let extension = extension.map_err(|_| INTEGRITY)?;
                        match extension.key().map_err(|_| INTEGRITY)? {
                            "path" if path.is_none() => {
                                path = Some(extension.value_bytes().to_vec())
                            }
                            "mtime" | "atime" | "ctime" | "uid" | "gid" | "uname" | "gname" => {}
                            _ => return Err(INTEGRITY),
                        }
                    }
                    extended_path = Some(path.unwrap_or_default());
                }
                continue;
            }
            if !kind.is_file() && !kind.is_dir() {
                return Err(INTEGRITY);
            }
            let raw = extended_path
                .take()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| entry.path_bytes().into_owned());
            let name = std::str::from_utf8(&raw).map_err(|_| INTEGRITY)?;
            let mode = entry.header().mode().map_err(|_| INTEGRITY)?;
            self.member(name, kind.is_dir(), length, mode, &mut entry)?;
        }
        if extended_path.is_some() {
            return Err(INTEGRITY);
        }
        // The archive reader stops at its first zero header. Consume only
        // bounded zero padding, forcing decoder checksum validation at EOF.
        let mut source = archive.into_inner().take(64 * 1024 + 1);
        let mut tail = Vec::new();
        source.read_to_end(&mut tail).map_err(|_| INTEGRITY)?;
        if tail.len() > 64 * 1024 || tail.iter().any(|byte| *byte != 0) {
            return Err(INTEGRITY);
        }
        Ok(())
    }

    fn member(
        &mut self,
        name: &str,
        directory: bool,
        length: u64,
        mode: u32,
        reader: impl Read,
    ) -> Result<(), ErrorCode> {
        self.tree.account(length)?;
        let name = if directory {
            name.strip_suffix('/').unwrap_or(name)
        } else {
            name
        };
        validate_manifest_relative_path(name).map_err(|_| INTEGRITY)?;
        if !self.seen.insert(name.to_ascii_lowercase()) || (directory && length != 0) {
            return Err(INTEGRITY);
        }
        let path = match self.role {
            Role::InterpreterArchive if directory && name == "python" => return Ok(()),
            Role::InterpreterArchive => {
                format!("runtime/{}", name.strip_prefix("python/").unwrap_or(name))
            }
            Role::Wheel => match wheel_destination(name, directory, &self.site_packages)? {
                Some(path) => path,
                None => return Ok(()),
            },
            Role::Overlay => format!("runtime/{name}"),
            Role::PythonModule => return Err(INTEGRITY),
        };
        validate_manifest_relative_path(&path).map_err(|_| INTEGRITY)?;
        self.tree
            .check_path(&path, directory, self.role == Role::Overlay)?;
        if directory {
            return Ok(());
        }
        let executable = mode & 0o111 != 0 || path == "runtime/python.exe";
        self.stage_member(path, length, executable, reader)
    }

    fn stage_member(
        &mut self,
        path: String,
        length: u64,
        executable: bool,
        reader: impl Read,
    ) -> Result<(), ErrorCode> {
        let destination = self.staging.child(&path)?;
        if !self.write {
            self.tree.files.insert(
                path.to_ascii_lowercase(),
                Member {
                    path,
                    sha256: String::new(),
                    byte_length: length,
                    executable,
                },
            );
            return Ok(());
        }
        let stage = if self.tree.files.contains_key(&path.to_ascii_lowercase()) {
            stage_preparation_entry_replace
        } else {
            stage_preparation_entry
        };
        let file = stage(
            self.staging.root,
            &destination,
            reader,
            length,
            executable,
            self.staging.cancelled,
        )
        .map_err(|error| {
            if self
                .staging
                .cancelled
                .load(std::sync::atomic::Ordering::Acquire)
            {
                ErrorCode::EngineStopping
            } else {
                platform_error(error)
            }
        })?;
        self.tree.files.insert(
            path.to_ascii_lowercase(),
            Member {
                path,
                sha256: file.sha256().into(),
                byte_length: file.length(),
                executable,
            },
        );
        Ok(())
    }
}

fn wheel_destination(
    name: &str,
    directory: bool,
    site_packages: &str,
) -> Result<Option<String>, ErrorCode> {
    let (top, rest) = name.split_once('/').unwrap_or((name, ""));
    if !top.to_ascii_lowercase().ends_with(".data") {
        return Ok(Some(format!("runtime/{site_packages}/{name}")));
    }
    let (scheme, member) = rest.split_once('/').unwrap_or((rest, ""));
    match scheme {
        "" | "purelib" | "platlib" | "data" if directory && member.is_empty() => Ok(None),
        "purelib" | "platlib" if !member.is_empty() => {
            Ok(Some(format!("runtime/{site_packages}/{member}")))
        }
        "data" if !member.is_empty() => Ok(Some(format!("runtime/{member}"))),
        "" | "purelib" | "platlib" | "data" => Err(INTEGRITY),
        _ => Err(ErrorCode::IncompatibleProfile),
    }
}

fn hash_reader(
    mut reader: impl Read,
    maximum: u64,
    staging: &StagingDir<'_>,
) -> Result<(u64, String), ErrorCode> {
    let mut buffer = vec![0; 64 * 1024];
    let mut length = 0_u64;
    let mut hash = Sha256::new();
    loop {
        check_cancelled(staging.cancelled)?;
        let count = reader.read(&mut buffer).map_err(|_| INTEGRITY)?;
        if count == 0 {
            break;
        }
        length = length.checked_add(count as u64).ok_or(INTEGRITY)?;
        if length > maximum {
            return Err(INTEGRITY);
        }
        hash.update(&buffer[..count]);
    }
    Ok((length, hex(&hash.finalize())))
}

pub(super) fn read_inventory(
    staging: &StagingDir<'_>,
    path: &RelativePath,
) -> Result<Vec<u8>, ErrorCode> {
    let file = staging.root.open_read_only(path).map_err(|error| {
        if matches!(error, dissect3d_platform::PlatformError::NotFound) {
            INTEGRITY
        } else {
            platform_error(error)
        }
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_INVENTORY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INTEGRITY)?;
    check_cancelled(staging.cancelled)?;
    if bytes.len() as u64 > MAX_INVENTORY_BYTES {
        return Err(INTEGRITY);
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[path = "hybrid_realizer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "hybrid_wheel_destination_tests.rs"]
mod wheel_destination_tests;
