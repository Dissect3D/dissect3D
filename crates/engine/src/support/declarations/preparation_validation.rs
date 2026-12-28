//! Validation of managed preparation declarations.
//!
//! A runtime may declare a closed `realization` descriptor and a support
//! declaration may specify acquisition details on `assets[]` entries.
//! Both are optional for compatibility with earlier declarations. Released
//! declarations pin immutable revisions and file digests. Only development
//! declarations may resolve a mutable upstream ref once before staging.
//!
//! Manifest paths stay relative and refuse parent traversal, drive letters,
//! UNC prefixes, alternate data streams, backslashes, device names and
//! trailing dots or spaces for portable confinement. Verification accepts
//! only the declared probe types and has no field for arbitrary commands.

use super::*;
use dissect3d_platform::RelativePath;

/// Released declarations are immutable; development ones may evolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReleaseStage {
    Released,
    Development,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RealizationKind {
    WheelClosure,
    CuratedBundle,
    Hybrid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HybridComponentRole {
    InterpreterArchive,
    Wheel,
    Overlay,
    PythonModule,
}

impl HybridComponentRole {
    pub(crate) fn parse(role: &str) -> Option<Self> {
        match role {
            "interpreter_archive" => Some(Self::InterpreterArchive),
            "wheel" => Some(Self::Wheel),
            "overlay" => Some(Self::Overlay),
            "python_module" => Some(Self::PythonModule),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PythonSpec {
    pub(crate) version: String,
    /// The CPython ABI tag of `version`, such as `cp311`.
    pub(crate) abi: String,
    pub(crate) architecture: PythonArchitecture,
    pub(crate) sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub(crate) enum PythonArchitecture {
    #[serde(rename = "x86_64-pc-windows-msvc")]
    X86_64PcWindowsMsvc,
    #[serde(rename = "aarch64-apple-darwin")]
    Aarch64AppleDarwin,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RealizationComponent {
    pub(crate) role: String,
    pub(crate) name: String,
    pub(crate) provider_id: String,
    pub(crate) source_uri: String,
    pub(crate) filename: String,
    pub(crate) version: String,
    pub(crate) sha256: String,
    pub(crate) byte_length: u64,
    pub(crate) license_id: String,
    pub(crate) provenance: String,
}

impl RealizationComponent {
    pub(crate) fn python_module_path(&self) -> Option<String> {
        let (_, leaf) = self.name.rsplit_once('.')?;
        if !module_name(&self.name)
            || self.filename.strip_suffix(".py") != Some(leaf)
            || !(1..=1_048_576).contains(&self.byte_length)
            || matches!(
                leaf.to_ascii_lowercase().as_str(),
                "__init__" | "__main__" | "sitecustomize" | "usercustomize"
            )
        {
            return None;
        }
        let path = format!("{}.py", self.name.replace('.', "/"));
        validate_manifest_relative_path(&path).ok()?;
        Some(path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeclaredAccelerator {
    NvidiaCuda,
    AppleMps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeclaredOs {
    Windows,
    Macos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeclaredArch {
    X86_64,
    Aarch64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcceleratorTarget {
    pub(crate) kind: DeclaredAccelerator,
    pub(crate) os: DeclaredOs,
    pub(crate) arch: DeclaredArch,
    #[serde(default)]
    pub(crate) min_driver_version: Option<String>,
    #[serde(default)]
    pub(crate) cuda_runtime_family: Option<String>,
}

/// Closed declarative probes; none can carry a command line.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum VerifyProbe {
    PythonVersion { exact: String },
    ImportModule { module: String },
    LoadNativeLib { library: String },
    // Empty struct variants: serde ignores extra fields on internally tagged
    // unit variants even under `deny_unknown_fields`.
    AdapterHostHandshake {},
    FallbackGuardCheck {},
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RealizationDescriptor {
    pub(crate) kind: RealizationKind,
    pub(crate) python_spec: PythonSpec,
    pub(crate) components: Vec<RealizationComponent>,
    pub(crate) accelerator_target: AcceleratorTarget,
    /// The runtime's top-level fallback list must be absent, empty or
    /// identical to this list, so the two declarations cannot conflict.
    #[serde(default)]
    pub(crate) declared_cpu_fallbacks: Vec<String>,
    pub(crate) verify_probes: Vec<VerifyProbe>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccessPrerequisite {
    None,
    TokenRequired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssetFileSpec {
    pub(crate) relative_path: RelativePath,
    /// Absent only for a development declaration that names a mutable ref.
    pub(crate) sha256: Option<String>,
    pub(crate) byte_length: u64,
}

/// One support asset's acquisition closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssetClosure {
    pub(crate) asset_id: String,
    pub(crate) role: String,
    pub(crate) provider_id: String,
    pub(crate) source_repo: String,
    pub(crate) immutable_revision: Option<String>,
    pub(crate) mutable_ref: Option<String>,
    pub(crate) files: Vec<AssetFileSpec>,
    pub(crate) license_id: String,
    pub(crate) access_prerequisite: AccessPrerequisite,
}

pub(super) const CLOSURE_KEYS: [&str; 5] = [
    "provider_id",
    "immutable_revision",
    "mutable_ref",
    "files",
    "access_prerequisite",
];
const MAX_MANIFEST_PATH_BYTES: usize = 1024;
const MAX_CLOSURE_FILES: usize = 4096;

/// Confine one manifest path to its staging root, lexically and on every
/// platform. Never touches the filesystem.
pub(crate) fn validate_manifest_relative_path(raw: &str) -> Result<RelativePath, CatalogError> {
    // ASCII only: case folding and Unicode normalization differ between
    // filesystems, so non-ASCII names could merge. Windows-reserved
    // characters would fail at staging there.
    if raw.len() > MAX_MANIFEST_PATH_BYTES
        || !raw.bytes().all(|b| (0x20..0x7f).contains(&b))
        || raw.bytes().any(|b| b"<>\"|?*".contains(&b))
        || raw.split('/').any(|component| component.len() > 255)
    {
        return Err(CatalogError::InvalidPackage);
    }
    // RelativePath refuses empty, absolute, backslash, `:` (drive letters and
    // ADS), `.`/`..`, empty components, trailing dot/space and device names.
    RelativePath::parse(raw).map_err(|_| CatalogError::InvalidPackage)
}

/// The optional `release_stage` of a support or runtime declaration.
pub(super) fn release_stage(value: &Value) -> Result<ReleaseStage, CatalogError> {
    match value.get("release_stage") {
        None => Ok(ReleaseStage::Released),
        Some(stage) => decode_part(stage),
    }
}

fn decode_part<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, CatalogError> {
    let bytes = serde_json::to_vec(value).map_err(|_| CatalogError::InvalidPackage)?;
    decode_json(&bytes).map_err(|_| CatalogError::InvalidPackage)
}

fn provider_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn immutable_revision(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mutable_ref(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// `cp3<minor>` for an exact `3.<minor>.<patch>` version.
fn abi_matches(abi: &str, version: &str) -> bool {
    version
        .split('.')
        .nth(1)
        .is_some_and(|minor| abi == format!("cp3{minor}"))
}

fn exact_python_version(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 3
        && parts[0] == "3"
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && !(part.len() > 1 && part.starts_with('0'))
        })
}

/// An exact PEP 440-style release such as `2.4.1` or `2.4.1+cu124`: never a
/// range, wildcard or list.
fn exact_package_version(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_digit()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

fn dotted_number(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn module_name(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.split('.').all(|part| {
            part.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// A single safe file name (no directories).
fn file_name(value: &str) -> bool {
    !value.contains('/')
        && !value.starts_with('-')
        && validate_manifest_relative_path(value).is_ok()
}

/// Whether a wheel's compatibility tags admit the declared interpreter. A
/// Linux-only, other-architecture or newer-interpreter wheel is refused
/// before download. Verification probes then check whether the native
/// libraries inside load.
fn wheel_matches(filename: &str, python: &PythonSpec) -> bool {
    let Some(stem) = filename.strip_suffix(".whl") else {
        return false;
    };
    let fields: Vec<&str> = stem.split('-').collect();
    // name-version[-build]-python-abi-platform
    let [_, _, .., pythons, abis, platforms] = fields.as_slice() else {
        return false;
    };
    if fields.len() > 6 {
        return false;
    }
    let platform = platforms.split('.').any(|tag| {
        tag == "any"
            || match python.architecture {
                PythonArchitecture::X86_64PcWindowsMsvc => tag == "win_amd64",
                PythonArchitecture::Aarch64AppleDarwin => {
                    tag.starts_with("macosx_")
                        && (tag.ends_with("_arm64") || tag.ends_with("_universal2"))
                }
            }
    });
    let minor = |tag: &str, prefix: &str| -> Option<u32> { tag.strip_prefix(prefix)?.parse().ok() };
    let current = minor(&python.abi, "cp3");
    let no_newer = |tag: &str, prefix: &str| minor(tag, prefix).is_some_and(|n| Some(n) <= current);
    let interpreter = pythons.split('.').any(|tag| {
        abis.split('.').any(|abi| match abi {
            "none" => tag == "py3" || tag == python.abi || no_newer(tag, "py3"),
            "abi3" => no_newer(tag, "cp3"),
            exact => exact == python.abi && tag == python.abi,
        })
    });
    platform && interpreter
}

/// Only an exact HTTPS source: no VCS, local file, editable or plain HTTP.
fn https_source(value: &str) -> Result<(), CatalogError> {
    let parsed = url::Url::parse(value).map_err(|_| CatalogError::InvalidPackage)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(CatalogError::InvalidPackage);
    }
    credential_free_provenance(&Value::String(value.to_owned()))
}

pub(super) fn validate_realization(
    value: &Value,
    stage: ReleaseStage,
) -> Result<RealizationDescriptor, CatalogError> {
    let realization: RealizationDescriptor = decode_part(value)?;
    let _ = stage; // Realizations always pin components, in every stage.
    let python = &realization.python_spec;
    if !exact_python_version(&python.version)
        || !abi_matches(&python.abi, &python.version)
        || !is_digest(&python.sha256)
    {
        return Err(CatalogError::InvalidPackage);
    }
    if realization.components.is_empty() || realization.components.len() > 1024 {
        return Err(CatalogError::InvalidPackage);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut interpreter_count = 0;
    let mut wheel_count = 0;
    for component in &realization.components {
        if !valid_name(&component.role)
            || !valid_name(&component.name)
            || !ids.insert(component.name.as_str())
            || !names.insert(component.filename.to_ascii_lowercase())
            || !provider_id(&component.provider_id)
            || !file_name(&component.filename)
            || !exact_package_version(&component.version)
            || !is_digest(&component.sha256)
            || component.byte_length == 0
            || !valid_name(&component.license_id)
            || component.provenance.is_empty()
            || component.provenance.len() > 4096
        {
            return Err(CatalogError::InvalidPackage);
        }
        https_source(&component.source_uri)?;
        let lower = component.filename.to_ascii_lowercase();
        let hybrid_role = HybridComponentRole::parse(&component.role);
        if hybrid_role == Some(HybridComponentRole::PythonModule)
            && realization.kind != RealizationKind::Hybrid
        {
            return Err(CatalogError::InvalidPackage);
        }
        let packaged = match realization.kind {
            // Binary wheels only: an sdist, VCS checkout or editable install
            // would compile or execute upstream code at preparation time.
            RealizationKind::WheelClosure => wheel_matches(&lower, python),
            RealizationKind::CuratedBundle => {
                lower.ends_with(".zip") || lower.ends_with(".tar") || lower.ends_with(".tar.zst")
            }
            RealizationKind::Hybrid => {
                let archive = [".zip", ".tar.gz", ".tar.zst"]
                    .iter()
                    .any(|suffix| lower.ends_with(suffix));
                match hybrid_role {
                    Some(HybridComponentRole::InterpreterArchive) => {
                        interpreter_count += 1;
                        archive && component.sha256 == python.sha256
                    }
                    Some(HybridComponentRole::Wheel) => {
                        wheel_count += 1;
                        wheel_matches(&lower, python)
                    }
                    Some(HybridComponentRole::Overlay) => archive,
                    Some(HybridComponentRole::PythonModule) => {
                        component.python_module_path().is_some()
                    }
                    None => false,
                }
            }
        };
        if !packaged {
            return Err(CatalogError::InvalidPackage);
        }
    }
    if realization.kind == RealizationKind::Hybrid && (interpreter_count != 1 || wheel_count == 0) {
        return Err(CatalogError::InvalidPackage);
    }
    let target = &realization.accelerator_target;
    // The interpreter architecture fixes the OS and CPU; MPS needs macOS on
    // Apple Silicon and CUDA needs Windows on x86-64.
    let platform_ok = match (python.architecture, target.kind) {
        (PythonArchitecture::X86_64PcWindowsMsvc, DeclaredAccelerator::NvidiaCuda) => {
            target.os == DeclaredOs::Windows && target.arch == DeclaredArch::X86_64
        }
        (PythonArchitecture::Aarch64AppleDarwin, DeclaredAccelerator::AppleMps) => {
            target.os == DeclaredOs::Macos && target.arch == DeclaredArch::Aarch64
        }
        _ => false,
    };
    let cuda_only = |field: &Option<String>, valid: fn(&str) -> bool| match field {
        None => true,
        Some(value) => target.kind == DeclaredAccelerator::NvidiaCuda && valid(value),
    };
    if !platform_ok
        || !cuda_only(&target.min_driver_version, dotted_number)
        || !cuda_only(&target.cuda_runtime_family, valid_name)
        || realization.declared_cpu_fallbacks.len() > 64
        || realization.declared_cpu_fallbacks.iter().any(|fallback| {
            fallback.is_empty() || fallback.len() > 256 || fallback.chars().any(char::is_control)
        })
    {
        return Err(CatalogError::InvalidPackage);
    }
    for probe in &realization.verify_probes {
        let valid = match probe {
            VerifyProbe::PythonVersion { exact } => *exact == python.version,
            VerifyProbe::ImportModule { module } => module_name(module),
            VerifyProbe::LoadNativeLib { library } => file_name(library),
            VerifyProbe::AdapterHostHandshake {} | VerifyProbe::FallbackGuardCheck {} => true,
        };
        if !valid {
            return Err(CatalogError::InvalidPackage);
        }
    }
    if realization.verify_probes.len() > 64 {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(realization)
}

/// The closure carried by one support `assets[]` entry, if any. An entry with
/// no closure keys keeps its earlier meaning; an entry with any of them must
/// carry a complete, closed closure.
pub(super) fn validate_asset_closure(
    asset: &Value,
    license_id: &str,
    stage: ReleaseStage,
) -> Result<Option<AssetClosure>, CatalogError> {
    let map = asset.as_object().ok_or(CatalogError::InvalidPackage)?;
    if !CLOSURE_KEYS.iter().any(|key| map.contains_key(*key)) {
        return Ok(None);
    }
    let provider = string(&asset["provider_id"]).ok_or(CatalogError::InvalidPackage)?;
    let access: AccessPrerequisite = decode_part(&asset["access_prerequisite"])?;
    let immutable = match asset.get("immutable_revision") {
        Some(value) => Some(string(value).ok_or(CatalogError::InvalidPackage)?),
        None => None,
    };
    let mutable = match asset.get("mutable_ref") {
        Some(value) => Some(string(value).ok_or(CatalogError::InvalidPackage)?),
        None => None,
    };
    let pins_ok = match (stage, immutable, mutable) {
        (_, Some(revision), None) => immutable_revision(revision),
        // Development refs are resolved before any files are acquired.
        (ReleaseStage::Development, None, Some(reference)) => mutable_ref(reference),
        _ => false,
    };
    if !provider_id(provider) || !pins_ok || license_id.is_empty() {
        return Err(CatalogError::InvalidPackage);
    }
    let entries = array(&asset["files"], MAX_CLOSURE_FILES).ok_or(CatalogError::InvalidPackage)?;
    if entries.is_empty() {
        return Err(CatalogError::InvalidPackage);
    }
    let mut seen = BTreeSet::new();
    let mut files = Vec::with_capacity(entries.len());
    for entry in entries {
        require_keys(entry, &["relative_path", "sha256", "byte_length"])?;
        let raw = string(&entry["relative_path"]).ok_or(CatalogError::InvalidPackage)?;
        let relative_path = validate_manifest_relative_path(raw)?;
        // Case-insensitive filesystems would merge differently cased paths.
        if !seen.insert(raw.to_ascii_lowercase()) {
            return Err(CatalogError::InvalidPackage);
        }
        let sha256 = if entry["sha256"].is_null() && mutable.is_some() {
            None
        } else {
            Some(digest_value(&entry["sha256"])?.to_owned())
        };
        let byte_length =
            safe_integer(&entry["byte_length"]).ok_or(CatalogError::InvalidPackage)?;
        files.push(AssetFileSpec {
            relative_path,
            sha256,
            byte_length,
        });
    }
    Ok(Some(AssetClosure {
        asset_id: ident(&asset["id"])?.to_owned(),
        role: text(&asset["kind"], 4096)
            .ok_or(CatalogError::InvalidPackage)?
            .to_owned(),
        provider_id: provider.to_owned(),
        source_repo: text(&asset["source"], 4096)
            .filter(|source| !source.is_empty())
            .ok_or(CatalogError::InvalidPackage)?
            .to_owned(),
        immutable_revision: immutable.map(str::to_owned),
        mutable_ref: mutable.map(str::to_owned),
        files,
        license_id: license_id.to_owned(),
        access_prerequisite: access,
    }))
}

/// Cross-asset rules for one support's closures: either every asset is
/// closed or none is; no two files share a case-folded path or a file/folder
/// prefix (all assets stage under one installation root); and at most one
/// token-gated provider, since one request carries one credential.
pub(super) fn validate_support_closures(
    asset_count: usize,
    closures: &[AssetClosure],
) -> Result<(), CatalogError> {
    if !closures.is_empty() && closures.len() != asset_count {
        return Err(CatalogError::InvalidPackage);
    }
    let mut paths = BTreeSet::new();
    for closure in closures {
        for file in &closure.files {
            if !paths.insert(file.relative_path.as_str().to_ascii_lowercase()) {
                return Err(CatalogError::InvalidPackage);
            }
        }
    }
    for path in &paths {
        let mut prefix = String::new();
        for component in path.split('/') {
            if !prefix.is_empty() && paths.contains(&prefix) {
                return Err(CatalogError::InvalidPackage);
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
        }
    }
    let providers: BTreeSet<&str> = closures
        .iter()
        .filter(|closure| closure.access_prerequisite == AccessPrerequisite::TokenRequired)
        .map(|closure| closure.provider_id.as_str())
        .collect();
    if providers.len() > 1 {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(())
}

#[cfg(test)]
#[path = "preparation_validation_tests.rs"]
mod tests;
