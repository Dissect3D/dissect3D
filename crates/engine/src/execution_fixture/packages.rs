//! FEAT-15 `test-support` catalog packages and shared Python adapter host
//! profiles (`C-06`). Never compiled into the normal engine.
//!
//! A `--catalog-package <dir>` is matched to its `index.json` strictly by
//! the exact SHA-256 of each document file in `<dir>` and `<dir>/schemas`.
//! Every resolvable part-set binding whose support declares an
//! `adapter.entrypoint` on a `managed_python` runtime becomes one prepared
//! profile, launched as `python -m dissect3d_adapter_host` with the exact
//! adapter source path and digest. Unresolvable
//! bindings (for example an unknown task shape) stay inspectable only.
use super::sha256_hex;
use crate::domain::adapter_platform::PartSetPublishContext;
use crate::submission_fixture::{FixtureError, PreparedReadiness};
use crate::support::{Catalog, ControlledPackage, ResolvedSelection, Selection};
use dissect3d_api::{ContentDigest, PreparedReadiness as ReadinessSnapshot};
use dissect3d_platform::WorkerCommand;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Core host files hashed into `hello.worker_build_sha256`, in sorted order,
/// each fed as `<name>\n<bytes>\n` (plan Approach, `T-03`).
const HOST_FILES: [&str; 6] = [
    "__init__.py",
    "__main__.py",
    "context.py",
    "gate.py",
    "host.py",
    "protocol.py",
];
const HOST_PACKAGE: &str = "dissect3d_adapter_host";
/// Worker features the shared host announces and the engine requires.
const HOST_FEATURES: &[&str] = &["cooperative_cancel", "release_outcome"];
const HOST_FILE_BYTES_MAX: u64 = 1_048_576;
const PACKAGE_FILES_MAX: usize = 64;
const PACKAGE_DOCUMENT_BYTES_MAX: u64 = 262_144;
const ADAPTER_MODULE_BYTES_MAX: u64 = 1_048_576;
const CHECK_ID: &str = "test-support.python-host@1";
const REALIZATION: &str = "test-support-python";
/// Test-only fault selector read by reference adapters.
pub(crate) const FAULT_ENV: &str = "DISSECT3D_TEST_ADAPTER_FAULT";

/// The workspace root of this build, holding `dissect3d_adapter_host/`.
pub(crate) fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, FixtureError> {
    let metadata = std::fs::metadata(path).map_err(|_| FixtureError::Package)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(FixtureError::Package);
    }
    std::fs::read(path).map_err(|_| FixtureError::Package)
}

/// `hello.worker_build_sha256` of the shared adapter host under `repo_root`.
pub(crate) fn compute_adapter_host_sha256(repo_root: &Path) -> Result<String, FixtureError> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for name in HOST_FILES {
        let bytes = read_bounded(
            &repo_root.join(HOST_PACKAGE).join(name),
            HOST_FILE_BYTES_MAX,
        )?;
        digest.update(format!("{name}\n").as_bytes());
        digest.update(&bytes);
        digest.update(b"\n");
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// One loaded `--catalog-package` directory.
pub(crate) struct CatalogPackage {
    pub(crate) dir: PathBuf,
    pub(crate) package: ControlledPackage,
    pub(crate) support_refs: Vec<String>,
}

fn json_files(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), FixtureError> {
    for entry in std::fs::read_dir(dir).map_err(|_| FixtureError::Package)? {
        let path = entry.map_err(|_| FixtureError::Package)?.path();
        let is_json = path.extension().is_some_and(|ext| ext == "json");
        if is_json && path.file_name().is_some_and(|name| name != "index.json") {
            found.push(path);
            if found.len() > PACKAGE_FILES_MAX {
                return Err(FixtureError::Package);
            }
        }
    }
    Ok(())
}

/// Load one package directory, matching every `index.documents[]` entry to
/// exactly one file by SHA-256 and byte length.
pub(crate) fn load_package(dir: &Path) -> Result<CatalogPackage, FixtureError> {
    if !dir.is_absolute() {
        return Err(FixtureError::Package);
    }
    let index_bytes = read_bounded(&dir.join("index.json"), PACKAGE_DOCUMENT_BYTES_MAX)?;
    let index: Value = serde_json::from_slice(&index_bytes).map_err(|_| FixtureError::Package)?;
    let mut paths = Vec::new();
    json_files(dir, &mut paths)?;
    if dir.join("schemas").is_dir() {
        json_files(&dir.join("schemas"), &mut paths)?;
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in &paths {
        let bytes = read_bounded(path, PACKAGE_DOCUMENT_BYTES_MAX)?;
        files.push((sha256_hex(&bytes), bytes));
    }
    let entries = index["documents"].as_array().ok_or(FixtureError::Package)?;
    let mut document_bytes = Vec::with_capacity(entries.len());
    let mut support_refs = Vec::new();
    for entry in entries {
        let sha256 = entry["sha256"].as_str().ok_or(FixtureError::Package)?;
        let length = entry["byte_length"].as_u64().ok_or(FixtureError::Package)?;
        let mut matches = files.iter().filter(|(digest, _)| digest == sha256);
        let (Some((_, bytes)), None) = (matches.next(), matches.next()) else {
            return Err(FixtureError::Package);
        };
        if bytes.len() as u64 != length {
            return Err(FixtureError::Package);
        }
        document_bytes.push(bytes.clone());
        if entry["kind"] == "support" {
            let reference = entry["ref"].as_str().ok_or(FixtureError::Package)?;
            support_refs.push(reference.to_owned());
        }
    }
    Ok(CatalogPackage {
        dir: dir.to_path_buf(),
        package: ControlledPackage {
            index_bytes,
            document_bytes,
        },
        support_refs,
    })
}

/// Explicit launch options of the shared host (`C-06`).
#[derive(Clone, Debug, Default)]
pub(crate) struct HostLaunch {
    pub(crate) python_bin: PathBuf,
    pub(crate) disallow_undeclared_cpu_fallback: bool,
    pub(crate) network_denied: bool,
    pub(crate) inject_adapter_fault: Option<String>,
    pub(crate) inject_manifest_required_feature: Option<String>,
    pub(crate) fixture_cuda_mismatch: bool,
}

// Only the explicit test host runs this entry point. It uses the generic
// host's gate and witnesses verification and any unexpected adapter import.
const CUDA_MISMATCH_FIXTURE: &str = r#"
from functools import partial
from pathlib import Path
from tempfile import gettempdir
from dissect3d_adapter_host import __main__ as entry, host

scratch = Path(gettempdir())
load_adapter = host._load_adapter_module

def track_import(*args):
    (scratch / 'adapter-imported').touch()
    return load_adapter(*args)

def mismatched_device():
    (scratch / 'cuda-gate-checked').touch()
    return 'GPU-ffffffff-ffff-ffff-ffff-ffffffffffff'

host._load_adapter_module = track_import
entry.run = partial(entry.run, visible_uuid=mismatched_device)
raise SystemExit(entry.main())
"#;

/// One prepared Python adapter profile.
#[derive(Clone, Debug)]
pub(crate) struct PythonProfile {
    pub(crate) readiness: PreparedReadiness,
    pub(crate) package_dir: PathBuf,
    pub(crate) module: String,
    pub(crate) class_name: String,
    module_sha256: String,
    pub(crate) adapter_id: String,
    pub(crate) adapter_revision: String,
    pub(crate) required_features: Vec<String>,
    /// The exact resolution document handed to the host.
    pub(crate) resolution_document: Vec<u8>,
    pub(crate) part_set: PartSetPublishContext,
}

impl PythonProfile {
    /// The module path, after re-verifying its bytes against `adapter.sha256`.
    fn verified_module(&self) -> Result<(PathBuf, File), FixtureError> {
        let mut path = self.package_dir.clone();
        path.extend(self.module.split('.'));
        path.set_extension("py");
        let package_dir = self
            .package_dir
            .canonicalize()
            .map_err(|_| FixtureError::Package)?;
        let resolved = path.canonicalize().map_err(|_| FixtureError::Package)?;
        if !resolved.starts_with(package_dir) {
            return Err(FixtureError::Integrity);
        }
        let file =
            dissect3d_platform::open_regular_file(&resolved).map_err(|_| FixtureError::Package)?;
        let metadata = file.metadata().map_err(|_| FixtureError::Package)?;
        if metadata.len() > ADAPTER_MODULE_BYTES_MAX {
            return Err(FixtureError::Package);
        }
        let mut bytes = Vec::new();
        (&file)
            .take(ADAPTER_MODULE_BYTES_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| FixtureError::Package)?;
        if bytes.len() as u64 > ADAPTER_MODULE_BYTES_MAX || sha256_hex(&bytes) != self.module_sha256
        {
            return Err(FixtureError::Integrity);
        }
        Ok((path, file))
    }

    /// A launch command for this profile, with only the allowlisted
    /// environment. `scratch` becomes the interpreter's temporary folder.
    pub(crate) fn command(
        &self,
        launch: &HostLaunch,
        repo_root: &Path,
        guardian: Option<PathBuf>,
        scratch: &Path,
    ) -> Result<WorkerCommand, FixtureError> {
        let (source_path, _source) = self.verified_module()?;
        let mut command = WorkerCommand::new(launch.python_bin.clone());
        command.guardian = guardian;
        let entry = if launch.fixture_cuda_mismatch {
            ["-c", CUDA_MISMATCH_FIXTURE]
        } else {
            ["-m", HOST_PACKAGE]
        };
        command.args = [
            "-B",
            "-s",
            entry[0],
            entry[1],
            "--adapter-module",
            &self.module,
            "--adapter-class",
            &self.class_name,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        command.environment = launch_environment(launch, repo_root, &self.package_dir, scratch)?;
        #[cfg(windows)]
        if !launch.fixture_cuda_mismatch {
            let handle = command
                .inherit_windows_adapter_source(&_source)
                .map_err(|_| FixtureError::Package)?;
            command
                .args
                .extend(["--adapter-source-handle".into(), handle.to_string().into()]);
        }
        command.args.extend([
            "--adapter-file".into(),
            source_path.into_os_string(),
            "--adapter-sha256".into(),
            self.module_sha256.clone().into(),
        ]);
        Ok(command)
    }
}

/// The worker environment: `PYTHONPATH` of exactly `[repo_root, package_dir]`,
/// offline markers, the scratch temporary folder, minimal Windows runtime
/// variables and the explicit test guards.
pub(crate) fn launch_environment(
    launch: &HostLaunch,
    repo_root: &Path,
    package_dir: &Path,
    scratch: &Path,
) -> Result<Vec<(OsString, OsString)>, FixtureError> {
    let path = std::env::join_paths([repo_root, package_dir]).map_err(|_| FixtureError::Package)?;
    let mut environment: Vec<(OsString, OsString)> = vec![
        ("PYTHONPATH".into(), path),
        ("PYTHONUTF8".into(), "1".into()),
        ("HF_HUB_OFFLINE".into(), "1".into()),
        ("TRANSFORMERS_OFFLINE".into(), "1".into()),
        ("DISSECT3D_OFFLINE_MODE".into(), "1".into()),
    ];
    if cfg!(windows) {
        if let Some(system_root) = std::env::var_os("SYSTEMROOT") {
            environment.push(("SYSTEMROOT".into(), system_root));
        }
        environment.push(("TEMP".into(), scratch.into()));
        environment.push(("TMP".into(), scratch.into()));
    } else {
        environment.push(("TMPDIR".into(), scratch.into()));
    }
    if launch.disallow_undeclared_cpu_fallback {
        environment.push(("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK".into(), "1".into()));
        environment.push(("PYTORCH_ENABLE_MPS_FALLBACK".into(), "0".into()));
    }
    if launch.network_denied {
        environment.push(("DISSECT3D_NETWORK_DENIED".into(), "1".into()));
    }
    if let Some(fault) = &launch.inject_adapter_fault {
        environment.push((FAULT_ENV.into(), fault.into()));
    }
    Ok(environment)
}

/// Every prepared Python profile of `packages` within `catalog`.
pub(crate) fn python_profiles(
    catalog: &Catalog,
    packages: &[CatalogPackage],
    launch: &HostLaunch,
    host_sha256: &str,
) -> Result<Vec<PythonProfile>, FixtureError> {
    let mut profiles = Vec::new();
    for package in packages {
        for support_ref in &package.support_refs {
            let model = catalog.model(support_ref).ok_or(FixtureError::Package)?;
            let Some(entrypoint) = &model.adapter_entrypoint else {
                continue;
            };
            for binding in &model.tasks {
                let (Some(task_shape), Some(policy)) = (binding.task_shape, &binding.output_policy)
                else {
                    continue;
                };
                let selection = Selection {
                    support_ref: support_ref.clone(),
                    task: binding.task.clone(),
                    runtime_ref: None,
                    variant: None,
                };
                // Unresolvable bindings stay discoverable with their blockers.
                let Ok(resolved) = catalog.resolve(&selection) else {
                    continue;
                };
                let runtime = catalog
                    .runtime(&resolved.runtime_ref)
                    .ok_or(FixtureError::Package)?;
                if runtime.declaration["execution_kind"] != "managed_python" {
                    continue;
                }
                let declaration = &model.declaration;
                let conformance_kit_version = declaration["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|item| item["runtime_ref"] == resolved.runtime_ref.as_str())
                    .and_then(|item| item["conformance_kit_version"].as_str())
                    .map(str::to_owned);
                let part_set = PartSetPublishContext {
                    task_shape,
                    output_policy: policy.clone(),
                    declared_cpu_fallbacks: runtime.declared_cpu_fallbacks.clone(),
                    intentional_modifications: resolved
                        .code
                        .patches
                        .iter()
                        .map(|patch| format!("patch:{}", patch.id))
                        .collect(),
                    conformance_kit_version,
                    extra_required_features: launch
                        .inject_manifest_required_feature
                        .iter()
                        .cloned()
                        .collect(),
                };
                let required_features = HOST_FEATURES.iter().map(|f| (*f).to_owned()).collect();
                let profile = PythonProfile {
                    readiness: PreparedReadiness {
                        snapshot: readiness(&resolved, host_sha256, launch)?,
                        resolved: resolved.clone(),
                    },
                    package_dir: package.dir.clone(),
                    module: entrypoint.module.clone(),
                    class_name: entrypoint.class_name.clone(),
                    module_sha256: resolved.adapter.sha256.clone(),
                    adapter_id: resolved.adapter.id.clone(),
                    adapter_revision: resolved.adapter.revision.clone(),
                    required_features,
                    resolution_document: resolution_document(
                        &resolved,
                        task_shape.as_str(),
                        &runtime.declared_cpu_fallbacks,
                    )?,
                    part_set,
                };
                profile.verified_module()?;
                profiles.push(profile);
            }
        }
    }
    Ok(profiles)
}

/// Readiness of a test-support profile: the exact support, runtime, adapter
/// module, host build and interpreter path it was prepared with.
fn readiness(
    resolved: &ResolvedSelection,
    host_sha256: &str,
    launch: &HostLaunch,
) -> Result<ReadinessSnapshot, FixtureError> {
    let facts = json!({
        "support_sha256": resolved.support_sha256,
        "runtime_sha256": resolved.runtime_sha256,
        "adapter_sha256": resolved.adapter.sha256,
        "host_sha256": host_sha256,
        "python_bin": launch.python_bin.to_string_lossy(),
        "task_binding_id": resolved.task_binding_id,
        "variant": resolved.variant,
    })
    .to_string();
    let integrity = format!("{host_sha256}:{}", resolved.adapter.sha256);
    let digest =
        |bytes: &[u8]| ContentDigest::parse(sha256_hex(bytes)).map_err(|_| FixtureError::Integrity);
    Ok(ReadinessSnapshot {
        check_id: CHECK_ID.to_owned(),
        fingerprint: digest(facts.as_bytes())?,
        runtime_realization: REALIZATION.to_owned(),
        integrity_sha256: digest(integrity.as_bytes())?,
    })
}

fn resolution_document(
    resolved: &ResolvedSelection,
    task_shape: &str,
    declared_cpu_fallbacks: &[String],
) -> Result<Vec<u8>, FixtureError> {
    serde_json::to_vec(&json!({
        "resolution_version": "ap-test-1.0",
        "support_ref": resolved.support_ref,
        "task": {"id": resolved.task.id(), "version": resolved.task.version()},
        "task_shape": task_shape,
        "runtime_ref": resolved.runtime_ref,
        "variant": resolved.variant,
        "declared_cpu_fallbacks": declared_cpu_fallbacks,
    }))
    .map_err(|_| FixtureError::Package)
}

#[cfg(all(test, windows))]
#[test]
fn windows_adapter_launch_keeps_the_cuda_mismatch_entrypoint_separate() {
    let root = repo_root();
    let package = load_package(&root.join("adapters/reference/mesh-part-processing")).unwrap();
    let catalog = Catalog::from_packages(
        vec![package.package.clone()],
        crate::support::DiscoveryLimits::default(),
    )
    .unwrap();
    let mut launch = HostLaunch {
        python_bin: PathBuf::from(r"C:\python\python.exe"),
        ..HostLaunch::default()
    };
    let profiles = python_profiles(&catalog, &[package], &launch, &"a".repeat(64)).unwrap();
    let profile = &profiles[0];
    let scratch = tempfile::tempdir().unwrap();
    let command = profile
        .command(&launch, &root, None, scratch.path())
        .unwrap();
    assert_eq!(command.args[2], "-m");
    assert_eq!(command.args[3], HOST_PACKAGE);
    let handle = command
        .args
        .windows(2)
        .find(|pair| pair[0] == "--adapter-source-handle")
        .unwrap();
    assert!(handle[1].to_str().unwrap().parse::<u64>().unwrap() > 0);

    launch.fixture_cuda_mismatch = true;
    let command = profile
        .command(&launch, &root, None, scratch.path())
        .unwrap();
    assert_eq!(command.args[2], "-c");
    assert_eq!(command.args[3], CUDA_MISMATCH_FIXTURE);
    assert!(
        !command
            .args
            .iter()
            .any(|arg| arg == "--adapter-source-handle")
    );
}
