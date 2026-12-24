//! Provider-independent handoff from verified content to a staged runtime.

use crate::domain::preparation::ResolvedPreparationTarget;
use crate::resources::probe::probe_environment;
use crate::support::declarations::{RealizationDescriptor, RealizationKind, VerifyProbe};
use dissect3d_api::ErrorCode;
use dissect3d_platform::preparation_files::{
    StagedPreparationFile, VerifiedBlobFile, preparation_probe_executable,
};
use dissect3d_platform::{
    OwnedRoot, ProbeCommand, ProbeError, ProbeExitStatus, RelativePath,
    run_probe_process_cancellable,
};
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(super) type VerifiedBlobSet = Vec<VerifiedBlobFile>;
pub(super) type PreparationError = ErrorCode;

pub(super) struct StagingDir<'a> {
    pub(super) root: &'a OwnedRoot,
    pub(super) path: &'a RelativePath,
    pub(super) cancelled: &'a AtomicBool,
}
impl StagingDir<'_> {
    pub(super) fn child(&self, path: &str) -> Result<RelativePath, PreparationError> {
        RelativePath::parse(format!("{}/{path}", self.path.as_str()))
            .map_err(|_| ErrorCode::IntegrityCheckFailed)
    }
}

pub(super) struct StagedRuntime {
    pub(super) interpreter: RelativePath,
    pub(super) libraries: RelativePath,
    pub(super) files: Vec<StagedPreparationFile>,
}

pub(super) trait RuntimeRealizer: Send + Sync {
    fn kind(&self) -> RealizationKind;

    /// Bound the full staging write before any member can reach disk.
    fn staging_bytes(
        &self,
        _manifest: &RealizationDescriptor,
        blobs: &VerifiedBlobSet,
        _staging: &StagingDir<'_>,
    ) -> Result<u64, PreparationError> {
        blobs
            .iter()
            .try_fold(0_u64, |total, blob| total.checked_add(blob.length()))
            .ok_or(ErrorCode::CapacityExceeded)
    }

    fn realize(
        &self,
        manifest: &RealizationDescriptor,
        blobs: &VerifiedBlobSet,
        staging: &StagingDir<'_>,
    ) -> Result<StagedRuntime, PreparationError>;

    fn inspect(
        &self,
        manifest: &RealizationDescriptor,
        installation: &StagingDir<'_>,
    ) -> Result<StagedRuntime, PreparationError>;
}

pub(super) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), ErrorCode> {
    if cancelled.load(Ordering::Acquire) {
        return Err(ErrorCode::EngineStopping);
    }
    Ok(())
}

// The serialized list is a member of the validated runtime detail, whose
// encoded size is capped at 192 KiB. The native probe bounds the input
// writer to the same size and gives only this child the read end.
const FALLBACK_GUARD_SCRIPT: &str = r#"import json, os, sys
from dissect3d_adapter_host.context import AdapterContext, UndeclaredFallbackError

if os.environ.get("PYTORCH_ENABLE_MPS_FALLBACK") != "0":
    sys.exit(1)
max_input_bytes = 192 * 1024
payload = sys.stdin.buffer.read(max_input_bytes + 1)
if len(payload) > max_input_bytes:
    sys.exit(1)
declared = json.loads(payload)
context = AdapterContext(None, declared, None)
for op in declared:
    context.record_fallback(op, "verification")
unknown = "verification_undeclared"
while unknown in declared:
    unknown += "_"
try:
    context.record_fallback(unknown, "verification")
except UndeclaredFallbackError:
    sys.exit(0)
sys.exit(1)
"#;

pub(super) fn run_verify_probes(
    staging: &StagingDir<'_>,
    runtime: &StagedRuntime,
    probes: &[VerifyProbe],
    declared_cpu_fallbacks: &[String],
    timeout: Duration,
) -> Result<(), PreparationError> {
    run_verify_probes_with_timeout(staging, runtime, probes, declared_cpu_fallbacks, |_| {
        timeout.min(Duration::from_secs(60))
    })
}

// The public runtime ID binds the reference and the declaration digest. The
// representative closure has a different ID even though it shares the reference.
const PARTCRAFTER_PRODUCTION_RUNTIME_ID: &str =
    "rtp_cca152dd077d09bcdf3dccc6ab3f9fec8ed5a499142ab7b2e1b856c4dacc66f9";
const PARTCRAFTER_AMENDED_PRODUCTION_RUNTIME_ID: &str =
    "rtp_3efc13d284eacf0e89f1d8a13b84e762e17b727eab43c7855ff032954bcc78fb";
const PARTCRAFTER_FP16_PRODUCTION_RUNTIME_ID: &str =
    "rtp_a7728455fca5978ae355e8bc90794115ef8b86c7bc85db49ba26016029235d78";

fn staging_probe_timeout(target: &ResolvedPreparationTarget, probe: &VerifyProbe) -> Duration {
    if cfg!(windows)
        && matches!(target, ResolvedPreparationTarget::Runtime { runtime_id }
            if matches!(runtime_id.as_str(),
                PARTCRAFTER_PRODUCTION_RUNTIME_ID
                    | PARTCRAFTER_AMENDED_PRODUCTION_RUNTIME_ID
                    | PARTCRAFTER_FP16_PRODUCTION_RUNTIME_ID))
        && matches!(probe, VerifyProbe::ImportModule { module } if module == "torch")
    {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(60)
    }
}

pub(super) fn run_staged_verify_probes(
    staging: &StagingDir<'_>,
    runtime: &StagedRuntime,
    probes: &[VerifyProbe],
    declared_cpu_fallbacks: &[String],
    target: &ResolvedPreparationTarget,
) -> Result<(), PreparationError> {
    run_verify_probes_with_timeout(staging, runtime, probes, declared_cpu_fallbacks, |probe| {
        staging_probe_timeout(target, probe)
    })
}

fn run_verify_probes_with_timeout(
    staging: &StagingDir<'_>,
    runtime: &StagedRuntime,
    probes: &[VerifyProbe],
    declared_cpu_fallbacks: &[String],
    timeout: impl Fn(&VerifyProbe) -> Duration,
) -> Result<(), PreparationError> {
    for probe in probes {
        check_cancelled(staging.cancelled)?;
        let mut args: Vec<OsString> = ["-I", "-B", "-c"].into_iter().map(Into::into).collect();
        let mut input = None;
        let (script, argument) = match probe {
            VerifyProbe::PythonVersion { exact } => (
                "import platform,sys; sys.exit(platform.python_version()!=sys.argv[1])",
                Some(OsString::from(exact)),
            ),
            VerifyProbe::ImportModule { module } => (
                "import importlib,sys; importlib.import_module(sys.argv[1])",
                Some(OsString::from(module)),
            ),
            VerifyProbe::LoadNativeLib { library } => {
                let file = crate::support::declarations::validate_manifest_relative_path(library)
                    .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
                let file = RelativePath::parse(format!(
                    "{}/{}",
                    runtime.libraries.as_str(),
                    file.as_str()
                ))
                .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
                staging
                    .root
                    .open_read_only(&file)
                    .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
                (
                    "import ctypes,sys; ctypes.CDLL(sys.argv[1])",
                    Some(staging.root.path_for_native_vfs(&file).into_os_string()),
                )
            }
            VerifyProbe::AdapterHostHandshake {} => (
                "import io,sys; from dissect3d_adapter_host import protocol; frame=b'{\"protocol\":\"d3d-worker/1\"}\\n'; sys.exit(protocol.read_frame(io.BytesIO(frame)).get('protocol')!=protocol.VERSION)",
                None,
            ),
            VerifyProbe::FallbackGuardCheck {} => {
                input = Some(
                    serde_json::to_vec(declared_cpu_fallbacks)
                        .map_err(|_| ErrorCode::IntegrityCheckFailed)?,
                );
                (FALLBACK_GUARD_SCRIPT, None)
            }
        };
        args.push(script.into());
        args.extend(argument);
        let command = ProbeCommand {
            executable: preparation_probe_executable(staging.root, &runtime.interpreter)
                .map_err(super::coordinator::platform_error)?,
            args,
            env: [
                ("PYTORCH_ENABLE_MPS_FALLBACK", "0"),
                ("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK", "1"),
                ("HF_HUB_OFFLINE", "1"),
                ("TRANSFORMERS_OFFLINE", "1"),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .chain(probe_environment())
            .collect(),
            timeout: timeout(probe),
            max_stdout_bytes: 4096,
            max_stderr_bytes: 0,
        };
        let result = if let Some(input) = input {
            command.run_cancellable_with_input(input, staging.cancelled)
        } else {
            run_probe_process_cancellable(&command, staging.cancelled)
        };
        let output = result.map_err(|error| {
            if staging.cancelled.load(Ordering::Acquire) {
                ErrorCode::EngineStopping
            } else {
                match error {
                    ProbeError::ContainmentFailed(_) => ErrorCode::CleanupUnconfirmed,
                    _ => ErrorCode::IntegrityCheckFailed,
                }
            }
        })?;
        if !output.cleanup_confirmed {
            return Err(ErrorCode::CleanupUnconfirmed);
        }
        if output.status != ProbeExitStatus::Exited(0) || output.stdout_truncated {
            return Err(ErrorCode::IntegrityCheckFailed);
        }
    }
    check_cancelled(staging.cancelled)
}

#[cfg(test)]
#[path = "staging_probe_timeout_tests.rs"]
mod staging_probe_timeout_tests;

#[cfg(test)]
#[path = "staging_probe_timeout_successor_tests.rs"]
mod staging_probe_timeout_successor_tests;

#[cfg(test)]
#[path = "staging_probe_timeout_fp16_tests.rs"]
mod staging_probe_timeout_fp16_tests;

/// The fixture has a flat component layout and a declared prebuilt launcher.
/// Production archive formats, Python ABI and DLL layout are selected by the
/// native packaging checkpoint.
#[cfg(test)]
pub(super) struct FixtureRealizer;

#[cfg(test)]
impl RuntimeRealizer for FixtureRealizer {
    fn kind(&self) -> RealizationKind {
        RealizationKind::CuratedBundle
    }

    fn realize(
        &self,
        manifest: &RealizationDescriptor,
        blobs: &VerifiedBlobSet,
        staging: &StagingDir<'_>,
    ) -> Result<StagedRuntime, PreparationError> {
        let mut interpreter = None;
        let mut files = Vec::with_capacity(manifest.components.len());
        for component in &manifest.components {
            let Some(blob) = blobs.iter().find(|blob| blob.sha256() == component.sha256) else {
                return Err(ErrorCode::IntegrityCheckFailed);
            };
            let executable = component.sha256 == manifest.python_spec.sha256;
            let path = staging.child(&format!("runtime/{}", component.filename))?;
            let file = dissect3d_platform::preparation_files::stage_preparation_blob(
                staging.root,
                blob,
                &path,
                executable,
                staging.cancelled,
            )
            .map_err(super::coordinator::platform_error)?;
            files.push(file);
            if executable && interpreter.replace(path).is_some() {
                return Err(ErrorCode::IntegrityCheckFailed);
            }
        }
        Ok(StagedRuntime {
            interpreter: interpreter.ok_or(ErrorCode::IncompatibleProfile)?,
            libraries: staging.child("runtime")?,
            files,
        })
    }

    fn inspect(
        &self,
        manifest: &RealizationDescriptor,
        installation: &StagingDir<'_>,
    ) -> Result<StagedRuntime, PreparationError> {
        let mut interpreter = None;
        let mut files = Vec::with_capacity(manifest.components.len());
        for component in &manifest.components {
            let executable = component.sha256 == manifest.python_spec.sha256;
            let path = installation.child(&format!("runtime/{}", component.filename))?;
            files.push(StagedPreparationFile::new(
                path.clone(),
                component.sha256.clone(),
                component.byte_length,
                executable,
            ));
            if executable && interpreter.replace(path).is_some() {
                return Err(ErrorCode::IntegrityCheckFailed);
            }
        }
        Ok(StagedRuntime {
            interpreter: interpreter.ok_or(ErrorCode::IncompatibleProfile)?,
            libraries: installation.child("runtime")?,
            files,
        })
    }
}
