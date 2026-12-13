//! Device-probe invocation and strict report decoding.
//!
//! The engine never loads accelerator driver code itself: it runs a
//! short-lived child (normally itself with [`INTERNAL_DEVICE_PROBE_FLAG`])
//! under the platform containment of `run_probe_process`, reads one bounded
//! JSON object from stdout and reduces every failure to a safe code. Probe
//! stderr is captured within its bound and dropped: it is never protocol and
//! never reaches an API response or log.

use crate::domain::resources::PhysicalDeviceId;
use dissect3d_api::{
    AcceleratorKind, MemoryModel, ProbeDeviceDescriptor, ProbeMemoryObservation, ProbeProvenance,
    ProbeReport, ProbeStatus, ProbeVersion, decode_json,
};
use dissect3d_platform::{
    NativeDeviceSnapshot, NativeProbeSnapshot, ProbeCommand, ProbeError, ProbeExitStatus,
    ProbeOutput, ProbeRunError, detect_native_accelerators, run_probe_process,
    run_probe_process_cancellable,
};
use std::ffi::OsString;
use std::io::Write;
#[cfg(feature = "test-support")]
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The only argument of an engine binary started as a device-probe child.
pub const INTERNAL_DEVICE_PROBE_FLAG: &str = "--internal-device-probe";

/// Bound on captured probe diagnostics.
const MAX_PROBE_STDERR_BYTES: usize = 65_536;
/// Longest error code accepted from a probe child.
const MAX_ERROR_CODE_BYTES: usize = 64;
/// Longest device text the probe child emits, in bytes.
const MAX_DEVICE_TEXT_BYTES: usize = 256;

/// How the engine obtains accelerator observations.
#[derive(Clone)]
pub(crate) enum ProbeConfig {
    /// No probe runs: in-process test harnesses must never re-execute
    /// their own `libtest` binary.
    Disabled,
    /// Re-execute the current engine binary with the internal probe flag.
    NativeSelfExec,
    /// An explicit `test-support` probe fixture, launched verbatim.
    #[cfg(feature = "test-support")]
    FixtureCommand {
        executable: PathBuf,
        args: Vec<OsString>,
        identity: FixtureIdentity,
    },
    /// Unit tests: a canned probe result in place of a child process.
    #[cfg(test)]
    Scripted(std::sync::Arc<dyn Fn() -> Result<ProbeOutput, ProbeError> + Send + Sync>),
    #[cfg(test)]
    ScriptedWithCleanup(
        std::sync::Arc<dyn Fn() -> Result<ProbeOutput, ProbeRunError> + Send + Sync>,
    ),
}

impl ProbeConfig {
    pub(crate) fn provenance(&self) -> ProbeProvenance {
        match self {
            Self::Disabled | Self::NativeSelfExec => ProbeProvenance::NativeProbe,
            #[cfg(feature = "test-support")]
            Self::FixtureCommand { .. } => ProbeProvenance::TestSupportFixture,
            #[cfg(test)]
            Self::Scripted(_) | Self::ScriptedWithCleanup(_) => ProbeProvenance::TestSupportFixture,
        }
    }
}

/// How an explicit probe fixture's CUDA devices obtain physical identity.
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FixtureIdentity {
    /// Older fixtures report none: each CUDA device without one receives a
    /// fixed test identity derived from its ordinal.
    Legacy,
    /// Use exactly what the fixture reports, including a missing identity,
    /// as native probes do.
    Strict,
}

/// One probe run reduced to a validated report or a safe failure code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// A validated report whose status is `ok` or `no_supported_accelerator`.
    Report(ProbeReport),
    /// A safe `[a-z0-9_]` code; never a path, driver message or stderr text.
    Failed(String),
}

/// Run one probe to completion or `timeout`. Blocks the calling thread.
pub(crate) fn run(
    config: &ProbeConfig,
    timeout: Duration,
    max_stdout_bytes: usize,
    canceled: Option<&std::sync::atomic::AtomicBool>,
) -> ProbeOutcome {
    run_probe(config, timeout, max_stdout_bytes, |command| {
        match canceled {
            Some(canceled) => run_probe_process_cancellable(command, canceled),
            None => run_probe_process(command),
        }
        .map_err(ProbeRunError::from)
    })
    .0
}

/// Keep the native cleanup verdict separate from the child-authored code.
pub(super) fn run_initial(
    config: &ProbeConfig,
    timeout: Duration,
    max_stdout_bytes: usize,
    shutdown_deadline: impl Fn() -> Option<Instant>,
) -> (ProbeOutcome, bool) {
    run_probe(config, timeout, max_stdout_bytes, |command| {
        command.run_until_shutdown(shutdown_deadline)
    })
}

fn run_probe(
    config: &ProbeConfig,
    timeout: Duration,
    max_stdout_bytes: usize,
    launch: impl FnOnce(&ProbeCommand) -> Result<ProbeOutput, ProbeRunError>,
) -> (ProbeOutcome, bool) {
    #[cfg(feature = "test-support")]
    let mut legacy_identity = false;
    let (executable, args) = match config {
        ProbeConfig::Disabled => return (ProbeOutcome::Failed("probe_disabled".to_owned()), true),
        ProbeConfig::NativeSelfExec => match std::env::current_exe() {
            Ok(executable) => (executable, vec![OsString::from(INTERNAL_DEVICE_PROBE_FLAG)]),
            Err(_) => return (ProbeOutcome::Failed("probe_failed".to_owned()), true),
        },
        #[cfg(feature = "test-support")]
        ProbeConfig::FixtureCommand {
            executable,
            args,
            identity,
        } => {
            legacy_identity = *identity == FixtureIdentity::Legacy;
            (executable.clone(), args.clone())
        }
        #[cfg(test)]
        ProbeConfig::Scripted(script) => {
            return observation_and_cleanup(script().map_err(ProbeRunError::from));
        }
        #[cfg(test)]
        ProbeConfig::ScriptedWithCleanup(script) => return observation_and_cleanup(script()),
    };
    let command = ProbeCommand {
        executable,
        args,
        env: probe_environment(),
        timeout,
        max_stdout_bytes,
        max_stderr_bytes: MAX_PROBE_STDERR_BYTES,
    };
    let (outcome, cleanup_confirmed) = observation_and_cleanup(launch(&command));
    #[cfg(feature = "test-support")]
    if legacy_identity {
        return (with_legacy_identities(outcome), cleanup_confirmed);
    }
    (outcome, cleanup_confirmed)
}

fn observation_and_cleanup(result: Result<ProbeOutput, ProbeRunError>) -> (ProbeOutcome, bool) {
    let cleanup_confirmed = match &result {
        Ok(output) => output.cleanup_confirmed,
        Err(failed) => failed.cleanup_confirmed,
    };
    (
        classify(result.map_err(|failed| failed.error)),
        cleanup_confirmed,
    )
}

/// Give each CUDA device of a legacy fixture report that carries no identity
/// the fixed test identity of its ordinal.
#[cfg(feature = "test-support")]
pub(super) fn with_legacy_identities(outcome: ProbeOutcome) -> ProbeOutcome {
    let ProbeOutcome::Report(mut report) = outcome else {
        return outcome;
    };
    for device in &mut report.devices {
        if device.accelerator_kind != AcceleratorKind::Cuda || device.physical_device_id.is_some() {
            continue;
        }
        // Validation bounds the ordinal to three digits.
        let ordinal = device.device_id.strip_prefix("cuda:").unwrap_or_default();
        device.physical_device_id = Some(format!("GPU-00000000-0000-4000-8000-{ordinal:0>12}"));
    }
    ProbeOutcome::Report(report)
}

/// A contained probe inherits no environment except, on Windows, the system
/// directory variables that loaders, Winsock and interpreters need to start.
pub(crate) fn probe_environment() -> Vec<(OsString, OsString)> {
    #[cfg(windows)]
    {
        ["SystemRoot", "windir"]
            .into_iter()
            .filter_map(|key| std::env::var_os(key).map(|value| (OsString::from(key), value)))
            .collect()
    }
    #[cfg(not(windows))]
    Vec::new()
}

/// Reduce a probe result to a validated report or a safe failure code.
pub(crate) fn classify(result: Result<ProbeOutput, ProbeError>) -> ProbeOutcome {
    let failed = |code: &str| ProbeOutcome::Failed(code.to_owned());
    let Ok(output) = result else {
        return failed("probe_failed");
    };
    if !output.cleanup_confirmed {
        return failed("probe_cleanup_unconfirmed");
    }
    match output.status {
        ProbeExitStatus::Exited(0) => {}
        ProbeExitStatus::TimedOut => return failed("probe_timeout"),
        ProbeExitStatus::Exited(_) | ProbeExitStatus::Signaled(_) => {
            return failed("probe_exited");
        }
    }
    if output.stdout_truncated {
        return failed("probe_output_too_large");
    }
    let Ok(report) = decode_json::<ProbeReport>(&output.stdout) else {
        return failed("probe_invalid_output");
    };
    if report.validate().is_err() {
        return failed("probe_invalid_output");
    }
    match report.status {
        ProbeStatus::ProbeFailed => ProbeOutcome::Failed(safe_error_code(report.error_code)),
        ProbeStatus::Ok | ProbeStatus::NoSupportedAccelerator => ProbeOutcome::Report(report),
    }
}

/// Keep a child-reported code only when it is `[a-z0-9_]{1,64}`.
fn safe_error_code(code: Option<String>) -> String {
    code.filter(|code| {
        !code.is_empty()
            && code.len() <= MAX_ERROR_CODE_BYTES
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
    .unwrap_or_else(|| "probe_failed".to_owned())
}

/// Body of the `--internal-device-probe` child: query the native driver in
/// this short-lived process and write one report to stdout.
pub fn run_internal_device_probe() -> ExitCode {
    let report = native_report(detect_native_accelerators());
    let Ok(bytes) = serde_json::to_vec(&report) else {
        return ExitCode::FAILURE;
    };
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

pub(crate) fn native_report(snapshot: NativeProbeSnapshot) -> ProbeReport {
    let report = |status, error_code: Option<&str>, devices| ProbeReport {
        probe_version: ProbeVersion::V1,
        status,
        error_code: error_code.map(str::to_owned),
        devices,
    };
    match snapshot {
        NativeProbeSnapshot::Ok(devices) => {
            match devices.into_iter().map(native_device).collect() {
                Some(devices) => report(ProbeStatus::Ok, None, devices),
                None => report(
                    ProbeStatus::ProbeFailed,
                    Some("probe_invalid_output"),
                    Vec::new(),
                ),
            }
        }
        NativeProbeSnapshot::NoSupportedAccelerator => {
            report(ProbeStatus::NoSupportedAccelerator, None, Vec::new())
        }
        NativeProbeSnapshot::Failed(code) => {
            report(ProbeStatus::ProbeFailed, Some(code), Vec::new())
        }
    }
}

fn native_device(device: NativeDeviceSnapshot) -> Option<ProbeDeviceDescriptor> {
    let accelerator_kind = match device.accelerator_kind {
        "cuda" => AcceleratorKind::Cuda,
        "mps" => AcceleratorKind::Mps,
        _ => return None,
    };
    let memory_model = match device.memory_model {
        "discrete_vram" => MemoryModel::DiscreteVram,
        "unified_memory" => MemoryModel::UnifiedMemory,
        _ => return None,
    };
    Some(ProbeDeviceDescriptor {
        device_id: device.device_id,
        accelerator_kind,
        name: device_text(&device.name),
        driver_or_os_version: device_text(&device.driver_or_os_version),
        memory_model,
        memory: ProbeMemoryObservation {
            total_bytes: device.total_bytes,
            driver_free_bytes: device.driver_free_bytes,
            total_unified_bytes: device.total_unified_bytes,
            recommended_working_set_bytes: device.recommended_working_set_bytes,
            current_allocated_bytes: device.current_allocated_bytes,
        },
        // Normalized here, in the probe child; anything invalid is dropped.
        physical_device_id: device
            .physical_id
            .as_deref()
            .and_then(PhysicalDeviceId::parse)
            .map(|identity| identity.as_str().to_owned()),
    })
}

/// Driver text without control characters, cut to the report bound on a
/// character boundary.
fn device_text(value: &str) -> String {
    let mut text = String::new();
    for character in value.chars().filter(|character| !character.is_control()) {
        if text.len() + character.len_utf8() > MAX_DEVICE_TEXT_BYTES {
            break;
        }
        text.push(character);
    }
    text
}
