//! Crash-isolated, bounded device-probe subprocesses and native accelerator
//! detection.
//!
//! A probe child runs under private fail-closed containment (a per-probe
//! Windows Job Object, or a dedicated Unix process group) with a hard
//! monotonic deadline. Its stdout and stderr are captured separately into
//! bounded buffers by dedicated reader threads, so a flooding or hung child can
//! neither exhaust memory nor stall on a full pipe. The whole tree is
//! terminated when the call returns, whether the child exited or timed out.
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

mod native;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as os;
#[cfg(windows)]
use windows as os;

/// Default bound for each of a probe's stdout and stderr captures.
pub const DEFAULT_PROBE_MAX_OUTPUT_BYTES: usize = 65_536;
/// Largest capture [`ProbeCommand::validate`] accepts for either stream.
const MAX_PROBE_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Bound on one probe's private input stream.
const MAX_PROBE_INPUT_BYTES: usize = 192 * 1024;
/// Grace for native tree termination or pipe drain. Startup shares one
/// grace across both and also caps it at the engine's shutdown deadline.
const CLEANUP_GRACE: Duration = Duration::from_secs(5);
const CANCELLATION_POLL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy)]
enum Cancellation<'a> {
    None,
    Flag(&'a AtomicBool),
    Shutdown(&'a dyn Fn() -> Option<Instant>),
}

impl Cancellation<'_> {
    fn requested(self) -> bool {
        match self {
            Self::None => false,
            Self::Flag(flag) => flag.load(Ordering::Acquire),
            Self::Shutdown(shutdown) => shutdown().is_some(),
        }
    }

    fn shutdown_deadline(self) -> Option<Instant> {
        match self {
            Self::Shutdown(shutdown) => shutdown(),
            _ => None,
        }
    }
}

/// The native run may already be cleaning up when the owner starts shutdown.
struct Cleanup<'a> {
    deadline: Instant,
    shutdown: Cancellation<'a>,
}

impl<'a> Cleanup<'a> {
    fn new(shutdown: Cancellation<'a>) -> Self {
        Self {
            deadline: Instant::now() + CLEANUP_GRACE,
            shutdown,
        }
    }

    fn remaining(&self) -> Duration {
        let deadline = self
            .shutdown
            .shutdown_deadline()
            .map_or(self.deadline, |shutdown| self.deadline.min(shutdown));
        deadline.saturating_duration_since(Instant::now())
    }

    fn next_phase(self) -> Self {
        match self.shutdown {
            Cancellation::Shutdown(_) => self,
            legacy => Self::new(legacy),
        }
    }

    fn wait<T>(&self, receiver: &Receiver<T>) -> Result<T, RecvTimeoutError> {
        if !matches!(self.shutdown, Cancellation::Shutdown(_)) {
            return receiver.recv_timeout(self.remaining());
        }
        loop {
            let remaining = self.remaining();
            if remaining.is_zero() {
                return Err(RecvTimeoutError::Timeout);
            }
            match receiver.recv_timeout(remaining.min(CANCELLATION_POLL)) {
                Err(RecvTimeoutError::Timeout) => continue,
                Ok(_) if self.remaining().is_zero() => return Err(RecvTimeoutError::Timeout),
                result => return result,
            }
        }
    }
}

/// An exact probe launch: no shell, no `PATH` search, and no inherited
/// environment beyond `env`.
pub struct ProbeCommand {
    pub executable: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    /// Hard deadline measured from launch on the monotonic clock.
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    /// Zero discards stderr entirely.
    pub max_stderr_bytes: usize,
}

impl ProbeCommand {
    /// Refuses a command that is not launchable verbatim or whose bounds are
    /// zero or unbounded, before any process exists.
    pub fn validate(&self) -> Result<(), ProbeError> {
        let invalid = ProbeError::InvalidCommand;
        if self.executable.as_os_str().is_empty() || !self.executable.is_absolute() {
            return Err(invalid("probe executable must be an absolute path"));
        }
        if has_nul(self.executable.as_os_str()) || self.args.iter().any(|arg| has_nul(arg)) {
            return Err(invalid("probe arguments must not contain NUL"));
        }
        let malformed = |key: &OsStr, value: &OsStr| {
            key.is_empty()
                || has_nul(key)
                || key.as_encoded_bytes().contains(&b'=')
                || has_nul(value)
        };
        if self.env.iter().any(|(key, value)| malformed(key, value)) {
            return Err(invalid("probe environment entry is malformed"));
        }
        if self.timeout.is_zero() {
            return Err(invalid("probe timeout must be positive"));
        }
        if self.max_stdout_bytes == 0
            || self.max_stdout_bytes > MAX_PROBE_OUTPUT_BYTES
            || self.max_stderr_bytes > MAX_PROBE_OUTPUT_BYTES
        {
            return Err(invalid("probe output bounds are out of range"));
        }
        Ok(())
    }

    /// Supplies private, bounded stdin to this contained probe, then closes the
    /// writer. The payload never becomes a command-line or environment value.
    /// Blocks the calling thread, like [`run_probe_process_cancellable`].
    pub fn run_cancellable_with_input(
        &self,
        input: Vec<u8>,
        canceled: &AtomicBool,
    ) -> Result<ProbeOutput, ProbeError> {
        run_with_cancel(self, Cancellation::Flag(canceled), Some(input))
            .map_err(|failed| failed.error)
    }

    /// Run one contained probe and cancel it when the owner publishes a shutdown
    /// deadline. The same deadline caps termination and all pipe drains,
    /// including cleanup that was already in progress. Failure carries separate
    /// evidence about whether any child still needs cleanup.
    pub fn run_until_shutdown(
        &self,
        shutdown_deadline: impl Fn() -> Option<Instant>,
    ) -> Result<ProbeOutput, ProbeRunError> {
        run_with_cancel(self, Cancellation::Shutdown(&shutdown_deadline), None)
    }
}

fn has_nul(value: &OsStr) -> bool {
    value.as_encoded_bytes().contains(&0)
}

/// How the probe's direct child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeExitStatus {
    Exited(i32),
    /// Unix only: the terminating signal number.
    Signaled(i32),
    /// The deadline expired and the tree was terminated.
    TimedOut,
}

/// The bounded result of one probe run.
#[derive(Debug)]
pub struct ProbeOutput {
    pub status: ProbeExitStatus,
    /// At most `max_stdout_bytes`; `stdout_truncated` marks any excess.
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
    /// Diagnostics only; never protocol.
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
    /// Every process of the probe tree is confirmed gone.
    pub cleanup_confirmed: bool,
}

/// Probe launch or containment failure. Messages carry no paths.
#[derive(Debug)]
pub enum ProbeError {
    InvalidCommand(&'static str),
    SpawnFailed(io::Error),
    ContainmentFailed(&'static str),
    IoFailed(io::Error),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCommand(reason) => write!(formatter, "invalid probe command: {reason}"),
            Self::SpawnFailed(error) => write!(formatter, "probe launch failed: {error}"),
            Self::ContainmentFailed(reason) => {
                write!(formatter, "probe containment failed: {reason}")
            }
            Self::IoFailed(error) => write!(formatter, "probe I/O failed: {error}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// A probe failure with native evidence for the shutdown owner.
#[derive(Debug)]
pub struct ProbeRunError {
    pub error: ProbeError,
    /// No child was created or every member of the probe tree is confirmed gone.
    pub cleanup_confirmed: bool,
}

impl From<ProbeError> for ProbeRunError {
    fn from(error: ProbeError) -> Self {
        // Invalid commands and spawn failures imply that no child exists.
        // I/O and containment errors alone do not establish that fact.
        let cleanup_confirmed = matches!(
            error,
            ProbeError::InvalidCommand(_) | ProbeError::SpawnFailed(_)
        );
        Self {
            error,
            cleanup_confirmed,
        }
    }
}

/// Runs one probe to completion or its deadline. Blocks the calling thread
/// for at most the timeout plus a bounded cleanup grace; call it off async
/// executor threads.
pub fn run_probe_process(command: &ProbeCommand) -> Result<ProbeOutput, ProbeError> {
    run_with_cancel(command, Cancellation::None, None).map_err(|failed| failed.error)
}

/// Request native containment and output drain when the caller abandons its sample.
pub fn run_probe_process_cancellable(
    command: &ProbeCommand,
    canceled: &AtomicBool,
) -> Result<ProbeOutput, ProbeError> {
    run_with_cancel(command, Cancellation::Flag(canceled), None).map_err(|failed| failed.error)
}

fn run_with_cancel(
    command: &ProbeCommand,
    shutdown: Cancellation<'_>,
    input: Option<Vec<u8>>,
) -> Result<ProbeOutput, ProbeRunError> {
    command.validate()?;
    if input
        .as_ref()
        .is_some_and(|bytes| bytes.len() > MAX_PROBE_INPUT_BYTES)
    {
        return Err(ProbeError::InvalidCommand("probe input is too large").into());
    }
    let deadline = Instant::now()
        .checked_add(command.timeout)
        .ok_or(ProbeError::InvalidCommand("probe timeout is out of range"))?;
    if shutdown.shutdown_deadline().is_some() {
        return Ok(ProbeOutput {
            status: ProbeExitStatus::TimedOut,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_confirmed: true,
        });
    }
    #[cfg(windows)]
    {
        os::run(command, deadline, shutdown, input)
    }
    #[cfg(unix)]
    {
        os::run(command, deadline, shutdown, input).map_err(ProbeRunError::from)
    }
}

/// One bounded capture: the kept bytes and whether more arrived.
type Stream = (Vec<u8>, bool);
type Captured = io::Result<Stream>;

/// Reader threads draining a probe's stdout and stderr concurrently.
struct Capture {
    stdout: Receiver<Captured>,
    stderr: Receiver<Captured>,
}

impl Capture {
    fn start(
        stdout: impl Read + Send + 'static,
        max_stdout: usize,
        stderr: impl Read + Send + 'static,
        max_stderr: usize,
    ) -> Result<Self, ProbeError> {
        Ok(Self {
            stdout: reader("d3d-probe-stdout", stdout, max_stdout)?,
            stderr: reader("d3d-probe-stderr", stderr, max_stderr)?,
        })
    }

    /// Both captures, once every writer has closed its pipe end. A pipe still
    /// open after the tree was terminated means a process escaped
    /// containment; its reader is abandoned rather than awaited without bound.
    fn finish(self, cleanup: &Cleanup<'_>) -> Result<(Stream, Stream), ProbeError> {
        let wait = |receiver: Receiver<Captured>| match cleanup.wait(&receiver) {
            Ok(result) => result.map_err(ProbeError::IoFailed),
            Err(RecvTimeoutError::Timeout) => Err(ProbeError::ContainmentFailed(
                "probe output stayed open after termination",
            )),
            Err(RecvTimeoutError::Disconnected) => {
                Err(ProbeError::ContainmentFailed("probe output reader stopped"))
            }
        };
        let stdout = wait(self.stdout)?;
        let stderr = wait(self.stderr)?;
        Ok((stdout, stderr))
    }
}

fn reader(
    name: &str,
    mut source: impl Read + Send + 'static,
    max: usize,
) -> Result<Receiver<Captured>, ProbeError> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            // The receiver may have given up; nothing else needs the result.
            let _ = send.send(read_bounded(&mut source, max));
        })
        .map_err(ProbeError::IoFailed)?;
    Ok(receive)
}

/// Reads `source` to end of file, keeping at most `max` bytes and reporting
/// whether anything beyond them arrived. Excess bytes are drained, never
/// buffered, so the writer cannot block on a full pipe.
fn read_bounded(source: &mut impl Read, max: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buffer = [0u8; 8_192];
    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => return Ok((kept, truncated)),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let room = max - kept.len();
        if read > room {
            truncated = true;
        }
        kept.extend_from_slice(&buffer[..read.min(room)]);
    }
}

/// One native accelerator as observed by the OS driver or framework. Unknown
/// or inapplicable values are `None`, never estimated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDeviceSnapshot {
    pub device_id: String,
    /// Private NVML UUID or the host identity of the built-in Apple GPU.
    pub physical_id: Option<String>,
    pub hardware_class: Option<NativeHardwareClass>,
    /// `"cuda"` or `"mps"`.
    pub accelerator_kind: &'static str,
    pub name: String,
    pub driver_or_os_version: String,
    /// `"discrete_vram"` or `"unified_memory"`.
    pub memory_model: &'static str,
    pub total_bytes: Option<u64>,
    pub driver_free_bytes: Option<u64>,
    pub total_unified_bytes: Option<u64>,
    pub recommended_working_set_bytes: Option<u64>,
    pub current_allocated_bytes: Option<u64>,
}

/// Native facts needed to match a qualification receipt. Missing fields are
/// represented by an absent class rather than synthesized from device names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeHardwareClass {
    Cuda {
        os_build: String,
        pci_vendor_id: u16,
        pci_device_id: u16,
        pci_subsystem_id: u32,
    },
    Mps {
        os_build: String,
        soc_model: String,
    },
}

/// The outcome of native accelerator detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeProbeSnapshot {
    Ok(Vec<NativeDeviceSnapshot>),
    NoSupportedAccelerator,
    /// A safe `[a-z0-9_]` code; never a path or driver message.
    Failed(&'static str),
}

/// Queries the native driver or framework in this process: NVIDIA NVML on
/// Windows and Linux, Metal on Apple Silicon macOS, and nothing elsewhere. A
/// missing driver library is `NoSupportedAccelerator`. Driver code runs in
/// this process, so the engine calls it only inside a probe child.
pub fn detect_native_accelerators() -> NativeProbeSnapshot {
    native::detect()
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;

#[cfg(test)]
mod input_regressions;

#[cfg(test)]
mod shutdown_regressions;
