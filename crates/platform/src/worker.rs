//! Native ownership for a single controlled worker. Never uses engine breakaway.
use crate::{PlatformError, ProcessIdentity};
use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
#[path = "worker/windows.rs"]
mod native;
#[cfg(target_os = "linux")]
#[path = "worker/linux.rs"]
mod native;
#[cfg(target_os = "macos")]
#[path = "worker/macos.rs"]
mod native;
#[cfg(any(target_os = "macos", test))]
#[path = "worker/verdict_macos.rs"]
mod verdict;
#[cfg(target_os = "macos")]
pub use verdict::{
    GUARDIAN_VERDICT_BYTES_MAX, GUARDIAN_VERDICT_FILE, GuardianCleanVerdict, GuardianVerdictKind,
    GuardianVerdictRecord, VerdictRejection, confirm_guardian_verdict, parse_guardian_verdict_env,
    write_guardian_verdict,
};

/// Names the worker's two inherited private control endpoints as
/// `<engine-to-worker>:<worker-to-engine>` native handle or descriptor values.
/// The platform sets it; a caller-supplied value is rejected.
pub const WORKER_CONTROL_ENV: &str = "DISSECT3D_WORKER_CONTROL";

/// Names the worker's inherited read-only inputs as comma-separated native
/// handle or descriptor values, in the order they were added. The platform
/// sets it; a caller-supplied value is rejected.
pub const WORKER_INPUTS_ENV: &str = "DISSECT3D_WORKER_INPUTS";

/// Names the Darwin guardian's inherited verdict directory and the attempt's
/// session nonce as `<descriptor>:<32 lowercase hex>`.
/// The platform sets it for the guardian only and strips it from the
/// worker's environment; a caller-supplied value is rejected.
pub const GUARDIAN_VERDICT_ENV: &str = "DISSECT3D_GUARDIAN_VERDICT";

/// Names the worker's inherited single-use start gate as one native handle
/// or descriptor value. The platform sets it only for a gated launch and
/// rejects a caller-supplied value.
pub const WORKER_GATE_ENV: &str = "DISSECT3D_WORKER_GATE";

/// The only message the start gate carries, optionally followed by
/// ` device=<expected device>`, then a newline and end-of-file. It is not a
/// `d3d-worker/1` frame. End-of-file without it means "never start".
pub const START_GATE_OPEN: &str = "d3d-gate/1 open";

/// Private guardian entry for launches with a dedicated worker stderr pipe.
#[cfg(unix)]
pub const SPLIT_WORKER_DIAGNOSTICS: &str = "--split-worker-diagnostics";

/// Bytes of the opaque expected-device token; the whole message stays far
/// below any pipe buffer, so opening the gate never blocks.
const START_GATE_DEVICE_MAX: usize = 96;
const START_GATE_BYTES_MAX: usize = 128;

/// Inherited read-only handles per worker, counting every engine document
/// (resolution, effective parameters) and every captured input. More are
/// refused before any process exists.
pub const MAX_WORKER_INPUTS: usize = 18;

/// Engine ends of one worker's private pipes. Diagnostics never carry protocol.
pub struct WorkerChannels {
    /// Engine writes commands; the worker reads them.
    pub to_worker: File,
    /// The worker writes reports; the engine reads them.
    pub from_worker: File,
    /// Worker stderr, plus stdout when the launch uses merged diagnostics.
    pub diagnostics: File,
    /// Worker stdout when the launch uses split diagnostics.
    pub stdout: Option<File>,
}

/// Single-reader diagnostics pipe that never waits for a worker writer.
pub struct WorkerDiagnosticPipe(File);

impl WorkerDiagnosticPipe {
    pub fn new(pipe: File) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd = pipe.as_raw_fd();
            // SAFETY: `pipe` owns this read descriptor for the entire call.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            // SAFETY: same owned descriptor; the flags argument is an integer.
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Self(pipe))
    }
}

impl std::io::Read for WorkerDiagnosticPipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
            use windows_sys::Win32::System::Pipes::PeekNamedPipe;
            if buffer.is_empty() {
                return Ok(0);
            }
            let mut available = 0;
            // SAFETY: the handle is the live read end; only the count output is used.
            let ready = unsafe {
                PeekNamedPipe(
                    self.0.as_raw_handle().cast(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if ready == 0 {
                let error = std::io::Error::last_os_error();
                return if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    Ok(0)
                } else {
                    Err(error)
                };
            }
            if available == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            // This pipe has only one reader. Writers cannot consume these bytes.
            let length = buffer.len().min(available as usize);
            self.0.read(&mut buffer[..length])
        }
        #[cfg(not(windows))]
        self.0.read(buffer)
    }
}

/// Engine-verified executable and finite launch inputs. No shell interpretation.
/// No public credentials or ambient environment are inherited.
pub struct WorkerCommand {
    pub executable: PathBuf,
    pub args: Vec<OsString>,
    pub environment: Vec<(OsString, OsString)>,
    /// Explicit packaged guardian on Unix; never searched through PATH.
    pub guardian: Option<PathBuf>,
    split_diagnostics: bool,
    /// Read-only files the worker inherits, in order; only through
    /// [`WorkerCommand::inherit_read_only`].
    inputs: Vec<File>,
    /// The attempt folder the Darwin guardian writes its verdict into; only
    /// through [`WorkerCommand::guardian_verdict_directory`].
    #[cfg(target_os = "macos")]
    verdict_directory: Option<File>,
    /// The start gate's private message; only through
    /// [`WorkerCommand::start_gate`].
    gate: Option<Vec<u8>>,
    /// The gate's read end during launch; the native launcher passes it as
    /// the last inherited value and names it in [`WORKER_GATE_ENV`].
    gate_reader: Option<File>,
    #[cfg(windows)]
    adapter_source: Option<File>,
}

impl std::fmt::Debug for WorkerCommand {
    /// Never shows the environment or the expected device.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerCommand")
            .field("executable", &self.executable)
            .field("inputs", &self.inputs.len())
            .field("gated", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl WorkerCommand {
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            args: Vec::new(),
            environment: Vec::new(),
            guardian: None,
            split_diagnostics: false,
            inputs: Vec::new(),
            #[cfg(target_os = "macos")]
            verdict_directory: None,
            gate: None,
            gate_reader: None,
            #[cfg(windows)]
            adapter_source: None,
        }
    }

    /// Preserve stderr provenance when collecting a launch observation.
    pub fn split_diagnostics(&mut self) {
        self.split_diagnostics = true;
    }

    /// Pass the verified entrypoint independently of the protocol input list.
    #[cfg(windows)]
    pub fn inherit_windows_adapter_source(&mut self, file: &File) -> Result<u64, PlatformError> {
        if self.adapter_source.is_some() {
            return Err(PlatformError::InvalidPath);
        }
        let (view, value) = native::read_only_view(file, 0)?;
        self.adapter_source = Some(view);
        Ok(value)
    }

    /// Hold the worker at a single-use start gate. It waits for
    /// [`WorkerProcess::open_start_gate`] before starting a driver, adapter,
    /// or child work. `expected_device` is a private token (ASCII letters,
    /// digits and `-`) delivered only through the gate, never in the
    /// environment, arguments or `Debug`.
    pub fn start_gate(&mut self, expected_device: Option<&str>) -> Result<(), PlatformError> {
        let mut message = START_GATE_OPEN.as_bytes().to_vec();
        if let Some(device) = expected_device {
            if device.is_empty()
                || device.len() > START_GATE_DEVICE_MAX
                || !device
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(PlatformError::InvalidPath);
            }
            message.extend_from_slice(b" device=");
            message.extend_from_slice(device.as_bytes());
        }
        message.push(b'\n');
        self.gate = Some(message);
        Ok(())
    }

    /// Hold the existing owner-private `directory` beneath `root` for the
    /// guardian's durable cleanup verdict. The guardian
    /// receives only a descriptor, never a path, and the worker never
    /// inherits it. Optional: without it the guardian writes no record, which
    /// restart reads as missing (a cleanup fault).
    #[cfg(target_os = "macos")]
    pub fn guardian_verdict_directory(
        &mut self,
        root: &crate::OwnedRoot,
        directory: &crate::RelativePath,
    ) -> Result<(), PlatformError> {
        self.verdict_directory = Some(root.open_private_directory(directory)?);
        Ok(())
    }

    /// Pass a read-only view of `file` to the worker.
    /// Returns the native value the worker sees in [`WORKER_INPUTS_ENV`] and
    /// adopts with [`worker_inherited_input`]. The worker can never write
    /// through it: Windows reopens the file with read access only; Unix
    /// accepts only a descriptor opened read-only. Only regular files.
    /// Exactly these handles (plus the private pipes) are inherited.
    pub fn inherit_read_only(&mut self, file: &File) -> Result<u64, PlatformError> {
        if self.inputs.len() >= MAX_WORKER_INPUTS {
            return Err(PlatformError::InvalidPath);
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            let (view, value) = native::read_only_view(file, self.inputs.len())?;
            self.inputs.push(view);
            Ok(value)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = file;
            Err(PlatformError::UnsupportedRoot)
        }
    }

    fn validate(&self) -> Result<(), PlatformError> {
        if !self.executable.is_absolute()
            || !self.executable.is_file()
            || self.args.len() > 256
            || self.environment.len() > 128
        {
            return Err(PlatformError::InvalidPath);
        }
        let mut length = 0usize;
        for value in std::iter::once(self.executable.as_os_str())
            .chain(self.args.iter().map(|v| v.as_os_str()))
            .chain(
                self.environment
                    .iter()
                    .flat_map(|(k, v)| [k.as_os_str(), v.as_os_str()]),
            )
        {
            if value.as_encoded_bytes().contains(&0) {
                return Err(PlatformError::InvalidPath);
            }
            length = length
                .checked_add(value.len())
                .ok_or(PlatformError::InvalidPath)?;
        }
        if length > 65_536 {
            return Err(PlatformError::InvalidPath);
        }
        let mut keys = std::collections::HashSet::new();
        for (key, _) in &self.environment {
            let upper = key.to_string_lossy().to_uppercase();
            if key.is_empty()
                || key.as_encoded_bytes().contains(&b'=')
                || upper == WORKER_CONTROL_ENV
                || upper == WORKER_INPUTS_ENV
                || upper == GUARDIAN_VERDICT_ENV
                || upper == WORKER_GATE_ENV
                || !keys.insert(upper)
            {
                return Err(PlatformError::InvalidPath);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerIdentity {
    pub process: ProcessIdentity,
    pub guardian: Option<ProcessIdentity>,
    pub session_nonce: [u8; 16],
}

/// Only native closure evidence can construct this witness. Drop is not evidence.
#[derive(Clone, Debug)]
pub struct CleanupConfirmed {
    identity: WorkerIdentity,
}
impl CleanupConfirmed {
    pub fn identity(&self) -> &WorkerIdentity {
        &self.identity
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupFault {
    Deadline,
    OwnershipLost,
    NativeFailure,
}

/// Restart evidence that no recorded member of the previous engine's worker
/// tree (guardian or worker) still matches its PID and start marker.
/// [`reconcile_survivors`] ends any matching survivor through a handle bound
/// to that process. Cleanup of the rest of the tree relies on the Linux
/// guardian lifeline or Windows kill-on-close Job Object. This evidence is
/// separate from [`CleanupConfirmed`], which records live cleanup.
#[derive(Clone, Debug)]
pub struct SurvivorsAbsent {
    identity: WorkerIdentity,
    terminated: bool,
}
impl SurvivorsAbsent {
    pub fn identity(&self) -> &WorkerIdentity {
        &self.identity
    }
    /// A recorded member was still alive and had to be ended.
    pub fn terminated(&self) -> bool {
        self.terminated
    }
}

/// Reconcile a previous engine's worker tree at restart. A live guardian is
/// first given half the time to finish the cleanup it starts when it loses
/// its lifeline; then any recorded member that still matches is killed
/// through a verified handle and awaited. Never signals a PID whose start
/// marker differs. A query failure or a member that outlives `timeout` is a
/// fault: holds stay.
pub fn reconcile_survivors(
    identity: &WorkerIdentity,
    timeout: Duration,
) -> Result<SurvivorsAbsent, CleanupFault> {
    use crate::process::{ProcessWatcher, wait_for_process_exit};
    let native = |_| CleanupFault::NativeFailure;
    let deadline = Instant::now() + timeout;
    if let Some(guardian) = &identity.guardian {
        wait_for_process_exit(guardian, timeout / 2).map_err(native)?;
    }
    let members = std::iter::once(&identity.process).chain(identity.guardian.as_ref());
    let mut terminated = false;
    for member in members {
        // A verified handle, or proof that no process has this identity.
        let watcher = match ProcessWatcher::new_terminable(member) {
            Ok(watcher) => watcher,
            Err(PlatformError::NotFound) => continue,
            Err(_) => return Err(CleanupFault::NativeFailure),
        };
        // Exited, but still open elsewhere (Windows): already absent.
        if watcher.wait(Duration::ZERO).map_err(native)? {
            continue;
        }
        watcher.kill().map_err(native)?;
        terminated = true;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !watcher.wait(remaining).map_err(native)? {
            return Err(CleanupFault::Deadline);
        }
    }
    Ok(SurvivorsAbsent {
        identity: identity.clone(),
        terminated,
    })
}

/// The engine end of a launch's start gate.
enum Gate {
    /// Not gated: the worker starts at once.
    None,
    /// Waiting for [`WorkerProcess::open_start_gate`].
    Closed(std::io::PipeWriter, Vec<u8>),
    /// Opened or abandoned; never reopened.
    Spent,
}

pub struct WorkerProcess {
    identity: WorkerIdentity,
    confirmed: bool,
    channels: Option<WorkerChannels>,
    gate: Gate,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    native: native::Worker,
}

impl WorkerProcess {
    pub fn launch(
        mut command: WorkerCommand,
        session_nonce: [u8; 16],
    ) -> Result<Self, PlatformError> {
        command.validate()?;
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            // Both ends start non-inheritable; only the read end is passed,
            // through the launch's explicit inheritance list.
            let gate = match command.gate.take() {
                Some(message) => {
                    let (reader, writer) = std::io::pipe().map_err(|_| PlatformError::Io)?;
                    #[cfg(unix)]
                    let reader = File::from(std::os::fd::OwnedFd::from(reader));
                    #[cfg(windows)]
                    let reader = File::from(std::os::windows::io::OwnedHandle::from(reader));
                    command.gate_reader = Some(reader);
                    Gate::Closed(writer, message)
                }
                None => Gate::None,
            };
            // The Darwin guardian binds its verdict to the session nonce.
            #[cfg(target_os = "macos")]
            let launched = native::Worker::launch(command, &session_nonce);
            #[cfg(any(windows, target_os = "linux"))]
            let launched = native::Worker::launch(command);
            let (native, process, guardian, channels) = launched?;
            Ok(Self {
                native,
                identity: WorkerIdentity {
                    process,
                    guardian,
                    session_nonce,
                },
                confirmed: false,
                channels: Some(channels),
                gate,
            })
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = session_nonce;
            Err(PlatformError::UnsupportedRoot)
        }
    }

    pub fn identity(&self) -> WorkerIdentity {
        self.identity.clone()
    }

    /// The engine ends of the private pipes, exactly once. Dropping them only
    /// closes the channel; it is never cleanup evidence.
    pub fn take_channels(&mut self) -> Option<WorkerChannels> {
        self.channels.take()
    }

    /// Open the start gate exactly once, after the launch identity is durably
    /// recorded. An ungated launch has nothing to open. Failure (the worker
    /// is gone, or the gate was already spent) leaves the gate closed for
    /// good: the worker sees end-of-file and never starts work, and the
    /// caller contains and cleans up as for any launch failure.
    pub fn open_start_gate(&mut self) -> Result<(), PlatformError> {
        use std::io::Write;
        match std::mem::replace(&mut self.gate, Gate::Spent) {
            Gate::None => {
                self.gate = Gate::None;
                Ok(())
            }
            Gate::Closed(mut writer, message) => {
                writer.write_all(&message).map_err(|_| PlatformError::Io)
                // Dropping the writer is the end-of-file that completes it.
            }
            Gate::Spent => Err(PlatformError::Busy),
        }
    }

    /// Close a still-closed start gate without opening it: the worker sees
    /// end-of-file and exits without work. Idempotent; never opens it.
    pub fn abandon_start_gate(&mut self) {
        if let Gate::Closed(..) = self.gate {
            self.gate = Gate::Spent;
        }
    }

    pub fn terminate_tree(&mut self, deadline: Instant) -> Result<CleanupConfirmed, CleanupFault> {
        self.terminate_tree_until(|| deadline)
    }

    /// The owner's shutdown deadline may shorten the stop already in progress.
    pub fn terminate_tree_until(
        &mut self,
        deadline: impl Fn() -> Instant,
    ) -> Result<CleanupConfirmed, CleanupFault> {
        if !self.confirmed {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            {
                self.native.terminate(deadline)?;
                self.confirmed = true;
            }
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            {
                let _ = deadline;
                return Err(CleanupFault::OwnershipLost);
            }
        }
        Ok(CleanupConfirmed {
            identity: self.identity.clone(),
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_guardian_cleanup(
    reports: &std::sync::mpsc::Receiver<String>,
    deadline: impl Fn() -> Instant,
) -> Result<(), CleanupFault> {
    loop {
        let remaining = deadline().saturating_duration_since(Instant::now());
        match reports.recv_timeout(remaining.min(std::time::Duration::from_millis(20))) {
            Ok(line) if line == "CLEAN" && Instant::now() < deadline() => return Ok(()),
            Ok(line) if line == "CLEAN" => return Err(CleanupFault::Deadline),
            Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(CleanupFault::OwnershipLost);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if Instant::now() >= deadline() => {
                return Err(CleanupFault::Deadline);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Whether this process leaves child-exit reaping to direct `waitpid` callers:
/// SIGCHLD at its default action and without `SA_NOCLDWAIT`. A process-wide
/// SIGCHLD reaper (for example tokio's process driver) could reap the Darwin
/// guardian and let its PID be reused, so the macOS worker launch refuses
/// with [`PlatformError::LaunchRestricted`] whenever this is false.
#[cfg(unix)]
pub fn child_exit_reaping_unclaimed() -> Result<bool, PlatformError> {
    // SAFETY: every field of the C sigaction record permits zero, including
    // the SIG_DFL disposition.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: a null new action leaves the disposition alone, and `current`
    // is writable sigaction storage for the duration of the call.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) } != 0 {
        return Err(PlatformError::Io);
    }
    Ok(current.sa_sigaction == libc::SIG_DFL && current.sa_flags & libc::SA_NOCLDWAIT == 0)
}

static CONTROL_TAKEN: AtomicBool = AtomicBool::new(false);
static INPUTS_TAKEN: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// Parse a platform-set list of native handle or descriptor values.
fn native_values(value: &str, limit: usize) -> Result<Vec<u64>, PlatformError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for text in value.split(',') {
        if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PlatformError::InvalidFile);
        }
        let parsed = text
            .parse::<u64>()
            .map_err(|_| PlatformError::InvalidFile)?;
        if values.contains(&parsed) || values.len() >= limit {
            return Err(PlatformError::InvalidFile);
        }
        values.push(parsed);
    }
    Ok(values)
}

/// Worker side: take ownership of one inherited read-only input named in
/// [`WORKER_INPUTS_ENV`] (the value `execute` names). Each value is adopted at
/// most once per process; an unlisted value, a non-regular file or (Unix) a
/// writable descriptor is refused. Inheritance stops at adoption. The file
/// position may be shared with the engine's copy: read from offset 0.
pub fn worker_inherited_input(value: u64) -> Result<File, PlatformError> {
    let listed = std::env::var(WORKER_INPUTS_ENV).map_err(|_| PlatformError::NotFound)?;
    if !native_values(&listed, MAX_WORKER_INPUTS)?.contains(&value) {
        return Err(PlatformError::NotFound);
    }
    let mut taken = INPUTS_TAKEN.lock().map_err(|_| PlatformError::Busy)?;
    if taken.contains(&value) {
        return Err(PlatformError::Busy);
    }
    let file = adopt_input(value)?;
    taken.push(value);
    Ok(file)
}

#[cfg(unix)]
fn adopt_input(value: u64) -> Result<File, PlatformError> {
    use std::os::fd::FromRawFd;
    let fd = i32::try_from(value).map_err(|_| PlatformError::InvalidFile)?;
    // 0-2 are stdio and 3-4 the control channel.
    if fd < 5 {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: all fields of the C stat record permit zero.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is writable for the call. The inherited descriptor is
    // borrowed by number and an invalid number fails.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 || stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: fcntl on a validated descriptor; no memory is passed.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: F_SETFD takes an integer flag and updates the inherited
    // descriptor without consuming it.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(PlatformError::Io);
    }
    // SAFETY: the launch contract transfers this listed descriptor to the
    // worker, and INPUTS_TAKEN prevents a second owner in this process.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(windows)]
fn adopt_input(value: u64) -> Result<File, PlatformError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
    let handle = usize::try_from(value).map_err(|_| PlatformError::InvalidFile)?
        as windows_sys::Win32::Foundation::HANDLE;
    if handle.is_null() {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: GetFileType takes a handle value without dereferencing it as
    // caller memory. The launch holds the inherited entry open for adoption.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK
        || !is_regular_file(handle)
        // SAFETY: the checks above validated the inherited file handle.
        // Clearing its inherit flag neither transfers nor closes it.
        || unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
    {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: the launch contract transfers this listed handle to the worker,
    // and INPUTS_TAKEN prevents a second owner in this process.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

/// A disk handle that is not a directory (a backup-semantics directory
/// handle is also `FILE_TYPE_DISK`).
#[cfg(windows)]
fn is_regular_file(handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `info` is writable for the call. The handle is borrowed and
    // an invalid value fails.
    let queried = unsafe { GetFileInformationByHandle(handle, &mut info) };
    queried != 0 && info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
}

#[cfg(not(any(unix, windows)))]
fn adopt_input(_value: u64) -> Result<File, PlatformError> {
    Err(PlatformError::UnsupportedRoot)
}

/// Worker side: take ownership of the inherited control endpoints named by
/// [`WORKER_CONTROL_ENV`], returning `(commands, reports)`. Callable once per
/// process. The endpoints are made non-inheritable (CLOEXEC on Unix) first,
/// so descendants the worker launches never hold the control channel open. A
/// Unix child forked without exec keeps copies; cleanup never relies on EOF.
pub fn worker_control_channels() -> Result<(File, File), PlatformError> {
    let value = std::env::var(WORKER_CONTROL_ENV).map_err(|_| PlatformError::NotFound)?;
    let (commands, reports) = value.split_once(':').ok_or(PlatformError::InvalidFile)?;
    let parse = |text: &str| {
        if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PlatformError::InvalidFile);
        }
        text.parse::<u64>().map_err(|_| PlatformError::InvalidFile)
    };
    let (commands, reports) = (parse(commands)?, parse(reports)?);
    if commands == reports || CONTROL_TAKEN.swap(true, Ordering::SeqCst) {
        return Err(PlatformError::Busy);
    }
    Ok((adopt(commands)?, adopt(reports)?))
}

static GATE_TAKEN: AtomicBool = AtomicBool::new(false);

/// What the opened start gate delivered.
#[derive(PartialEq, Eq)]
pub struct StartGateOpened {
    expected_device: Option<String>,
}
impl StartGateOpened {
    /// The private expected device, if the launch named one.
    pub fn expected_device(&self) -> Option<&str> {
        self.expected_device.as_deref()
    }
}
impl std::fmt::Debug for StartGateOpened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartGateOpened")
            .field(
                "expected_device",
                &self.expected_device.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Worker side: wait at the inherited start gate named by
/// [`WORKER_GATE_ENV`] until the engine opens it. Callable once per process;
/// the gate is made non-inheritable first. `Ok(None)` means the launch was
/// not gated. End-of-file without the open message, an oversized or
/// malformed message is `InvalidFile`: the worker must exit without work.
pub fn worker_wait_start_gate() -> Result<Option<StartGateOpened>, PlatformError> {
    use std::io::Read;
    let Ok(value) = std::env::var(WORKER_GATE_ENV) else {
        return Ok(None);
    };
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PlatformError::InvalidFile);
    }
    let value = value
        .parse::<u64>()
        .map_err(|_| PlatformError::InvalidFile)?;
    if GATE_TAKEN.swap(true, Ordering::SeqCst) {
        return Err(PlatformError::Busy);
    }
    let mut message = Vec::new();
    adopt(value)?
        .take(START_GATE_BYTES_MAX as u64 + 1)
        .read_to_end(&mut message)
        .map_err(|_| PlatformError::Io)?;
    parse_start_gate(&message).map(Some)
}

fn parse_start_gate(message: &[u8]) -> Result<StartGateOpened, PlatformError> {
    let line = message
        .strip_suffix(b"\n")
        .filter(|_| message.len() <= START_GATE_BYTES_MAX)
        .and_then(|line| line.strip_prefix(START_GATE_OPEN.as_bytes()))
        .ok_or(PlatformError::InvalidFile)?;
    let expected_device = match line {
        [] => None,
        _ => {
            let device = line
                .strip_prefix(b" device=")
                .filter(|device| {
                    !device.is_empty()
                        && device.len() <= START_GATE_DEVICE_MAX
                        && device
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                })
                .ok_or(PlatformError::InvalidFile)?;
            Some(String::from_utf8(device.to_vec()).map_err(|_| PlatformError::InvalidFile)?)
        }
    };
    Ok(StartGateOpened { expected_device })
}

/// Own one inherited pipe end and stop further inheritance.
#[cfg(unix)]
fn adopt(value: u64) -> Result<File, PlatformError> {
    use std::os::fd::FromRawFd;
    let fd = i32::try_from(value).map_err(|_| PlatformError::InvalidFile)?;
    // Only stdio is reserved below 3; the platform passes control at 3 and 4.
    if fd < 3 {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: all fields of the C stat record permit zero.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is writable for the call. The inherited descriptor is
    // borrowed by number and an invalid number fails.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(PlatformError::InvalidFile);
    }
    // Linux passes pipes; the Darwin launcher passes socket pairs.
    let kind = stat.st_mode & libc::S_IFMT;
    if kind != libc::S_IFIFO && kind != libc::S_IFSOCK {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: fcntl on a descriptor validated above; no memory is passed.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(PlatformError::Io);
    }
    // SAFETY: the platform launch must supply distinct descriptors for
    // the endpoints and gate with no existing File owner in the child.
    // CONTROL_TAKEN and GATE_TAKEN guard their respective adoption calls.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(windows)]
fn adopt(value: u64) -> Result<File, PlatformError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
    let handle = usize::try_from(value).map_err(|_| PlatformError::InvalidFile)?
        as windows_sys::Win32::Foundation::HANDLE;
    if handle.is_null() {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: GetFileType takes a handle value without dereferencing it as
    // caller memory. The launch holds the inherited entry open for adoption.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE
        // SAFETY: GetFileType identified a live pipe handle. Clearing
        // its inherit flag neither transfers nor closes it.
        || unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
    {
        return Err(PlatformError::InvalidFile);
    }
    // SAFETY: the platform launch must supply distinct handles for
    // the endpoints and gate with no existing File owner in the child.
    // CONTROL_TAKEN and GATE_TAKEN guard their respective adoption calls.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

#[cfg(not(any(unix, windows)))]
fn adopt(_value: u64) -> Result<File, PlatformError> {
    Err(PlatformError::UnsupportedRoot)
}

#[cfg(test)]
mod start_gate_tests {
    use super::*;

    #[test]
    fn the_gate_message_carries_only_a_bounded_private_device() {
        let mut command = WorkerCommand::new(PathBuf::from("/bin/true"));
        command
            .start_gate(Some("GPU-0a1b2c3d-0000-1111-2222-333344445555"))
            .unwrap();
        let message = command.gate.clone().unwrap();
        assert_eq!(
            parse_start_gate(&message).unwrap().expected_device(),
            Some("GPU-0a1b2c3d-0000-1111-2222-333344445555")
        );
        let debug = format!("{command:?} {:?}", parse_start_gate(&message).unwrap());
        assert!(!debug.contains("0a1b2c3d"), "{debug}");
        command.start_gate(None).unwrap();
        let opened = parse_start_gate(command.gate.as_ref().unwrap()).unwrap();
        assert_eq!(opened.expected_device(), None);
        for bad in ["", "GPU 1", "GPU-1\n", "GPU=1", &"a".repeat(97)] {
            assert_eq!(
                command.start_gate(Some(bad)),
                Err(PlatformError::InvalidPath)
            );
        }
    }

    #[test]
    fn only_the_complete_open_message_opens_the_gate() {
        for bad in [
            &b""[..],
            b"d3d-gate/1 open",
            b"d3d-gate/1 opened\n",
            b"d3d-gate/2 open\n",
            b"d3d-gate/1 open device=\n",
            b"d3d-gate/1 open device=GPU 1\n",
            b"d3d-gate/1 open\nextra",
        ] {
            assert_eq!(parse_start_gate(bad), Err(PlatformError::InvalidFile));
        }
        let mut long = b"d3d-gate/1 open device=".to_vec();
        long.extend(std::iter::repeat_n(b'a', 110));
        long.push(b'\n');
        assert_eq!(parse_start_gate(&long), Err(PlatformError::InvalidFile));
    }

    #[test]
    fn the_reserved_gate_name_cannot_be_supplied() {
        let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
        command
            .environment
            .push(("dissect3d_worker_gate".into(), "7".into()));
        assert_eq!(command.validate(), Err(PlatformError::InvalidPath));
    }
}
