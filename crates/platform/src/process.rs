//! Detached engine launch and process-start identity checks.
//!
//! A PID is only a lookup hint. This module pairs it with the OS creation/start
//! marker and observes that same identity until exit, so a reused PID cannot
//! be mistaken for the engine that the CLI started.

use crate::PlatformError;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[path = "process/census.rs"]
mod census;
pub use census::{
    AdapterWorkerCensus, AdapterWorkerSelector, CensusCounts, MANAGED_HOST_BOOTSTRAP,
};

/// Native PID plus the OS creation marker that guards against PID reuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_marker: String,
}

/// A process-exit watcher registered against one verified process identity.
pub struct ProcessWatcher {
    #[cfg(target_os = "macos")]
    identity: ProcessIdentity,
    #[cfg(target_os = "linux")]
    handle: std::os::fd::OwnedFd,
    #[cfg(target_os = "macos")]
    handle: std::os::fd::OwnedFd,
    #[cfg(windows)]
    handle: std::os::windows::io::OwnedHandle,
}

impl ProcessWatcher {
    /// Register the native observer before submitting a shutdown mutation.
    /// Rechecking the birth marker after registration prevents PID reuse from
    /// binding the observer to a later process.
    pub fn new(identity: &ProcessIdentity) -> Result<Self, PlatformError> {
        Self::open(identity, false)
    }

    /// Like [`ProcessWatcher::new`], with the right to end that exact process
    /// through [`ProcessWatcher::kill`] during restart reconciliation.
    pub fn new_terminable(identity: &ProcessIdentity) -> Result<Self, PlatformError> {
        Self::open(identity, true)
    }

    /// Forcibly end the verified process this watcher is bound to. Linux and
    /// Windows signal through the pinned handle, so a reused PID is never
    /// hit. macOS has no process handle: the start marker is rechecked just
    /// before `kill`, which leaves a short PID-reuse window (recorded limit).
    pub fn kill(&self) -> Result<(), PlatformError> {
        #[cfg(target_os = "linux")]
        {
            match rustix::process::pidfd_send_signal(&self.handle, rustix::process::Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
                Err(_) => Err(PlatformError::Io),
            }
        }
        #[cfg(target_os = "macos")]
        {
            if !process_matches(&self.identity)? {
                return Ok(());
            }
            let pid = libc::pid_t::try_from(self.identity.pid).map_err(|_| PlatformError::Io)?;
            // SAFETY: plain signal delivery to a verified pid.
            if unsafe { libc::kill(pid, libc::SIGKILL) } == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                Ok(())
            } else {
                Err(PlatformError::Io)
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            // SAFETY: the handle is a live owned process handle opened with
            // PROCESS_TERMINATE by `new_terminable`.
            if unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(
                    self.handle.as_raw_handle().cast(),
                    1,
                )
            } != 0
                // A process that already exited (still open elsewhere) cannot
                // be terminated again; its signaled handle proves the exit.
                || self.wait(Duration::ZERO)?
            {
                Ok(())
            } else {
                Err(PlatformError::Io)
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Err(PlatformError::UnsupportedRoot)
        }
    }

    fn open(identity: &ProcessIdentity, terminate: bool) -> Result<Self, PlatformError> {
        #[cfg(not(windows))]
        let _ = terminate;
        #[cfg(not(target_os = "linux"))]
        if !process_matches(identity)? {
            return Err(PlatformError::NotFound);
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                handle: open_linux_process(identity)?,
            })
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: `kqueue` takes no pointers and returns a new descriptor or -1.
            let raw = unsafe { libc::kqueue() };
            if raw < 0 {
                return Err(PlatformError::Io);
            }
            // SAFETY: kqueue returned a unique descriptor owned by this value.
            let handle = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
            // SAFETY: `kevent` is a plain C struct where all-zero bytes are valid.
            let mut event: libc::kevent = unsafe { std::mem::zeroed() };
            event.ident = identity.pid as libc::uintptr_t;
            event.filter = libc::EVFILT_PROC;
            event.flags = libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT;
            event.fflags = libc::NOTE_EXIT;
            // SAFETY: the queue and one-event registration are valid.
            if unsafe {
                libc::kevent(
                    std::os::fd::AsRawFd::as_raw_fd(&handle),
                    &event,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            } < 0
            {
                return Err(PlatformError::Io);
            }
            if !process_matches(identity)? {
                return Err(PlatformError::NotFound);
            }
            Ok(Self {
                #[cfg(target_os = "macos")]
                identity: identity.clone(),
                handle,
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::FromRawHandle;
            use windows_sys::Win32::System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                PROCESS_TERMINATE,
            };
            let rights = PROCESS_QUERY_LIMITED_INFORMATION
                | PROCESS_SYNCHRONIZE
                | if terminate { PROCESS_TERMINATE } else { 0 };
            // SAFETY: `OpenProcess` returns a new non-inheritable handle or null.
            let raw = unsafe { OpenProcess(rights, 0, identity.pid) };
            if raw.is_null() {
                return Err(crate::windows::process_query_error());
            }
            // SAFETY: OpenProcess returned a unique owned process handle.
            let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast()) };
            if !process_matches(identity)? {
                return Err(PlatformError::NotFound);
            }
            Ok(Self {
                #[cfg(target_os = "macos")]
                identity: identity.clone(),
                handle,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = identity;
            Err(PlatformError::UnsupportedRoot)
        }
    }

    /// Return true only when the native watcher observes this process exit.
    pub fn wait(&self, timeout: Duration) -> Result<bool, PlatformError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
                let mut descriptor = libc::pollfd {
                    fd: self.handle.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `&mut descriptor` points to one initialized `pollfd` for the live pidfd.
                let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
                if result > 0 {
                    return Ok(true);
                }
                if result == 0 {
                    return Ok(false);
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return Err(PlatformError::Io);
                }
                if Instant::now() >= deadline {
                    return Ok(false);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let timespec = libc::timespec {
                    tv_sec: remaining.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                    tv_nsec: remaining.subsec_nanos() as libc::c_long,
                };
                // SAFETY: `kevent` is a plain C struct where all-zero bytes are valid.
                let mut event: libc::kevent = unsafe { std::mem::zeroed() };
                // SAFETY: `self.handle` is a live kqueue descriptor; `&mut event` and
                // `&timespec` are valid pointers for this call.
                let result = unsafe {
                    libc::kevent(
                        self.handle.as_raw_fd(),
                        std::ptr::null(),
                        0,
                        &mut event,
                        1,
                        &timespec,
                    )
                };
                if result > 0 {
                    return Ok(event.filter == libc::EVFILT_PROC);
                }
                if result == 0 {
                    return match process_matches(&self.identity) {
                        Ok(false) => Ok(true),
                        Ok(true) => Ok(false),
                        Err(error) => Err(error),
                    };
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return Err(PlatformError::Io);
                }
                if Instant::now() >= deadline {
                    return Ok(false);
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
            // SAFETY: `self.handle` is a live owned process handle opened with `PROCESS_SYNCHRONIZE`.
            match unsafe { WaitForSingleObject(self.handle.as_raw_handle().cast(), millis) } {
                WAIT_OBJECT_0 => Ok(true),
                WAIT_TIMEOUT => Ok(false),
                WAIT_FAILED => Err(PlatformError::Io),
                _ => Err(PlatformError::Io),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = timeout;
            Err(PlatformError::UnsupportedRoot)
        }
    }
}

#[cfg(target_os = "linux")]
fn open_linux_process(identity: &ProcessIdentity) -> Result<std::os::fd::OwnedFd, PlatformError> {
    let raw_pid = i32::try_from(identity.pid).map_err(|_| PlatformError::InvalidPath)?;
    let pid = rustix::process::Pid::from_raw(raw_pid).ok_or(PlatformError::InvalidPath)?;
    let handle = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
        .map_err(|error| pidfd_open_error(error, pid, identity))?;
    match process_start_marker(identity.pid) {
        Ok(marker) if marker == identity.start_marker => Ok(handle),
        Ok(_) => Err(PlatformError::NotFound),
        Err(PlatformError::NotFound) => Err(linux_group_absence(pid)),
        Err(error) => Err(error),
    }
}

/// Linux v6.14 `kernel/fork.c::pidfd_prepare` uses EINVAL for a missing
/// thread-group leader. v6.17 uses ENOENT for a non-leader task and ESRCH
/// for a reaped task, even when a process group still pins the number.
/// Recheck the recorded identity before treating any of them as absence.
#[cfg(target_os = "linux")]
fn pidfd_open_error(
    error: rustix::io::Errno,
    pid: rustix::process::Pid,
    identity: &ProcessIdentity,
) -> PlatformError {
    match error {
        rustix::io::Errno::SRCH | rustix::io::Errno::INVAL | rustix::io::Errno::NOENT => {
            match process_start_marker(identity.pid) {
                Ok(marker) if marker != identity.start_marker => PlatformError::NotFound,
                Err(PlatformError::NotFound) if error == rustix::io::Errno::SRCH => {
                    linux_group_absence(pid)
                }
                Ok(_) | Err(_) => PlatformError::Io,
            }
        }
        _ => PlatformError::Io,
    }
}

#[cfg(target_os = "linux")]
fn linux_group_absence(pid: rustix::process::Pid) -> PlatformError {
    // Signal zero queries group existence without signaling any member.
    match rustix::process::test_kill_process_group(pid) {
        Err(rustix::io::Errno::SRCH) => PlatformError::NotFound,
        Ok(()) | Err(_) => PlatformError::Io,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "process/pidfd_compatibility_tests.rs"]
mod pidfd_compatibility_tests;

/// Return a start marker for the running engine or CLI process.
pub fn current_process_identity() -> Result<ProcessIdentity, PlatformError> {
    let pid = std::process::id();
    Ok(ProcessIdentity {
        pid,
        start_marker: process_start_marker(pid)?,
    })
}

/// Workstation policy passed to the detached engine as a byte count.
pub const VRAM_HEADROOM_ENV: &str = "DISSECT3D_VRAM_HEADROOM_BYTES";
/// Absolute path of the explicitly selected offline preparation set.
pub const OFFLINE_SET_ENV: &str = "DISSECT3D_OFFLINE_SET";

/// Launch one explicitly selected engine binary without inheriting terminal I/O.
pub fn launch_engine(binary: &Path, data_root: &Path) -> Result<ProcessIdentity, PlatformError> {
    launch_engine_with_options(binary, data_root, false)
}

/// Use the same validated binary, selected root and restricted environment
/// for foreground maintenance and detached service startup.
fn engine_command(binary: &Path, data_root: &Path) -> Result<Command, PlatformError> {
    if !binary.is_absolute() || !data_root.is_absolute() || !binary.is_file() {
        return Err(PlatformError::InvalidPath);
    }
    crate::root::validate_storage_path(data_root)?;
    let mut command = Command::new(binary);
    command
        .arg("--data-root")
        .arg(data_root)
        .env_clear()
        .stdin(Stdio::null());
    for name in ["HOME", "USERPROFILE", "SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Ok(command)
}

/// Run one owner-local command synchronously without starting a service.
pub fn run_engine_maintenance(
    binary: &Path,
    data_root: &Path,
    kind: &str,
    id: &str,
    apply: bool,
) -> Result<std::process::Output, PlatformError> {
    engine_command(binary, data_root)?
        .args([
            "--maintenance",
            kind,
            id,
            if apply { "--yes" } else { "--preview" },
        ])
        .output()
        .map_err(|_| PlatformError::Io)
}

pub fn launch_engine_with_options(
    binary: &Path,
    data_root: &Path,
    no_update_check: bool,
) -> Result<ProcessIdentity, PlatformError> {
    let mut command = engine_command(binary, data_root)?;
    command.stdout(Stdio::null()).stderr(Stdio::null());
    for name in [VRAM_HEADROOM_ENV, OFFLINE_SET_ENV] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if no_update_check {
        command.env("DISSECT3D_NO_UPDATE_CHECK", "1");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: the child-only hook performs one async-signal-safe setsid
        // call before exec and does not access shared runtime state.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(unix)]
    let child = command.spawn().map_err(|error| {
        let _ = error;
        PlatformError::Io
    })?;
    #[cfg(windows)]
    let (child, pid) = {
        use std::os::windows::io::AsRawHandle;
        let (child, pid) = crate::windows::spawn_detached_engine(&command)?;
        ensure_no_job(child.as_raw_handle().cast())?;
        (child, pid)
    };
    #[cfg(unix)]
    let pid = child.id();
    drop(child);
    Ok(ProcessIdentity {
        pid,
        start_marker: process_start_marker(pid)?,
    })
}

/// Refuse a Windows engine still constrained by a launcher Job Object.
/// Call before opening storage so a failed detached launch cannot mutate it.
pub fn ensure_independent_engine() -> Result<(), PlatformError> {
    #[cfg(windows)]
    {
        // SAFETY: GetCurrentProcess returns a valid pseudo-handle for this call.
        ensure_no_job(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() })?;
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_no_job(process: windows_sys::Win32::Foundation::HANDLE) -> Result<(), PlatformError> {
    let mut in_job = 0;
    // SAFETY: process is a live owned or current-process pseudo-handle; null
    // asks about any job, and in_job is writable for the duration of the call.
    let success = unsafe {
        windows_sys::Win32::System::JobObjects::IsProcessInJob(
            process,
            std::ptr::null_mut(),
            &mut in_job,
        )
    };
    if success == 0 || in_job != 0 {
        return Err(PlatformError::LaunchRestricted);
    }
    Ok(())
}

/// Verify that `pid` still names the process with this OS start marker.
pub fn process_matches(reference: &ProcessIdentity) -> Result<bool, PlatformError> {
    compare_start_marker(process_start_marker(reference.pid), &reference.start_marker)
}

/// Wait for the exact process identity to disappear or change, within a bound.
pub fn wait_for_process_exit(
    reference: &ProcessIdentity,
    timeout: Duration,
) -> Result<bool, PlatformError> {
    match ProcessWatcher::new(reference) {
        Ok(watcher) => watcher.wait(timeout),
        Err(PlatformError::NotFound) => Ok(true),
        Err(error) => Err(error),
    }
}

fn compare_start_marker(
    observed: Result<String, PlatformError>,
    expected: &str,
) -> Result<bool, PlatformError> {
    match observed {
        Ok(marker) => Ok(marker == expected),
        // A definitive no-such-process result establishes exit. Permission and
        // query failures remain errors so callers report an unconfirmed outcome.
        Err(PlatformError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// A failed `/proc/PID/stat` read. ENOENT (no entry) and ESRCH (the task was
/// reaped between open and read) both definitively mean no such process;
/// every other error stays a failure.
#[cfg(target_os = "linux")]
fn proc_stat_error(error: &std::io::Error) -> PlatformError {
    if error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
    {
        PlatformError::NotFound
    } else {
        PlatformError::Io
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "process_regressions.rs"]
mod process_regressions;

pub(crate) fn process_start_marker(pid: u32) -> Result<String, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|error| proc_stat_error(&error))?;
        let end_of_name = stat.rfind(')').ok_or(PlatformError::InvalidFile)?;
        let fields = stat[end_of_name + 1..]
            .split_whitespace()
            .collect::<Vec<_>>();
        let start_ticks = fields.get(19).ok_or(PlatformError::InvalidFile)?;
        if start_ticks.bytes().any(|byte| !byte.is_ascii_digit()) {
            return Err(PlatformError::InvalidFile);
        }
        Ok(format!("linux-start-{start_ticks}"))
    }
    #[cfg(target_os = "macos")]
    {
        // proc_pidinfo fills the stable kernel start-time fields for this PID;
        // the returned byte count must cover the entire native record.
        // SAFETY: `proc_bsdinfo` is a plain C struct where all-zero bytes are valid.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a writable native proc_bsdinfo record and pid is
        // passed only to the read-only process query API.
        let size = unsafe {
            libc::proc_pidinfo(
                pid as libc::pid_t,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                std::mem::size_of::<libc::proc_bsdinfo>() as i32,
            )
        };
        if size != std::mem::size_of::<libc::proc_bsdinfo>() as i32 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                Err(PlatformError::NotFound)
            } else {
                Err(PlatformError::Io)
            };
        }
        if info.pbi_pid != pid {
            return Err(PlatformError::NotFound);
        }
        Ok(format!(
            "macos-start-{}-{}",
            info.pbi_start_tvsec, info.pbi_start_tvusec
        ))
    }
    #[cfg(windows)]
    {
        crate::windows::process_start_marker(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = pid;
        Err(PlatformError::UnsupportedRoot)
    }
}

#[cfg(test)]
mod tests {
    use super::compare_start_marker;
    use crate::PlatformError;

    #[cfg(target_os = "linux")]
    #[test]
    fn process_disappearance_during_registration_establishes_exit() {
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let identity = super::ProcessIdentity {
            pid: child.id(),
            start_marker: super::process_start_marker(child.id()).unwrap(),
        };
        child.wait().unwrap();
        assert!(matches!(
            super::open_linux_process(&identity),
            Err(PlatformError::NotFound)
        ));
    }

    #[test]
    fn failed_process_queries_do_not_establish_exit() {
        assert_eq!(
            compare_start_marker(Err(PlatformError::Io), "marker"),
            Err(PlatformError::Io)
        );
        assert_eq!(
            compare_start_marker(Err(PlatformError::NotFound), "marker"),
            Ok(false)
        );
        assert_eq!(
            compare_start_marker(Ok("different".to_owned()), "marker"),
            Ok(false)
        );
    }
}
