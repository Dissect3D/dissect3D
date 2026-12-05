//! Unix probe launch: a dedicated process group (`setpgid(0, 0)`, via
//! `POSIX_SPAWN_SETPGROUP` on macOS) plus, on Linux, `PR_SET_PDEATHSIG(SIGKILL)`.
//!
//! The direct child is spawned and reaped with plain `waitpid`, never a
//! process-wide SIGCHLD reaper, so `child_exit_reaping_unclaimed` holds. Its
//! exit is first observed without reaping (`WNOWAIT`): the unreaped leader
//! pins the group ID, so `kill(-pgid, SIGKILL)` can only reach this probe's
//! own group, never a reused ID.
use super::{CLEANUP_GRACE, Capture, ProbeCommand, ProbeError, ProbeExitStatus, ProbeOutput};
use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The probe's direct child, leader of its own process group. Dropping an
/// unreaped tree kills the group and reaps the leader.
struct Tree {
    child: Child,
    group: libc::pid_t,
    reaped: bool,
}

impl Tree {
    /// Whether the leader has exited, leaving it unreaped.
    fn exited(&self) -> Result<bool, ProbeError> {
        // SAFETY: an all-zero siginfo_t is a valid out-buffer, and a zero
        // `si_pid` distinguishes "no state change" under WNOHANG.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `group` is this process's own unreaped child; WNOWAIT leaves
        // it waitable and `info` is a valid out-pointer.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                self.group as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if waited != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(ProbeError::IoFailed(error));
        }
        // SAFETY: waitid filled `info` for a child state change or left it zeroed.
        Ok(unsafe { info.si_pid() } != 0)
    }

    /// SIGKILL to the whole group while the leader is still unreaped.
    fn kill_group(&self) -> Result<(), ProbeError> {
        // SAFETY: a negative pid addresses the process group whose ID the
        // unreaped leader still pins; no pointers are involved.
        if unsafe { libc::kill(-self.group, libc::SIGKILL) } == 0 {
            return Ok(());
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Ok(()),
            // Darwin reports EPERM, not ESRCH, when no member can take a
            // signal: every member is a zombie or already exiting (as in
            // `worker/guardian_macos.rs`). Accepted only once the leader's own
            // exit is observed; `group_gone` after the reap still decides
            // cleanup, so a member that cannot be confirmed gone leaves it
            // unconfirmed.
            #[cfg(target_os = "macos")]
            Some(libc::EPERM) if self.exited()? => Ok(()),
            _ => Err(ProbeError::ContainmentFailed(
                "probe group could not be signaled",
            )),
        }
    }

    fn reap(&mut self) -> Result<ExitStatus, ProbeError> {
        let status = self.child.wait().map_err(ProbeError::IoFailed)?;
        self.reaped = true;
        Ok(status)
    }

    /// Whether no process remains in the group, within `deadline`. Killed
    /// members are reaped by their new parent; a member that cannot be
    /// confirmed gone leaves cleanup unconfirmed.
    fn group_gone(&self, deadline: Instant) -> bool {
        loop {
            // SAFETY: signal 0 only checks for existence of group members.
            if unsafe { libc::kill(-self.group, 0) } != 0
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(
                Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.kill_group();
            let _ = self.child.wait();
        }
    }
}

pub(super) fn run(
    command: &ProbeCommand,
    deadline: Instant,
    canceled: Option<&AtomicBool>,
) -> Result<ProbeOutput, ProbeError> {
    let mut launch = Command::new(&command.executable);
    launch
        .args(&command.args)
        .env_clear()
        .envs(command.env.iter().map(|(key, value)| (key, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: the closure runs between fork and exec and calls only the
        // async-signal-safe prctl, getppid and errno reads on captured integers.
        unsafe {
            launch.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // The parent may have exited before the death signal was armed.
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    let child = launch.spawn().map_err(ProbeError::SpawnFailed)?;
    // Process IDs are positive and below pid_t::MAX on every Unix.
    let group = child.id() as libc::pid_t;
    let mut tree = Tree {
        child,
        group,
        reaped: false,
    };
    let missing = || ProbeError::ContainmentFailed("probe output pipe is missing");
    let stdout = tree.child.stdout.take().ok_or_else(missing)?;
    let stderr = tree.child.stderr.take().ok_or_else(missing)?;
    let capture = Capture::start(
        stdout,
        command.max_stdout_bytes,
        stderr,
        command.max_stderr_bytes,
    )?;

    let exited = loop {
        if canceled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            break false;
        }
        if tree.exited()? {
            break true;
        }
        let now = Instant::now();
        if now >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(5).min(deadline - now));
    };
    tree.kill_group()?;
    let status = tree.reap()?;
    let cleanup_confirmed = tree.group_gone(Instant::now() + CLEANUP_GRACE);
    let ((stdout, stdout_truncated), (stderr, stderr_truncated)) = capture.finish(Instant::now())?;
    let status = match (exited, status.code(), status.signal()) {
        (false, _, _) => ProbeExitStatus::TimedOut,
        (true, Some(code), _) => ProbeExitStatus::Exited(code),
        (true, None, Some(signal)) => ProbeExitStatus::Signaled(signal),
        (true, None, None) => {
            return Err(ProbeError::ContainmentFailed(
                "probe exit status is unknown",
            ));
        }
    };
    Ok(ProbeOutput {
        status,
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
        cleanup_confirmed,
    })
}
