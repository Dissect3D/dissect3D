//! Conservative Darwin guardian. Any observed fork prevents a closure witness.
//!
//! When the launch hands it a verdict directory, the guardian durably records
//! its verdict for the observed worker and the attempt's session nonce
//! before reporting on stdout and exiting. Restart recovery can then read the
//! record even if the engine missed the report.
use super::spawn_macos;
use dissect3d_platform::{
    GUARDIAN_VERDICT_ENV, GuardianVerdictKind, GuardianVerdictRecord, ProcessIdentity,
    parse_guardian_verdict_env, write_guardian_verdict,
};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

fn report(value: &str) -> bool {
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")
        .and_then(|_| output.flush())
        .is_ok()
}

struct Group {
    pid: i32,
    unreaped: bool,
}
impl Drop for Group {
    fn drop(&mut self) {
        // Before reaping, this owned direct child pins the numeric group identity.
        if self.unreaped {
            // SAFETY: `self.pid` is our unreaped direct child and process-group leader,
            // so `-self.pid` targets only its process group.
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
        }
    }
}

fn event(ident: usize, filter: i16, flags: u32) -> libc::kevent {
    // SAFETY: `kevent` is a plain C struct where all-zero bytes are valid.
    let mut value: libc::kevent = unsafe { std::mem::zeroed() };
    value.ident = ident;
    value.filter = filter;
    value.flags = libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR;
    value.fflags = flags;
    value
}

/// Process events observed for the leader so far.
#[derive(Default)]
struct Observed {
    /// Any fork by the leader: no closure witness can ever be produced.
    forked: bool,
    /// The leader's own exit was reported by the kernel.
    exited: bool,
}

fn drain(queue: &OwnedFd, wait: Option<Duration>, seen: &mut Observed) -> Result<bool, ()> {
    let time = wait.map(|duration| libc::timespec {
        tv_sec: duration.as_secs() as libc::time_t,
        tv_nsec: duration.subsec_nanos() as libc::c_long,
    });
    // SAFETY: `kevent` is a plain C struct where all-zero bytes are valid.
    let mut events: [libc::kevent; 4] = unsafe { std::mem::zeroed() };
    // SAFETY: `queue` is a live kqueue descriptor, `events` is a valid output slice
    // of length 4, and `time` is either null or a valid `timespec` pointer.
    let count = unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            std::ptr::null(),
            0,
            events.as_mut_ptr(),
            events.len() as i32,
            time.as_ref().map_or(std::ptr::null(), |v| v),
        )
    };
    if count < 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            return Ok(false);
        }
        return Err(());
    }
    let mut stop = false;
    for event in &events[..count as usize] {
        if event.flags & libc::EV_ERROR != 0 {
            return Err(());
        }
        if event.filter == libc::EVFILT_PROC && event.fflags & libc::NOTE_FORK != 0 {
            seen.forked = true;
        }
        if event.filter == libc::EVFILT_PROC && event.fflags & libc::NOTE_EXIT != 0 {
            seen.exited = true;
        }
        if event.filter == libc::EVFILT_READ && event.ident == 0 {
            stop = true;
        }
    }
    Ok(stop)
}

/// The verdict directory and the session nonce it binds, held by `main()`.
type Verdict = (std::fs::File, [u8; 16]);

fn run(observed: &mut Option<ProcessIdentity>, verdict: &mut Option<Verdict>) -> Result<bool, ()> {
    // Explicitly clear inherited SIG_IGN and SA_NOCLDWAIT before any child can
    // exit. Spawn flags alone are not our evidence of the guardian invariant.
    // SAFETY: `sigaction` is a plain C struct where all-zero bytes are valid.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = libc::SIG_DFL;
    // SAFETY: `action.sa_mask` is a valid mutable `sigset_t`.
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    // SAFETY: `action` is an initialized default disposition and null writes no old action.
    if unsafe { libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) } != 0 {
        return Err(());
    }
    // Restore the default SIGHUP action. An ignored SIGHUP inherited from
    // the engine's parent would let the kernel's SIGCONT resume a guardian
    // frozen when its engine died, and it could then record CLEAN.
    // SAFETY: `action` is a fully initialized default disposition with an
    // empty mask; sigaction only reads it and writes no old action.
    if unsafe { libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) } != 0 {
        return Err(());
    }
    let mut args = std::env::args_os().skip(1).peekable();
    let split = args
        .next_if(|arg| arg == dissect3d_platform::SPLIT_WORKER_DIAGNOSTICS)
        .is_some();
    let binary = std::path::PathBuf::from(args.next().ok_or(())?);
    if !binary.is_absolute() {
        return Err(());
    }
    // Move inherited channels and inputs clear of every worker target.
    let listed = match std::env::var_os(dissect3d_platform::WORKER_INPUTS_ENV) {
        Some(listed) => listed.into_string().map_err(|_| ())?,
        None => String::new(),
    };
    let names: Vec<&str> = if listed.is_empty() {
        Vec::new()
    } else {
        listed.split(',').collect()
    };
    if names.len() > dissect3d_platform::MAX_WORKER_INPUTS
        || names
            .iter()
            .enumerate()
            .any(|(index, value)| *value != (5 + index).to_string())
    {
        return Err(());
    }
    // The start gate, if any, is the worker descriptor right after the
    // inputs and is forwarded with them.
    let gate = match std::env::var_os(dissect3d_platform::WORKER_GATE_ENV) {
        None => 0,
        Some(value) if value.to_str() == Some(&(5 + names.len()).to_string()) => 1,
        Some(_) => return Err(()),
    };
    let forwarded = names.len() + gate;
    let channel_count = 3 + usize::from(split);
    let first_input = 3 + channel_count as i32;
    let mut channels = Vec::with_capacity(channel_count + forwarded);
    for fd in 3..first_input + forwarded as i32 {
        channels.push(spawn_macos::relocate(fd).map_err(|_| ())?);
        // SAFETY: closes only the inherited original descriptor after relocating a
        // CLOEXEC duplicate into `channels`.
        if unsafe { libc::close(fd) } != 0 {
            return Err(());
        }
    }
    let inputs = channels.split_off(channel_count);
    // The verdict directory, when configured, follows the inputs.
    if let Some(value) = std::env::var_os(GUARDIAN_VERDICT_ENV) {
        let value = value.into_string().map_err(|_| ())?;
        let (fd, nonce) = parse_guardian_verdict_env(&value).ok_or(())?;
        if fd != first_input + forwarded as i32 {
            return Err(());
        }
        // SAFETY: all fields of the Darwin C stat record permit zero.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `stat` is writable for the call. The inherited descriptor
        // is borrowed by number and an invalid number fails.
        if unsafe { libc::fstat(fd, &mut stat) } != 0
            || stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        {
            return Err(());
        }
        let directory = spawn_macos::relocate(fd).map_err(|_| ())?;
        // SAFETY: closes only the inherited original; the relocated CLOEXEC
        // copy above is the one owner from here on.
        if unsafe { libc::close(fd) } != 0 {
            return Err(());
        }
        *verdict = Some((std::fs::File::from(directory), nonce));
    }
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|_| ())?;
    let null = spawn_macos::relocate(null.as_raw_fd()).map_err(|_| ())?;
    let stderr = channels[2].as_raw_fd();
    let stdout = channels.get(3).map_or(stderr, AsRawFd::as_raw_fd);
    let mut mapping = vec![
        (null.as_raw_fd(), 0),
        (stdout, 1),
        (stderr, 2),
        (channels[0].as_raw_fd(), 3),
        (channels[1].as_raw_fd(), 4),
    ];
    mapping.extend(
        inputs
            .iter()
            .enumerate()
            .map(|(index, input)| (input.as_raw_fd(), 5 + index as i32)),
    );
    let pid = spawn_macos::spawn(
        &binary,
        &args.collect::<Vec<_>>(),
        // The worker never sees the guardian's verdict hand-off.
        &std::env::vars_os()
            .filter(|(key, _)| key != GUARDIAN_VERDICT_ENV)
            .collect::<Vec<_>>(),
        &mapping,
        true,
    )
    .map_err(|_| ())?;
    // Only the worker keeps the channel and inputs open; worker exit becomes engine EOF.
    drop((channels, inputs));
    let mut group = Group {
        pid,
        unreaped: true,
    };
    let identity = spawn_macos::observe(pid).map_err(|_| ())?;
    *observed = Some(identity.clone());
    // SAFETY: `kqueue` takes no pointers and returns a new descriptor or -1.
    let raw_queue = unsafe { libc::kqueue() };
    if raw_queue < 0 {
        return Err(());
    }
    // SAFETY: `kqueue` succeeded and transferred a unique open descriptor.
    let queue = unsafe { OwnedFd::from_raw_fd(raw_queue) };
    let changes = [
        event(
            pid as usize,
            libc::EVFILT_PROC,
            libc::NOTE_EXIT | libc::NOTE_FORK,
        ),
        event(0, libc::EVFILT_READ, 0),
    ];
    // Observation precedes all user instructions. NOTE_TRACK is unsupported by
    // Darwin: no descendant-success claim may be inferred from direct waitpid.
    // SAFETY: `queue` is a live kqueue descriptor and `changes` is a valid slice
    // of initialized `kevent` registrations.
    if unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            changes.as_ptr(),
            changes.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(());
    }
    let mut seen = Observed::default();
    let stopped = drain(&queue, Some(Duration::ZERO), &mut seen)?;
    let mut ready = false;
    if !stopped {
        // The direct child is still unreaped and suspended; its PID cannot have
        // been reused. SIGCONT is sent only after the fork observer is armed.
        // SAFETY: `pid` is our unreaped suspended direct child.
        if unsafe { libc::kill(pid, libc::SIGCONT) } != 0 {
            return Err(());
        }
        ready = report(&format!("READY {} {}", identity.pid, identity.start_marker));
    }
    if ready {
        while !drain(&queue, None, &mut seen)? {}
    }
    // This timeout bounds observation only; it is never cleanup evidence.
    let deadline = Instant::now() + Duration::from_secs(5);
    // SAFETY: `pid` is our unreaped direct child and process-group leader.
    if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => {}
            // Darwin reports EPERM, not ESRCH, when no group member can take a
            // signal: every member is a zombie or already exiting. Without an
            // observed fork the group is exactly the unreaped leader, so EPERM
            // is accepted only once the kernel reports the leader's own exit
            // (it may still be exiting) and a fresh drain still shows no
            // fork; the waitpid below must then reap exactly this pid. Any
            // other EPERM (a live member we may not signal) stays a fault.
            Some(libc::EPERM) => loop {
                drain(&queue, Some(Duration::ZERO), &mut seen)?;
                if seen.forked {
                    return Err(());
                }
                if seen.exited {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(());
                }
                drain(&queue, Some(Duration::from_millis(5)), &mut seen)?;
            },
            _ => return Err(()),
        }
    }
    loop {
        drain(&queue, Some(Duration::ZERO), &mut seen)?;
        let mut status = 0;
        // SAFETY: `&mut status` is a valid out-pointer and `pid` is our direct child.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            group.unreaped = false;
            // Drain coalesced exit/fork observations before considering CLEAN.
            drain(&queue, Some(Duration::ZERO), &mut seen)?;
            return Ok(!seen.forked);
        }
        if result < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            // Ownership loss must also disable Drop's numeric group signal.
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                group.unreaped = false;
            }
            return Err(());
        }
        if Instant::now() >= deadline {
            return Err(());
        }
        // This timeout bounds observation only; it is never cleanup evidence.
        drain(&queue, Some(Duration::from_millis(5)), &mut seen)?;
    }
}

/// Durably record the verdict; `CLEAN` stands only if its record was
/// written. A failed `CLEAN` write leaves a `FAULT` record when possible.
/// A `FAULT` write is best effort: if it fails, no record is left, which
/// restart reads as missing, the same fault, so its error changes nothing.
fn record(
    directory: &std::fs::File,
    session_nonce: [u8; 16],
    worker: ProcessIdentity,
    clean: bool,
) -> bool {
    let verdict = |kind| GuardianVerdictRecord {
        session_nonce,
        worker: worker.clone(),
        kind,
    };
    if !clean {
        let _ = write_guardian_verdict(directory, &verdict(GuardianVerdictKind::Fault));
        return false;
    }
    if write_guardian_verdict(directory, &verdict(GuardianVerdictKind::Clean)).is_ok() {
        return true;
    }
    let _ = write_guardian_verdict(directory, &verdict(GuardianVerdictKind::Fault));
    false
}

pub(super) fn main() {
    let mut observed = None;
    let mut verdict = None;
    let mut clean = run(&mut observed, &mut verdict) == Ok(true);
    // The record comes before the report and before exit. Without an
    // observed worker no well-formed record exists: nothing is written,
    // which restart reads as missing (a fault).
    if let Some((directory, nonce)) = verdict {
        clean = match observed {
            Some(worker) => record(&directory, nonce, worker, clean),
            None => false,
        };
    }
    report(if clean { "CLEAN" } else { "FAULT" });
    if !clean {
        std::process::exit(1);
    }
}
