//! Unix interactive `Esc` reader: foreground TTY check, noncanonical no-echo
//! mode (keeping `ISIG` so Ctrl+C still raises `SIGINT`), and a `poll(2)`
//! reader thread woken through a private pipe.
//!
//! The wake pipe carries both controls: one byte requests arming and closing
//! the write end (`POLLHUP`) stops the reader. The guard writes the byte while
//! holding the arming slot, and the reader closes the slot before dropping its
//! read end, so the write can never meet a closed pipe.
//!
//! `O_NONBLOCK` is never set on `STDIN_FILENO` because that flag lives on the
//! open file description shared with the parent shell. The reader reopens
//! the same terminal with its own nonblocking description.

use super::{
    ARM_RETIRE_DEADLINE, ArmCallback, ArmSlot, Control, EscUnavailableReason, ReaderWitness,
    SequenceTracker, TerminalKey, is_background_pgid,
};
use std::ffi::{CStr, OsStr};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const ESC: u8 = 0x1B;
const DISAMBIGUATE_MS: i32 = 50;
/// Upper bound on a CSI sequence, including the leading `ESC [`.
const MAX_CSI_BYTES: usize = SequenceTracker::MAX_CSI_BYTES;
/// Most bytes one arming may retire before it gives up.
const ARM_RETIRE_LIMIT: usize = 65_536;
const READ_CHUNK: usize = 256;

pub(super) struct UnixEscGuard {
    original: libc::termios,
    wake_write: Option<File>,
    arm: Arc<ArmSlot>,
    reader: Option<JoinHandle<()>>,
}

pub(super) fn activate<F>(on_event: F) -> Result<UnixEscGuard, EscUnavailableReason>
where
    F: FnMut(TerminalKey) + Send + 'static,
{
    let stdin = libc::STDIN_FILENO;
    // SAFETY: `isatty` only inspects the descriptor number; an invalid or
    // closed descriptor returns 0.
    if unsafe { libc::isatty(stdin) } != 1 {
        return Err(EscUnavailableReason::NotInteractiveTerminal);
    }
    // SAFETY: `tcgetpgrp` and `getpgrp` only query process-group state and
    // never modify the terminal, so they cannot raise `SIGTTOU`.
    let foreground = unsafe { libc::tcgetpgrp(stdin) };
    let noncontrolling_tty =
        foreground < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY);
    // SAFETY: getpgrp only queries this process's group.
    let own = unsafe { libc::getpgrp() };
    if is_background_pgid(foreground, own) {
        return Err(EscUnavailableReason::BackgroundProcessGroup);
    }
    // SAFETY: `termios` is a plain C struct for which all-zero bytes is a
    // valid (if meaningless) value; `tcgetattr` overwrites it on success.
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `original` is a valid, exclusively borrowed `termios`.
    if unsafe { libc::tcgetattr(stdin, &mut original) } != 0 {
        return Err(EscUnavailableReason::NotInteractiveTerminal);
    }
    // SAFETY: the real standard input remains open for the life of the guard.
    let input = open_reader(unsafe { BorrowedFd::borrow_raw(stdin) })
        .map_err(|_| EscUnavailableReason::SetupFailed)?;
    let (wake_read, wake_write) = pipe_cloexec().map_err(|_| EscUnavailableReason::SetupFailed)?;

    let mut raw = original;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    let terminal_change = SignalMask::block(libc::SIGTTOU)?;
    // SAFETY: `raw` is a valid `termios` derived from the current settings;
    // on failure the terminal is unchanged and the pipe fds close on drop.
    if unsafe { libc::tcsetattr(stdin, libc::TCSANOW, &raw) } != 0 {
        return Err(EscUnavailableReason::SetupFailed);
    }
    drop(terminal_change);

    let arm = Arc::new(ArmSlot::default());
    let reader_arm = Arc::clone(&arm);
    let spawned = std::thread::Builder::new()
        .name("dissect3d-esc-reader".into())
        .spawn(move || {
            // A foreground handoff can race a read even after a successful
            // ownership check. A blocked SIGTTIN makes that read fail with EIO.
            if let Ok(_mask) = SignalMask::block(libc::SIGTTIN) {
                run_reader(
                    ReaderInput {
                        poll_fd: stdin,
                        read_fd: input.as_raw_fd(),
                    },
                    wake_read.as_raw_fd(),
                    &reader_arm,
                    || foreground_at_arm(stdin, noncontrolling_tty),
                    on_event,
                );
            }
            reader_arm.close();
            drop(wake_read);
        });
    match spawned {
        Ok(reader) => Ok(UnixEscGuard {
            original,
            wake_write: Some(File::from(wake_write)),
            arm,
            reader: Some(reader),
        }),
        Err(_) => {
            restore(&original);
            Err(EscUnavailableReason::SetupFailed)
        }
    }
}

/// Open the same terminal independently so a Ctrl+C flush or another native
/// input transition between poll and read cannot block the reader.
fn open_reader(stdin: BorrowedFd<'_>) -> std::io::Result<File> {
    let mut path = [0u8; 1024];
    // SAFETY: stdin is a borrowed live descriptor and path can hold path.len()
    // bytes. ttyname_r NUL-terminates the name on success.
    let error = unsafe { libc::ttyname_r(stdin.as_raw_fd(), path.as_mut_ptr().cast(), path.len()) };
    if error != 0 {
        return Err(std::io::Error::from_raw_os_error(error));
    }
    let path = CStr::from_bytes_until_nul(&path).map_err(std::io::Error::other)?;
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(OsStr::from_bytes(path.to_bytes()))?;
    let original = File::from(stdin.try_clone_to_owned()?).metadata()?;
    let opened = input.metadata()?;
    if (original.dev(), original.ino(), original.rdev())
        != (opened.dev(), opened.ino(), opened.rdev())
    {
        return Err(std::io::Error::other(
            "terminal device changed while opening reader",
        ));
    }
    Ok(input)
}

impl UnixEscGuard {
    pub(super) fn request_arm(&self, on_armed: ArmCallback) -> Result<(), EscUnavailableReason> {
        let wake = self
            .wake_write
            .as_ref()
            .ok_or(EscUnavailableReason::SetupFailed)?;
        self.arm.request(on_armed, || {
            let mut wake = wake;
            wake.write_all(&[1]).is_ok()
        })
    }
}

impl Drop for UnixEscGuard {
    fn drop(&mut self) {
        // Order matters: wake and join the reader before restoring the saved
        // mode so no read is pending against the restored terminal.
        // Closing the write end wakes the reader with `POLLHUP` on the wake
        // pipe; no byte is written, so an already-exited reader (which closed
        // the read end) can never cause `EPIPE`/`SIGPIPE` here.
        drop(self.wake_write.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        restore(&self.original);
    }
}

/// Best-effort restoration. `EBADF`/`ENOTTY`/`EIO` after the terminal closed
/// are ignored because there is nothing left to restore.
fn restore(original: &libc::termios) {
    let Ok(_mask) = SignalMask::block(libc::SIGTTOU) else {
        return;
    };
    // SAFETY: `original` was produced by `tcgetattr` on this descriptor.
    let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original) };
}

/// Changes only the calling thread's mask and restores it on scope exit.
struct SignalMask(libc::sigset_t);

impl SignalMask {
    fn block(signal: libc::c_int) -> Result<Self, EscUnavailableReason> {
        let mut blocked = std::mem::MaybeUninit::uninit();
        let mut previous = std::mem::MaybeUninit::uninit();
        // SAFETY: sigemptyset initializes the set before sigaddset.
        // pthread_sigmask initializes the previous mask on success.
        unsafe {
            if libc::sigemptyset(blocked.as_mut_ptr()) != 0
                || libc::sigaddset(blocked.as_mut_ptr(), signal) != 0
                || libc::pthread_sigmask(libc::SIG_BLOCK, blocked.as_ptr(), previous.as_mut_ptr())
                    != 0
            {
                return Err(EscUnavailableReason::SetupFailed);
            }
            Ok(Self(previous.assume_init()))
        }
    }
}

impl Drop for SignalMask {
    fn drop(&mut self) {
        // SAFETY: the saved mask was initialized by pthread_sigmask on this thread.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

/// Creates a pipe whose descriptors are close-on-exec, so worker or engine
/// processes launched later never inherit the wake channel.
pub(super) fn pipe_cloexec() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as RawFd; 2];
    // SAFETY: `fds` is a writable array of two descriptors as `pipe` requires.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `pipe` succeeded, so both descriptors are open and owned solely
    // by this function; `OwnedFd` closes them on every return path.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for fd in [read.as_raw_fd(), write.as_raw_fd()] {
        // SAFETY: `fd` is an open descriptor owned above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

/// The reader: disarmed (discarding input unclassified) until an arming
/// request retires pending input, then the bare-`Esc` classifier.
pub(super) fn run_reader<F>(
    input: ReaderInput,
    wake_read_fd: RawFd,
    arm: &ArmSlot,
    foreground: impl Fn() -> Result<(), EscUnavailableReason>,
    mut on_event: F,
) where
    F: FnMut(TerminalKey),
{
    let mut witness = ReaderWitness::from_env();
    let mut tracker = SequenceTracker::default();
    loop {
        let control = match witness.hold_dequeue(|wait| wait_control(wake_read_fd, wait)) {
            Control::Idle => discard_input(input, wake_read_fd, &mut tracker),
            control => control,
        };
        match control {
            Control::Idle => {}
            Control::Stop => return,
            Control::Arm => {
                match arm_reader(input, wake_read_fd, arm, &mut witness, tracker, &foreground) {
                    Control::Idle => {}
                    Control::Stop => return,
                    Control::Arm => break,
                }
            }
        }
    }
    if witness.hold_dequeue(|wait| wait_control(wake_read_fd, wait)) == Control::Stop {
        return;
    }
    run_escape_reader(input, wake_read_fd, DISAMBIGUATE_MS, |key| {
        witness.delivered();
        on_event(key);
    });
}

/// Service one arming request: `Arm` when armed, `Idle` when arming failed
/// (input stays discarded) and `Stop` when the reader must exit.
fn arm_reader(
    input: ReaderInput,
    wake_read_fd: RawFd,
    arm: &ArmSlot,
    witness: &mut ReaderWitness,
    tracker: SequenceTracker,
    foreground: impl Fn() -> Result<(), EscUnavailableReason>,
) -> Control {
    let Some(on_armed) = arm.take() else {
        return Control::Idle;
    };
    if !witness.hold_arming(|wait| wait_control(wake_read_fd, wait)) {
        witness.armed(None);
        on_armed(Err(EscUnavailableReason::SetupFailed));
        return Control::Stop;
    }
    let retired = foreground()
        .map_err(Retire::Unavailable)
        .and_then(|()| retire_pending(input, wake_read_fd, tracker))
        .and_then(|discarded| {
            foreground()
                .map(|()| discarded)
                .map_err(Retire::Unavailable)
        });
    match retired {
        Ok(discarded) => {
            let boundary = Instant::now();
            witness.armed(Some(discarded));
            on_armed(Ok(boundary));
            Control::Arm
        }
        Err(Retire::Stop) => {
            witness.armed(None);
            on_armed(Err(EscUnavailableReason::SetupFailed));
            Control::Stop
        }
        Err(Retire::Unavailable(reason)) => {
            witness.armed(None);
            on_armed(Err(reason));
            Control::Idle
        }
    }
}

enum Retire {
    Stop,
    Unavailable(EscUnavailableReason),
}

/// Read and discard every byte already pending on the terminal, then any
/// tail of a partial escape sequence (each continuation waits at most the
/// disambiguation window), under [`ARM_RETIRE_DEADLINE`] and
/// [`ARM_RETIRE_LIMIT`]. Returns the number of retired `ESC` bytes.
fn retire_pending(
    input: ReaderInput,
    wake_read_fd: RawFd,
    mut tracker: SequenceTracker,
) -> Result<usize, Retire> {
    let deadline = Instant::now() + ARM_RETIRE_DEADLINE;
    let (mut total, mut escapes) = (0usize, 0usize);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Retire::Unavailable(EscUnavailableReason::SetupFailed));
        }
        let timeout = if tracker.is_partial() {
            remaining.min(Duration::from_millis(DISAMBIGUATE_MS.unsigned_abs().into()))
        } else {
            Duration::ZERO
        };
        match poll_pair(input.poll_fd, wake_read_fd, millis(timeout)) {
            Ready::Timeout if tracker.is_partial() => tracker = SequenceTracker::Ground,
            Ready::Timeout => break,
            Ready::Interrupted => {}
            Ready::Wake => match read_wake(wake_read_fd) {
                Control::Stop => return Err(Retire::Stop),
                Control::Arm | Control::Idle => {}
            },
            Ready::Input => {
                let mut buffer = [0u8; READ_CHUNK];
                match read_some(input.read_fd, &mut buffer) {
                    ReadSome::Bytes(count) => {
                        for &byte in &buffer[..count] {
                            tracker.feed(byte);
                            escapes += usize::from(byte == ESC);
                        }
                        total += count;
                        if total > ARM_RETIRE_LIMIT {
                            return Err(Retire::Unavailable(EscUnavailableReason::SetupFailed));
                        }
                    }
                    ReadSome::Again => {}
                    ReadSome::Closed => {
                        return Err(Retire::Unavailable(EscUnavailableReason::SetupFailed));
                    }
                }
            }
            Ready::Closed => return Err(Retire::Unavailable(EscUnavailableReason::SetupFailed)),
        }
    }
    Ok(escapes)
}

fn foreground_at_arm(
    input_fd: RawFd,
    noncontrolling_tty: bool,
) -> Result<(), EscUnavailableReason> {
    // SAFETY: `tcgetpgrp` and `getpgrp` only query process-group state.
    let foreground = unsafe { libc::tcgetpgrp(input_fd) };
    if foreground < 0 {
        // A TTY opened without acquiring it as the controlling terminal can
        // stay interactive. Losing a previously known group is a failure.
        if noncontrolling_tty
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY)
        {
            return Ok(());
        }
        return Err(EscUnavailableReason::SetupFailed);
    }
    // SAFETY: getpgrp only queries this process's group.
    let own = unsafe { libc::getpgrp() };
    if is_background_pgid(foreground, own) {
        return Err(EscUnavailableReason::BackgroundProcessGroup);
    }
    Ok(())
}

/// Discard disarmed input while retaining the state of a partial sequence.
fn discard_input(
    input: ReaderInput,
    wake_read_fd: RawFd,
    tracker: &mut SequenceTracker,
) -> Control {
    loop {
        let timeout = if tracker.is_partial() {
            DISAMBIGUATE_MS
        } else {
            -1
        };
        match poll_pair(input.poll_fd, wake_read_fd, timeout) {
            Ready::Timeout => *tracker = SequenceTracker::Ground,
            Ready::Interrupted => {}
            Ready::Wake => return read_wake(wake_read_fd),
            Ready::Input => {
                let mut buffer = [0u8; READ_CHUNK];
                return match read_some(input.read_fd, &mut buffer) {
                    ReadSome::Bytes(count) => {
                        for &byte in &buffer[..count] {
                            tracker.feed(byte);
                        }
                        Control::Idle
                    }
                    ReadSome::Again => Control::Idle,
                    ReadSome::Closed => Control::Stop,
                };
            }
            Ready::Closed => return Control::Stop,
        }
    }
}

/// Wait up to `wait` on the wake pipe alone.
fn wait_control(wake_read_fd: RawFd, wait: Duration) -> Control {
    let mut fds = [libc::pollfd {
        fd: wake_read_fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    // SAFETY: `fds` is one initialised `pollfd` that outlives the call.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, millis(wait)) };
    match ready {
        0 => Control::Idle,
        ready if ready > 0 => read_wake(wake_read_fd),
        _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
            Control::Idle
        }
        _ => Control::Stop,
    }
}

/// One arming byte is a request; end of file (the guard closed its end) or
/// an error is a stop.
fn read_wake(wake_read_fd: RawFd) -> Control {
    let mut byte = 0u8;
    // SAFETY: `byte` is a valid one-byte buffer; the pipe stays open for the
    // reader's lifetime and is readable or hung up after `poll`.
    match unsafe { libc::read(wake_read_fd, (&raw mut byte).cast(), 1) } {
        1 => Control::Arm,
        _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
            Control::Idle
        }
        _ => Control::Stop,
    }
}

enum Ready {
    Input,
    Wake,
    Timeout,
    Interrupted,
    Closed,
}

/// Poll the terminal and the wake pipe; the wake pipe takes priority.
fn poll_pair(input_fd: RawFd, wake_read_fd: RawFd, timeout_ms: i32) -> Ready {
    let mut fds = [
        libc::pollfd {
            fd: input_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_read_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `fds` is a valid array of two initialised `pollfd`s that
    // outlives the call; `poll` only writes `revents`.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    if ready < 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            Ready::Interrupted
        } else {
            Ready::Closed
        };
    }
    if ready == 0 {
        Ready::Timeout
    } else if fds[1].revents != 0 {
        Ready::Wake
    } else if fds[0].revents & libc::POLLIN != 0 {
        Ready::Input
    } else {
        Ready::Closed
    }
}

enum ReadSome {
    Bytes(usize),
    Again,
    Closed,
}

/// One read from the private nonblocking descriptor after poll. The queue
/// can become empty before this read, including when the TTY processes Ctrl+C.
fn read_some(input_fd: RawFd, buffer: &mut [u8]) -> ReadSome {
    // SAFETY: `buffer` is valid for `buffer.len()` writable bytes and
    // `input_fd` is open for the reader's lifetime.
    let read = unsafe { libc::read(input_fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    match usize::try_from(read) {
        Ok(0) => ReadSome::Closed,
        Ok(count) => ReadSome::Bytes(count),
        Err(_) => match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock => ReadSome::Again,
            _ => ReadSome::Closed,
        },
    }
}

fn millis(wait: Duration) -> i32 {
    i32::try_from(wait.as_millis()).unwrap_or(i32::MAX)
}

enum Next {
    Escape(Instant),
    Byte(u8),
    Timeout,
    Stop,
}

/// Both descriptors address the same terminal. Poll stdin for readiness,
/// then consume bytes through the private nonblocking descriptor.
#[derive(Clone, Copy)]
pub(super) struct ReaderInput {
    pub(super) poll_fd: RawFd,
    pub(super) read_fd: RawFd,
}

/// Reads `input_fd` until EOF/hangup or a wakeup on `wake_read_fd`, emitting
/// [`TerminalKey::Esc`] only for a bare `0x1B` not followed within
/// `disambiguate_ms` by more bytes. CSI (`ESC [`, capped at 64 bytes) and SS3
/// (`ESC O x`) sequences and other `ESC x` pairs are discarded; a fresh `ESC`
/// inside a sequence restarts disambiguation.
pub(super) fn run_escape_reader<F>(
    input: ReaderInput,
    wake_read_fd: RawFd,
    disambiguate_ms: i32,
    mut on_event: F,
) where
    F: FnMut(TerminalKey),
{
    loop {
        let mut observed_at = match next_byte(input, wake_read_fd, -1) {
            Next::Escape(observed_at) => observed_at,
            Next::Byte(_) | Next::Timeout => continue,
            Next::Stop => return,
        };
        // An `ESC` was read: classify what follows.
        'sequence: loop {
            match next_byte(input, wake_read_fd, disambiguate_ms) {
                Next::Timeout => {
                    on_event(TerminalKey::Esc { observed_at });
                    break 'sequence;
                }
                Next::Stop => return,
                Next::Escape(next) => observed_at = next,
                Next::Byte(b'[') => {
                    let mut length = 2;
                    loop {
                        match next_byte(input, wake_read_fd, disambiguate_ms) {
                            Next::Stop => return,
                            Next::Timeout => break 'sequence,
                            Next::Escape(next) => {
                                observed_at = next;
                                continue 'sequence;
                            }
                            Next::Byte(0x40..=0x7E) => break 'sequence,
                            Next::Byte(_) => {
                                length += 1;
                                if length >= MAX_CSI_BYTES {
                                    break 'sequence;
                                }
                            }
                        }
                    }
                }
                Next::Byte(b'O') => match next_byte(input, wake_read_fd, disambiguate_ms) {
                    Next::Stop => return,
                    Next::Escape(next) => observed_at = next,
                    Next::Byte(_) | Next::Timeout => break 'sequence,
                },
                Next::Byte(_) => break 'sequence,
            }
        }
    }
}

/// Waits for one byte, a wakeup, hangup, or `timeout_ms` (`-1` = no timeout).
fn next_byte(input: ReaderInput, wake_read_fd: RawFd, timeout_ms: i32) -> Next {
    let deadline = u64::try_from(timeout_ms)
        .ok()
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    loop {
        let remaining = match deadline {
            None => -1,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                i32::try_from(left.as_millis()).unwrap_or(i32::MAX)
            }
        };
        let mut fds = [
            libc::pollfd {
                fd: input.poll_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid array of two initialised `pollfd`s that
        // outlives the call; `poll` only writes `revents`.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, remaining) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Next::Stop;
        }
        if ready == 0 {
            return Next::Timeout;
        }
        if fds[1].revents != 0 {
            return Next::Stop;
        }
        let events = fds[0].revents;
        if events & libc::POLLIN != 0 {
            let mut byte = 0u8;
            // SAFETY: `byte` is a valid one-byte buffer; the reader fd is open
            // for the reader's lifetime.
            let read = unsafe { libc::read(input.read_fd, (&raw mut byte).cast(), 1) };
            match read {
                1 if byte == ESC => return Next::Escape(Instant::now()),
                1 => return Next::Byte(byte),
                0 => return Next::Stop,
                _ => {
                    let kind = std::io::Error::last_os_error().kind();
                    if matches!(
                        kind,
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    return Next::Stop;
                }
            }
        }
        if events & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return Next::Stop;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_terminal_read_returns_without_changing_the_original_descriptor() {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: the two out-pointers are exclusive and the other three
        // optional outputs and initial settings are null.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0);
        // SAFETY: successful openpty returned two newly owned descriptors.
        let (_master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        assert_eq!(foreground_at_arm(slave.as_raw_fd(), true), Ok(()));
        assert_eq!(
            foreground_at_arm(slave.as_raw_fd(), false),
            Err(EscUnavailableReason::SetupFailed)
        );
        use std::os::fd::AsFd;
        // SAFETY: both fcntl calls below query live descriptors without mutation.
        let original = unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_GETFL) };
        let reader = open_reader(slave.as_fd()).unwrap();
        let after = unsafe { libc::fcntl(slave.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(after, original);
        // O_NONBLOCK must be checked before trying an empty native read.
        // SAFETY: the reader owns this live descriptor.
        let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_NONBLOCK != 0);
        assert!(matches!(
            read_some(reader.as_raw_fd(), &mut [0]),
            ReadSome::Again
        ));
    }
}
