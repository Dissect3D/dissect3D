//! Unix interactive `Esc` reader: foreground TTY check, noncanonical no-echo
//! mode (keeping `ISIG` so Ctrl+C still raises `SIGINT`), and a `poll(2)`
//! reader thread woken through a private pipe.
//!
//! `O_NONBLOCK` is never set on `STDIN_FILENO` because that flag lives on the
//! open file description shared with the parent shell.

use super::{EscUnavailableReason, TerminalKey, is_background_pgid};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const ESC: u8 = 0x1B;
const DISAMBIGUATE_MS: i32 = 50;
/// Upper bound on a CSI sequence, including the leading `ESC [`.
const MAX_CSI_BYTES: usize = 64;

pub(super) struct UnixEscGuard {
    original: libc::termios,
    wake_write: Option<File>,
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
    let (foreground, own) = unsafe { (libc::tcgetpgrp(stdin), libc::getpgrp()) };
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
    let (wake_read, wake_write) = pipe_cloexec().map_err(|_| EscUnavailableReason::SetupFailed)?;

    let mut raw = original;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    // SAFETY: `raw` is a valid `termios` derived from the current settings;
    // on failure the terminal is unchanged and the pipe fds close on drop.
    if unsafe { libc::tcsetattr(stdin, libc::TCSANOW, &raw) } != 0 {
        return Err(EscUnavailableReason::SetupFailed);
    }

    let spawned = std::thread::Builder::new()
        .name("dissect3d-esc-reader".into())
        .spawn(move || {
            run_escape_reader(stdin, wake_read.as_raw_fd(), DISAMBIGUATE_MS, on_event);
            drop(wake_read);
        });
    match spawned {
        Ok(reader) => Ok(UnixEscGuard {
            original,
            wake_write: Some(File::from(wake_write)),
            reader: Some(reader),
        }),
        Err(_) => {
            restore(&original);
            Err(EscUnavailableReason::SetupFailed)
        }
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
    // SAFETY: `original` was produced by `tcgetattr` on this descriptor.
    let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original) };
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

enum Next {
    Byte(u8),
    Timeout,
    Stop,
}

/// Reads `input_fd` until EOF/hangup or a wakeup on `wake_read_fd`, emitting
/// [`TerminalKey::Esc`] only for a bare `0x1B` not followed within
/// `disambiguate_ms` by more bytes. CSI (`ESC [`, capped at 64 bytes) and SS3
/// (`ESC O x`) sequences and other `ESC x` pairs are discarded; a fresh `ESC`
/// inside a sequence restarts disambiguation.
pub(super) fn run_escape_reader<F>(
    input_fd: RawFd,
    wake_read_fd: RawFd,
    disambiguate_ms: i32,
    mut on_event: F,
) where
    F: FnMut(TerminalKey),
{
    loop {
        match next_byte(input_fd, wake_read_fd, -1) {
            Next::Byte(ESC) => {}
            Next::Byte(_) | Next::Timeout => continue,
            Next::Stop => return,
        }
        // An `ESC` was read: classify what follows.
        'sequence: loop {
            match next_byte(input_fd, wake_read_fd, disambiguate_ms) {
                Next::Timeout => {
                    on_event(TerminalKey::Esc);
                    break 'sequence;
                }
                Next::Stop => return,
                Next::Byte(ESC) => continue 'sequence,
                Next::Byte(b'[') => {
                    let mut length = 2;
                    loop {
                        match next_byte(input_fd, wake_read_fd, disambiguate_ms) {
                            Next::Stop => return,
                            Next::Timeout => break 'sequence,
                            Next::Byte(ESC) => continue 'sequence,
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
                Next::Byte(b'O') => match next_byte(input_fd, wake_read_fd, disambiguate_ms) {
                    Next::Stop => return,
                    Next::Byte(ESC) => continue 'sequence,
                    Next::Byte(_) | Next::Timeout => break 'sequence,
                },
                Next::Byte(_) => break 'sequence,
            }
        }
    }
}

/// Waits for one byte, a wakeup, hangup, or `timeout_ms` (`-1` = no timeout).
fn next_byte(input_fd: RawFd, wake_read_fd: RawFd, timeout_ms: i32) -> Next {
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
            // SAFETY: `byte` is a valid one-byte buffer; `input_fd` is open
            // for the reader's lifetime.
            let read = unsafe { libc::read(input_fd, (&raw mut byte).cast(), 1) };
            match read {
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
