//! S-17 driver terminal on Unix: a dedicated PTY whose slave becomes the
//! witness CLI's controlling terminal and foreground process group in a new
//! session. `Esc` is one `0x1b` byte written to the master; the witness is a
//! nondestructive `FIONREAD` on a slave descriptor kept by the driver.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Standard streams are already replaced in every child the driver starts.
pub fn isolate_control_streams() {}

/// The driver's PTY pair.
pub struct Terminal {
    master: File,
    slave: OwnedFd,
}

/// What the nondestructive witness saw in the slave's input queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Bytes readable at the slave.
    pub count: usize,
    /// Exactly the one byte the driver wrote, `0x1b`.
    pub bare_escape: bool,
}

impl Terminal {
    /// Open a new PTY pair; neither end is this process's controlling terminal.
    pub fn open() -> io::Result<Self> {
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: `posix_openpt` returns a new descriptor or -1.
        let master = unsafe { libc::posix_openpt(flags) };
        if master < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `master` is a new descriptor owned only here.
        let master = unsafe { File::from_raw_fd(master) };
        let fd = master.as_raw_fd();
        // SAFETY: `fd` is an open PTY master.
        if unsafe { libc::grantpt(fd) } != 0 || unsafe { libc::unlockpt(fd) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ptsname` returns a static buffer; it is copied at once and
        // the driver is single-threaded while opening.
        let name = unsafe { libc::ptsname(fd) };
        if name.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `name` is a NUL-terminated path from `ptsname`.
        let path = unsafe { std::ffi::CStr::from_ptr(name) }.to_owned();
        // SAFETY: `path` is NUL-terminated.
        let slave = unsafe { libc::open(path.as_ptr(), flags) };
        if slave < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `slave` is a new descriptor owned only here.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        Ok(Self { master, slave })
    }

    /// Give `command` the slave as standard input and controlling terminal
    /// in a new session, so it is the terminal's foreground process group.
    pub fn attach_child(&self, command: &mut Command) -> io::Result<()> {
        command.stdin(File::from(self.slave.try_clone()?));
        // SAFETY: the hook runs between fork and exec and calls only
        // async-signal-safe functions on the inherited descriptors.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }

    /// The slave's terminal mode, for before/after comparison.
    pub fn mode(&self) -> io::Result<String> {
        // SAFETY: all-zero is a valid `termios`; `tcgetattr` overwrites it.
        let mut mode: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `mode` is a valid out pointer and the slave is a TTY.
        if unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &mut mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let cc: Vec<String> = mode.c_cc.iter().map(|value| value.to_string()).collect();
        Ok(format!(
            "iflag={:x} oflag={:x} cflag={:x} lflag={:x} cc={}",
            mode.c_iflag,
            mode.c_oflag,
            mode.c_cflag,
            mode.c_lflag,
            cc.join(",")
        ))
    }

    /// Write one `Esc` byte to the master.
    pub fn inject_escape(&mut self) -> io::Result<()> {
        self.master.write_all(&[0x1B])?;
        self.master.flush()
    }

    /// Count bytes readable at the slave without consuming them.
    pub fn pending(&self) -> io::Result<Pending> {
        let mut count: libc::c_int = 0;
        // SAFETY: `count` is a valid out pointer for `FIONREAD`.
        if unsafe { libc::ioctl(self.slave.as_raw_fd(), libc::FIONREAD as _, &mut count) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let count = usize::try_from(count).unwrap_or(0);
        Ok(Pending {
            count,
            bare_escape: count == 1,
        })
    }
}
