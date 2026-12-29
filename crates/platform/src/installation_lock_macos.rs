//! POSIX record locking interoperable with the user-domain package hook.

use super::*;
use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::sync::{LazyLock, Mutex};

struct Held {
    _file: File,
    exclusive: bool,
    guards: usize,
}

static HELD: LazyLock<Mutex<HashMap<PathBuf, Held>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) struct Lock {
    root: PathBuf,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let mut held = HELD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = held.get_mut(&self.root) {
            entry.guards -= 1;
            if entry.guards == 0 {
                held.remove(&self.root);
            }
        }
    }
}

pub(super) fn acquire(root: &Path, exclusive: bool) -> Result<Lock, PlatformError> {
    // POSIX record locks are process-wide. Opening a second descriptor and
    // dropping it would release the original lock, so share one open file.
    let mut held = HELD.lock().map_err(|_| PlatformError::Io)?;
    if let Some(entry) = held.get_mut(root) {
        if exclusive || entry.exclusive {
            return Err(PlatformError::Busy);
        }
        entry.guards = entry.guards.checked_add(1).ok_or(PlatformError::Busy)?;
    } else {
        let file = super::open_unix_lock(root)?;
        let lock = libc::flock {
            l_start: 0,
            l_len: 0,
            l_pid: 0,
            l_type: if exclusive {
                libc::F_WRLCK
            } else {
                libc::F_RDLCK
            } as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
        };
        // SAFETY: the live file descriptor and flock structure are valid during
        // the nonblocking fcntl call. The map retains the descriptor until drop.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &raw const lock) } == -1 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            return Err(match errno {
                Some(libc::EACCES | libc::EAGAIN) => PlatformError::Busy,
                _ => PlatformError::Io,
            });
        }
        held.insert(
            root.to_path_buf(),
            Held {
                _file: file,
                exclusive,
                guards: 1,
            },
        );
    }
    Ok(Lock {
        root: root.to_path_buf(),
    })
}
