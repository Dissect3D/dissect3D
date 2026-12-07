//! Console interrupt delivery setup (`WE-P08.5`) and the interactive `Esc`
//! terminal boundary (`FEAT-06a` `C-01`).
//!
//! On Windows, a child process started with `CREATE_NEW_PROCESS_GROUP` inherits
//! the `ENABLE_IGNORE_CTRL_C` console flag. Calling `SetConsoleCtrlHandler(None, FALSE)`
//! clears that flag before a Ctrl+C listener is installed so `CTRL_C_EVENT` is
//! delivered to the process. On non-Windows platforms this is a no-op.
//!
//! [`InteractiveEscGuard`] owns every terminal/console mode change made for
//! interactive `Esc` detection. It activates only on a foreground interactive
//! terminal, never mutates mode when unavailable, delivers events from one
//! dedicated reader thread, and on drop wakes and joins that thread before
//! restoring the saved mode, so restoration never races a pending read.
//!
//! The reader starts disarmed: it consumes and discards native input without
//! classifying it. [`InteractiveEscGuard::request_arm`] asks the same reader
//! to retire input still pending in the operating system queue (and any
//! partial Unix escape sequence) under an absolute deadline and size limit,
//! and only then to start classifying. Its callback receives the reader's
//! monotonic arm boundary, so input typed before acceptance can never detach.

use crate::PlatformError;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Win32 `VK_ESCAPE` virtual-key code.
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) const VK_ESCAPE: u16 = 0x1B;
/// Win32 `dwControlKeyState` bits (`KEY_EVENT_RECORD`).
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) const RIGHT_ALT_PRESSED: u32 = 0x0001;
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) const LEFT_ALT_PRESSED: u32 = 0x0002;
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) const RIGHT_CTRL_PRESSED: u32 = 0x0004;
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) const LEFT_CTRL_PRESSED: u32 = 0x0008;
#[cfg(test)]
pub(crate) const NUMLOCK_ON: u32 = 0x0020;
#[cfg(test)]
pub(crate) const SCROLLLOCK_ON: u32 = 0x0040;
#[cfg(test)]
pub(crate) const CAPSLOCK_ON: u32 = 0x0080;

/// A key event recognised by the interactive reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKey {
    /// A bare `Esc` press (never part of a multi-byte escape sequence).
    Esc {
        /// When the reader received the key, before sequence disambiguation.
        observed_at: std::time::Instant,
    },
}

/// Why interactive `Esc` listening was not activated. Terminal mode is never
/// changed in any of these cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscUnavailableReason {
    /// Standard input is piped, redirected, closed, or not a console.
    NotInteractiveTerminal,
    /// The process is not in the terminal's foreground process group.
    BackgroundProcessGroup,
    /// The target operating system has no interactive console support.
    UnsupportedPlatform,
    /// Mode change or reader setup failed; any partial change was rolled back.
    SetupFailed,
}

/// Result of [`InteractiveEscGuard::activate`].
pub enum EscAvailability {
    /// Listening is active until the guard is dropped.
    Active(InteractiveEscGuard),
    /// Listening is unavailable; terminal mode was not changed.
    Unavailable(EscUnavailableReason),
}

/// The reader's acknowledgment of one arming request: its monotonic arm
/// boundary, or why interactive detachment stays unavailable.
pub type ArmResult = Result<Instant, EscUnavailableReason>;
pub(crate) type ArmCallback = Box<dyn FnOnce(ArmResult) + Send>;

/// Absolute bound on retiring pending native input while arming.
#[cfg_attr(
    not(any(unix, windows)),
    expect(dead_code, reason = "used by the Unix and Windows readers")
)]
pub(crate) const ARM_RETIRE_DEADLINE: Duration = Duration::from_secs(1);

/// The one-shot arming request shared by a guard and its reader thread.
#[derive(Default)]
pub(crate) struct ArmSlot(Mutex<ArmState>);

#[derive(Default)]
enum ArmState {
    #[default]
    Idle,
    Requested(ArmCallback),
    Taken,
    Closed,
}

#[cfg_attr(
    not(any(unix, windows, test)),
    expect(dead_code, reason = "used by the Unix and Windows readers")
)]
impl ArmSlot {
    /// Store the single request and wake the reader with `notify` while the
    /// slot is locked, so a reader that is closing never misses or outlives
    /// the wakeup. A second request, a closed reader or a failed wakeup fails.
    pub(crate) fn request(
        &self,
        on_armed: ArmCallback,
        notify: impl FnOnce() -> bool,
    ) -> Result<(), EscUnavailableReason> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if !matches!(*state, ArmState::Idle) {
            return Err(EscUnavailableReason::SetupFailed);
        }
        if !notify() {
            return Err(EscUnavailableReason::SetupFailed);
        }
        *state = ArmState::Requested(on_armed);
        Ok(())
    }

    /// The reader takes the pending request, at most once.
    pub(crate) fn take(&self) -> Option<ArmCallback> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        match std::mem::replace(&mut *state, ArmState::Taken) {
            ArmState::Requested(on_armed) => Some(on_armed),
            previous => {
                *state = previous;
                None
            }
        }
    }

    /// The reader is exiting: refuse later requests and fail a pending one.
    pub(crate) fn close(&self) {
        let pending = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            match std::mem::replace(&mut *state, ArmState::Closed) {
                ArmState::Requested(on_armed) => Some(on_armed),
                _ => None,
            }
        };
        if let Some(on_armed) = pending {
            on_armed(Err(EscUnavailableReason::SetupFailed));
        }
    }
}

/// What woke a reader that was waiting only on its control sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// Nothing within the wait.
    Idle,
    /// The guard asked the reader to stop.
    Stop,
    /// An arming request is pending.
    Arm,
}

/// Tracks whether retired Unix input ends inside an escape sequence, using
/// the same CSI/SS3 bounds as the classifier, so its tail is quarantined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    not(any(unix, test)),
    expect(dead_code, reason = "used by the Unix reader and tests")
)]
pub(crate) enum SequenceTracker {
    #[default]
    Ground,
    Escape,
    Csi(usize),
    Ss3,
}

#[cfg_attr(
    not(any(unix, test)),
    expect(dead_code, reason = "used by the Unix reader and tests")
)]
impl SequenceTracker {
    /// Upper bound on a CSI sequence, including the leading `ESC [`.
    pub(crate) const MAX_CSI_BYTES: usize = 64;

    pub(crate) fn feed(&mut self, byte: u8) {
        const ESC: u8 = 0x1B;
        *self = match (*self, byte) {
            (_, ESC) => Self::Escape,
            (Self::Escape, b'[') => Self::Csi(2),
            (Self::Escape, b'O') => Self::Ss3,
            (Self::Csi(_), 0x40..=0x7E) => Self::Ground,
            (Self::Csi(length), _) if length + 1 < Self::MAX_CSI_BYTES => Self::Csi(length + 1),
            _ => Self::Ground,
        };
    }

    pub(crate) fn is_partial(self) -> bool {
        self != Self::Ground
    }
}

/// No-op witness hooks of ordinary builds.
#[cfg(not(feature = "native-test-hooks"))]
#[derive(Default)]
pub(crate) struct ReaderWitness;

#[cfg(not(feature = "native-test-hooks"))]
#[cfg_attr(
    not(any(unix, windows)),
    expect(dead_code, reason = "used by the Unix and Windows readers")
)]
impl ReaderWitness {
    pub(crate) fn from_env() -> Self {
        Self
    }
    pub(crate) fn hold_dequeue(&mut self, _control: impl FnMut(Duration) -> Control) -> Control {
        Control::Idle
    }
    pub(crate) fn hold_arming(&mut self, _control: impl FnMut(Duration) -> Control) -> bool {
        true
    }
    pub(crate) fn armed(&mut self, _discarded: Option<usize>) {}
    pub(crate) fn delivered(&mut self) {}
}

#[cfg(feature = "native-test-hooks")]
pub(crate) use crate::native_witness::ReaderWitness;

/// RAII owner of interactive `Esc` listening and the saved terminal mode.
pub struct InteractiveEscGuard {
    #[cfg(unix)]
    _inner: unix::UnixEscGuard,
    #[cfg(windows)]
    _inner: windows::WindowsEscGuard,
}

impl InteractiveEscGuard {
    /// Activate interactive bare-`Esc` listening on stdin if stdin is a
    /// supported foreground interactive terminal/console.
    ///
    /// Never mutates terminal mode when unavailable. Calls `on_event` from a
    /// dedicated OS reader thread; `on_event` must not block. Dropping the
    /// guard signals wakeup, joins the reader thread, and restores the
    /// original terminal/console mode before returning.
    pub fn activate<F>(on_event: F) -> EscAvailability
    where
        F: FnMut(TerminalKey) + Send + 'static,
    {
        #[cfg(unix)]
        {
            match unix::activate(on_event) {
                Ok(inner) => EscAvailability::Active(Self { _inner: inner }),
                Err(reason) => EscAvailability::Unavailable(reason),
            }
        }
        #[cfg(windows)]
        {
            match windows::activate(on_event) {
                Ok(inner) => EscAvailability::Active(Self { _inner: inner }),
                Err(reason) => EscAvailability::Unavailable(reason),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            drop(on_event);
            EscAvailability::Unavailable(EscUnavailableReason::UnsupportedPlatform)
        }
    }

    /// Ask the reader, once, to retire input still pending in the native
    /// queue and start classifying `Esc`.
    ///
    /// `on_armed` runs on the reader thread exactly once: with the reader's
    /// monotonic arm boundary after retirement, before any later key can be
    /// delivered, or with the reason detachment stays unavailable (an I/O
    /// error, closure, lost foreground ownership, deadline or size limit, or
    /// the guard being dropped). It must not block. A second request fails.
    pub fn request_arm<F>(&self, on_armed: F) -> Result<(), EscUnavailableReason>
    where
        F: FnOnce(ArmResult) + Send + 'static,
    {
        #[cfg(any(unix, windows))]
        {
            self._inner.request_arm(Box::new(on_armed))
        }
        #[cfg(not(any(unix, windows)))]
        {
            drop(on_armed);
            Err(EscUnavailableReason::UnsupportedPlatform)
        }
    }
}

/// True only for a Win32 key-down `VK_ESCAPE` record without Alt or Ctrl.
/// Lock-state bits (`NUMLOCK_ON`, `CAPSLOCK_ON`, `SCROLLLOCK_ON`) are ignored.
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "Win32 key filter is used by the Windows reader and tests"
    )
)]
pub(crate) fn is_bare_escape_key(key_down: i32, virtual_key: u16, control_key_state: u32) -> bool {
    const ALT_OR_CTRL: u32 =
        RIGHT_ALT_PRESSED | LEFT_ALT_PRESSED | RIGHT_CTRL_PRESSED | LEFT_CTRL_PRESSED;
    key_down != 0 && virtual_key == VK_ESCAPE && control_key_state & ALT_OR_CTRL == 0
}

/// True only when `tcgetpgrp` succeeded and names another process group.
/// A failed query (`-1`, e.g. a PTY that is not the controlling terminal) is
/// not treated as background.
#[cfg_attr(
    not(any(unix, test)),
    expect(
        dead_code,
        reason = "Unix foreground check is used by the Unix guard and tests"
    )
)]
pub(crate) fn is_background_pgid(tcgetpgrp_result: i32, current_pgrp: i32) -> bool {
    tcgetpgrp_result != -1 && tcgetpgrp_result != current_pgrp
}

/// Re-enable `CTRL_C_EVENT` delivery for the current process on Windows.
///
/// Must be called before installing the CLI's Ctrl+C signal listener for
/// `run`, `jobs watch`, and `jobs wait`.
#[cfg(windows)]
pub fn enable_console_ctrl_c() -> Result<(), PlatformError> {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    // SAFETY: Passing `None` with `Add = 0` (`FALSE`) only clears the
    // process-local ignore-Ctrl+C attribute inherited from
    // `CREATE_NEW_PROCESS_GROUP`; no callback pointer is registered.
    let ok = unsafe { SetConsoleCtrlHandler(None, 0) };
    if ok == 0 {
        return Err(PlatformError::Io);
    }
    Ok(())
}

/// Re-enable `CTRL_C_EVENT` delivery for the current process (no-op on non-Windows).
#[cfg(not(windows))]
pub fn enable_console_ctrl_c() -> Result<(), PlatformError> {
    Ok(())
}

#[cfg(test)]
#[path = "console_tests.rs"]
mod tests;
