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

use crate::PlatformError;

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
    Esc,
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
