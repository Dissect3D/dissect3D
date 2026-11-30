//! Windows Console interactive `Esc` reader: console-mode check, cleared
//! line/echo/VT input (keeping `ENABLE_PROCESSED_INPUT` so `CTRL_C_EVENT`
//! still arrives), and a reader thread waiting on the input handle and a
//! manual-reset cancel event.
//!
//! Native Windows 10 22H2 behaviour is a separate host gate; macOS builds and
//! cross-target checks never establish it.

use super::{EscUnavailableReason, TerminalKey, is_bare_escape_key};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, GetConsoleMode, GetStdHandle, INPUT_RECORD, KEY_EVENT,
    ReadConsoleInputW, STD_INPUT_HANDLE, SetConsoleMode,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

/// Records read per wake; the reader re-waits on the cancel event between reads.
const RECORDS_PER_READ: usize = 16;

/// A raw handle moved to the reader thread.
struct SendHandle(HANDLE);

// SAFETY: Win32 kernel handles are process-wide values usable from any
// thread. The guard keeps both handles open until after the reader is joined
// (`STD_INPUT_HANDLE` is never closed; the event is closed only after join).
unsafe impl Send for SendHandle {}

/// Holds handles as [`SendHandle`] so the guard is `Send` on Windows exactly
/// as on Unix; the handles are only used from the owning thread and the
/// joined reader.
pub(super) struct WindowsEscGuard {
    input: SendHandle,
    original_mode: CONSOLE_MODE,
    cancel_event: SendHandle,
    reader: Option<JoinHandle<()>>,
}

pub(super) fn activate<F>(mut on_event: F) -> Result<WindowsEscGuard, EscUnavailableReason>
where
    F: FnMut(TerminalKey) + Send + 'static,
{
    // SAFETY: `GetStdHandle` only reads the process standard-handle table.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if input.is_null() || input == INVALID_HANDLE_VALUE {
        return Err(EscUnavailableReason::NotInteractiveTerminal);
    }
    let mut original_mode: CONSOLE_MODE = 0;
    // SAFETY: `original_mode` is a valid out pointer; failure means the
    // handle is a pipe, file, or other non-console handle, left untouched.
    if unsafe { GetConsoleMode(input, &mut original_mode) } == 0 {
        return Err(EscUnavailableReason::NotInteractiveTerminal);
    }
    let new_mode = (original_mode
        & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT))
        | ENABLE_PROCESSED_INPUT;
    // SAFETY: `input` is a console input handle validated by `GetConsoleMode`.
    if unsafe { SetConsoleMode(input, new_mode) } == 0 {
        return Err(EscUnavailableReason::SetupFailed);
    }
    // SAFETY: Null attributes and name create an unnamed, non-inheritable,
    // manual-reset, initially non-signalled event owned by this guard.
    let cancel_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if cancel_event.is_null() {
        restore(input, original_mode);
        return Err(EscUnavailableReason::SetupFailed);
    }
    let handles = (SendHandle(input), SendHandle(cancel_event));
    let spawned = std::thread::Builder::new()
        .name("dissect3d-esc-reader".into())
        .spawn(move || {
            let (input, cancel) = handles;
            run_console_reader(input.0, cancel.0, &mut on_event);
        });
    match spawned {
        Ok(reader) => Ok(WindowsEscGuard {
            input: SendHandle(input),
            original_mode,
            cancel_event: SendHandle(cancel_event),
            reader: Some(reader),
        }),
        Err(_) => {
            restore(input, original_mode);
            // SAFETY: The event was created above and no thread uses it.
            let _ = unsafe { CloseHandle(cancel_event) };
            Err(EscUnavailableReason::SetupFailed)
        }
    }
}

impl Drop for WindowsEscGuard {
    fn drop(&mut self) {
        // Order matters: signal and join the reader before restoring mode and
        // closing the event it waits on.
        // SAFETY: `cancel_event` stays open until after the join below.
        let _ = unsafe { SetEvent(self.cancel_event.0) };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        restore(self.input.0, self.original_mode);
        // SAFETY: The reader has exited, so nothing else uses the event.
        let _ = unsafe { CloseHandle(self.cancel_event.0) };
    }
}

fn restore(input: HANDLE, original_mode: CONSOLE_MODE) {
    // SAFETY: `input` is the console input handle whose mode was saved.
    let _ = unsafe { SetConsoleMode(input, original_mode) };
}

fn run_console_reader<F>(input: HANDLE, cancel_event: HANDLE, on_event: &mut F)
where
    F: FnMut(TerminalKey),
{
    let handles = [cancel_event, input];
    loop {
        // SAFETY: Both handles stay open until this thread is joined.
        let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if woke != WAIT_OBJECT_0 + 1 {
            // Cancel event, abandoned, timeout, or failure: stop reading.
            return;
        }
        let mut records: [INPUT_RECORD; RECORDS_PER_READ] = Default::default();
        let mut read = 0u32;
        // SAFETY: `records` holds `RECORDS_PER_READ` writable records and
        // `read` is a valid out pointer. One read per wake keeps the cancel
        // event responsive; non-key records are consumed and ignored.
        let ok = unsafe {
            ReadConsoleInputW(
                input,
                records.as_mut_ptr(),
                RECORDS_PER_READ as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return;
        }
        let count = usize::try_from(read).unwrap_or(0).min(RECORDS_PER_READ);
        for record in &records[..count] {
            if u32::from(record.EventType) != KEY_EVENT {
                continue;
            }
            // SAFETY: `EventType == KEY_EVENT` selects the `KeyEvent` member.
            let key = unsafe { record.Event.KeyEvent };
            if is_bare_escape_key(key.bKeyDown, key.wVirtualKeyCode, key.dwControlKeyState) {
                on_event(TerminalKey::Esc);
            }
        }
    }
}
