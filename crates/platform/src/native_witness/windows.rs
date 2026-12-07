//! S-17 driver terminal on Windows: a dedicated hidden Console allocated for
//! the driver process, whose `CONIN$` handle becomes the witness CLI's
//! standard input. `Esc` is injected with `WriteConsoleInputW` and witnessed
//! nondestructively with `PeekConsoleInputW`.

use crate::console::{VK_ESCAPE, is_bare_escape_key};
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    AllocConsole, FlushConsoleInputBuffer, FreeConsole, GetConsoleMode, GetConsoleWindow,
    GetStdHandle, INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0,
    PeekConsoleInputW, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleInputW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, ShowWindow};

/// Records inspected by one nondestructive witness.
const PEEK_RECORDS: usize = 16;

/// Keep the driver's control and diagnostic streams out of every process it
/// starts, so only the driver holds the test's pipes and their EOF is exact.
pub fn isolate_control_streams() {
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: `GetStdHandle` reads this process's standard-handle table.
        let handle = unsafe { GetStdHandle(id) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            // SAFETY: clearing the inherit flag only affects later children.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

/// The driver's own Console input.
pub struct Terminal {
    input: OwnedHandle,
}

/// What the nondestructive witness saw in the native input queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Pending input records (at most 16 are inspected).
    pub count: usize,
    /// Exactly one pending record, an unmodified `VK_ESCAPE` key-down.
    pub bare_escape: bool,
}

impl Terminal {
    /// Replace the inherited Console with a new hidden one owned by this process.
    pub fn open() -> io::Result<Self> {
        // SAFETY: detaching from the inherited Console affects only this
        // process; its standard pipes are separate handles and stay valid.
        unsafe { FreeConsole() };
        // SAFETY: the process has no Console after `FreeConsole`.
        if unsafe { AllocConsole() } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetConsoleWindow` only reads this process's Console; a null
        // window (pseudo console) needs no hiding.
        let window = unsafe { GetConsoleWindow() };
        if !window.is_null() {
            // SAFETY: `window` is this process's Console window.
            unsafe { ShowWindow(window, SW_HIDE) };
        }
        let name: Vec<u16> = "CONIN$\0".encode_utf16().collect();
        // SAFETY: `name` is NUL-terminated; null security attributes and
        // template are permitted.
        let input = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if input == INVALID_HANDLE_VALUE || input.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateFileW` returned a new handle owned only here.
        let input = unsafe { OwnedHandle::from_raw_handle(input) };
        // A new Console may queue focus or menu records; start empty.
        // SAFETY: the handle is this process's Console input.
        if unsafe { FlushConsoleInputBuffer(input.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { input })
    }

    fn raw(&self) -> HANDLE {
        self.input.as_raw_handle()
    }

    /// A handle for the witness CLI's standard input.
    pub fn child_stdin(&self) -> io::Result<File> {
        Ok(File::from(self.input.try_clone()?))
    }

    /// The Console input mode, for before/after comparison.
    pub fn mode(&self) -> io::Result<String> {
        let mut mode = 0;
        // SAFETY: `mode` is a valid out pointer and the handle is a Console input.
        if unsafe { GetConsoleMode(self.raw(), &mut mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(format!("console_input_mode=0x{mode:08x}"))
    }

    /// Inject one unmodified `VK_ESCAPE` key-down record.
    pub fn inject_escape(&self) -> io::Result<()> {
        let record = INPUT_RECORD {
            EventType: KEY_EVENT as u16,
            Event: INPUT_RECORD_0 {
                KeyEvent: KEY_EVENT_RECORD {
                    bKeyDown: 1,
                    wRepeatCount: 1,
                    wVirtualKeyCode: VK_ESCAPE,
                    wVirtualScanCode: 0x01,
                    uChar: KEY_EVENT_RECORD_0 { UnicodeChar: 0x1B },
                    dwControlKeyState: 0,
                },
            },
        };
        let mut written = 0;
        // SAFETY: one initialised record is passed and `written` is valid.
        if unsafe { WriteConsoleInputW(self.raw(), &record, 1, &mut written) } == 0 || written != 1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Inspect pending input without consuming it.
    pub fn pending(&self) -> io::Result<Pending> {
        let mut records: [INPUT_RECORD; PEEK_RECORDS] = Default::default();
        let mut read = 0;
        // SAFETY: `records` holds `PEEK_RECORDS` writable records.
        if unsafe {
            PeekConsoleInputW(
                self.raw(),
                records.as_mut_ptr(),
                PEEK_RECORDS as u32,
                &mut read,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let count = usize::try_from(read).unwrap_or(0).min(PEEK_RECORDS);
        let bare_escape = count == 1 && u32::from(records[0].EventType) == KEY_EVENT && {
            // SAFETY: `EventType == KEY_EVENT` selects the `KeyEvent` member.
            let key = unsafe { records[0].Event.KeyEvent };
            is_bare_escape_key(key.bKeyDown, key.wVirtualKeyCode, key.dwControlKeyState)
        };
        Ok(Pending { count, bare_escape })
    }
}
