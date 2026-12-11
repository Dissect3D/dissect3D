//! Windows Console interactive `Esc` reader: console-mode check, cleared
//! line/echo/VT input (keeping `ENABLE_PROCESSED_INPUT` so `CTRL_C_EVENT`
//! still arrives), and a reader thread waiting on the input handle and a
//! manual-reset cancel event.
//!
//! An auto-reset arm event wakes the same reader for arming: it retires every
//! record already pending in the Console input buffer (bounded by deadline
//! and count) before it classifies or delivers any later key.
//!
//! Native Windows 10 22H2 behaviour is a separate host gate; macOS builds and
//! cross-target checks never establish it.

use super::{
    ARM_RETIRE_DEADLINE, ArmCallback, ArmSlot, Control, EscUnavailableReason, ReaderWitness,
    TerminalKey, is_bare_escape_key,
};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, GetConsoleMode, GetStdHandle, INPUT_RECORD, KEY_EVENT,
    STD_INPUT_HANDLE, SetConsoleMode,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

/// Records read per wake; the reader re-waits on the cancel event between reads.
const RECORDS_PER_READ: usize = 16;
/// Most records one arming may retire before it gives up.
const ARM_RETIRE_LIMIT: usize = 4096;

type ReadConsoleInputEx =
    unsafe extern "system" fn(HANDLE, *mut INPUT_RECORD, u32, *mut u32, u16) -> i32;

fn resolve_nonblocking_read() -> Option<ReadConsoleInputEx> {
    // SAFETY: Kernel32 is already loaded and retained for the process lifetime.
    let kernel = unsafe { GetModuleHandleW(windows_sys::core::w!("kernel32.dll")) };
    if kernel.is_null() {
        return None;
    }
    // SAFETY: Kernel32 exports the documented ReadConsoleInputExW signature.
    let read = unsafe { GetProcAddress(kernel, c"ReadConsoleInputExW".as_ptr().cast()) }?;
    // SAFETY: the export has the signature declared above and remains loaded.
    Some(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadConsoleInputEx>(read)
    })
}

fn dequeue(
    read_console: ReadConsoleInputEx,
    input: HANDLE,
    records: &mut [INPUT_RECORD],
) -> Option<usize> {
    const CONSOLE_READ_NOWAIT: u16 = 0x0002;
    let mut read = 0;
    #[cfg(test)]
    before_dequeue();
    // SAFETY: the input handle is live and both output buffers are writable.
    // Readiness does not reserve records. NOWAIT returns even if another
    // console consumer emptied the queue before this call.
    let ok = unsafe {
        read_console(
            input,
            records.as_mut_ptr(),
            records.len() as u32,
            &mut read,
            CONSOLE_READ_NOWAIT,
        )
    };
    (ok != 0)
        .then_some(read as usize)
        .filter(|&count| count <= records.len())
}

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
    arm_event: SendHandle,
    arm: Arc<ArmSlot>,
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
    let read_console = resolve_nonblocking_read().ok_or(EscUnavailableReason::SetupFailed)?;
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
    // SAFETY: as above, but auto-reset: one wakeup per arming request.
    let arm_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if arm_event.is_null() {
        restore(input, original_mode);
        // SAFETY: The event was created above and no thread uses it.
        let _ = unsafe { CloseHandle(cancel_event) };
        return Err(EscUnavailableReason::SetupFailed);
    }
    let arm = Arc::new(ArmSlot::default());
    let reader_arm = Arc::clone(&arm);
    let handles = (
        SendHandle(input),
        SendHandle(cancel_event),
        SendHandle(arm_event),
    );
    let spawned = std::thread::Builder::new()
        .name("dissect3d-esc-reader".into())
        .spawn(move || {
            let (input, cancel, arm_wake) = handles;
            run_console_reader(
                read_console,
                input.0,
                cancel.0,
                arm_wake.0,
                &reader_arm,
                &mut on_event,
            );
            reader_arm.close();
        });
    match spawned {
        Ok(reader) => Ok(WindowsEscGuard {
            input: SendHandle(input),
            original_mode,
            cancel_event: SendHandle(cancel_event),
            arm_event: SendHandle(arm_event),
            arm,
            reader: Some(reader),
        }),
        Err(_) => {
            restore(input, original_mode);
            // SAFETY: Both events were created above and no thread uses them.
            let _ = unsafe { CloseHandle(cancel_event) };
            // SAFETY: as above.
            let _ = unsafe { CloseHandle(arm_event) };
            Err(EscUnavailableReason::SetupFailed)
        }
    }
}

impl WindowsEscGuard {
    pub(super) fn request_arm(&self, on_armed: ArmCallback) -> Result<(), EscUnavailableReason> {
        // SAFETY: the guard keeps the arm event open until after the join.
        self.arm
            .request(on_armed, || unsafe { SetEvent(self.arm_event.0) } != 0)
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
        // SAFETY: The reader has exited, so nothing else uses the events.
        let _ = unsafe { CloseHandle(self.cancel_event.0) };
        // SAFETY: as above.
        let _ = unsafe { CloseHandle(self.arm_event.0) };
    }
}

fn restore(input: HANDLE, original_mode: CONSOLE_MODE) {
    // SAFETY: `input` is the console input handle whose mode was saved.
    let _ = unsafe { SetConsoleMode(input, original_mode) };
}

/// The reader: disarmed (consuming records unclassified) until an arming
/// request retires pending records, then the bare-`Esc` key filter.
fn run_console_reader<F>(
    read_console: ReadConsoleInputEx,
    input: HANDLE,
    cancel_event: HANDLE,
    arm_event: HANDLE,
    arm: &ArmSlot,
    on_event: &mut F,
) where
    F: FnMut(TerminalKey),
{
    let mut witness = ReaderWitness::from_env();
    let controls = [cancel_event, arm_event];
    let wait_control = |wait: Duration| {
        let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: Both events stay open until this thread is joined.
        match unsafe { WaitForMultipleObjects(2, controls.as_ptr(), 0, millis) } {
            WAIT_OBJECT_0 => Control::Stop,
            woke if woke == WAIT_OBJECT_0 + 1 => Control::Arm,
            _ => Control::Idle,
        }
    };
    let handles = [cancel_event, arm_event, input];
    let mut armed = false;
    loop {
        let control = match witness.hold_dequeue(wait_control) {
            Control::Idle => {
                // SAFETY: All three handles stay open until this thread is joined.
                match unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, INFINITE) } {
                    WAIT_OBJECT_0 => Control::Stop,
                    woke if woke == WAIT_OBJECT_0 + 1 => Control::Arm,
                    woke if woke == WAIT_OBJECT_0 + 2 => {
                        if !read_records(read_console, input, armed, &mut witness, on_event) {
                            return;
                        }
                        Control::Idle
                    }
                    // Abandoned, timeout or failure: stop reading.
                    _ => Control::Stop,
                }
            }
            control => control,
        };
        match control {
            Control::Idle => {}
            Control::Stop => return,
            Control::Arm => {
                if armed {
                    continue;
                }
                match arm_reader(read_console, input, cancel_event, arm, &mut witness) {
                    Control::Arm => armed = true,
                    Control::Stop => return,
                    Control::Idle => {}
                }
            }
        }
    }
}

/// One read of pending records. Disarmed, every record is consumed and
/// ignored; armed, bare `Esc` key-downs are delivered. False on failure.
fn read_records<F>(
    read_console: ReadConsoleInputEx,
    input: HANDLE,
    armed: bool,
    witness: &mut ReaderWitness,
    on_event: &mut F,
) -> bool
where
    F: FnMut(TerminalKey),
{
    let mut records: [INPUT_RECORD; RECORDS_PER_READ] = Default::default();
    let Some(count) = dequeue(read_console, input, &mut records) else {
        return false;
    };
    if !armed {
        return true;
    }
    let observed_at = Instant::now();
    for record in &records[..count] {
        if is_bare_escape_record(record) {
            witness.delivered();
            on_event(TerminalKey::Esc { observed_at });
        }
    }
    true
}

fn is_bare_escape_record(record: &INPUT_RECORD) -> bool {
    if u32::from(record.EventType) != KEY_EVENT {
        return false;
    }
    // SAFETY: `EventType == KEY_EVENT` selects the `KeyEvent` member.
    let key = unsafe { record.Event.KeyEvent };
    is_bare_escape_key(key.bKeyDown, key.wVirtualKeyCode, key.dwControlKeyState)
}

/// Service one arming request: `Arm` when armed, `Idle` when arming failed
/// (records stay unclassified) and `Stop` when the reader must exit.
fn arm_reader(
    read_console: ReadConsoleInputEx,
    input: HANDLE,
    cancel_event: HANDLE,
    arm: &ArmSlot,
    witness: &mut ReaderWitness,
) -> Control {
    let Some(on_armed) = arm.take() else {
        return Control::Idle;
    };
    let cancel_wait = |wait: Duration| {
        let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: The cancel event stays open until this thread is joined.
        match unsafe { WaitForMultipleObjects(1, &cancel_event, 0, millis) } {
            WAIT_OBJECT_0 => Control::Stop,
            _ => Control::Idle,
        }
    };
    if !witness.hold_arming(cancel_wait) {
        witness.armed(None);
        on_armed(Err(EscUnavailableReason::SetupFailed));
        return Control::Stop;
    }
    match retire_pending(read_console, input, cancel_event) {
        Ok(discarded) => {
            let boundary = Instant::now();
            witness.armed(Some(discarded));
            on_armed(Ok(boundary));
            Control::Arm
        }
        Err(stop) => {
            witness.armed(None);
            on_armed(Err(EscUnavailableReason::SetupFailed));
            if stop { Control::Stop } else { Control::Idle }
        }
    }
}

/// Consume every record already pending in the Console input buffer under
/// [`ARM_RETIRE_DEADLINE`] and [`ARM_RETIRE_LIMIT`]. Returns the number of
/// retired bare `Esc` key-downs, or `Err(true)` when cancellation arrived and
/// `Err(false)` when no clean boundary could be established.
fn retire_pending(
    read_console: ReadConsoleInputEx,
    input: HANDLE,
    cancel_event: HANDLE,
) -> Result<usize, bool> {
    let deadline = Instant::now() + ARM_RETIRE_DEADLINE;
    let (mut total, mut escapes) = (0usize, 0usize);
    loop {
        // SAFETY: The cancel event stays open until this thread is joined.
        if unsafe { WaitForMultipleObjects(1, &cancel_event, 0, 0) } == WAIT_OBJECT_0 {
            return Err(true);
        }
        if Instant::now() >= deadline || total >= ARM_RETIRE_LIMIT {
            return Err(false);
        }
        let mut records: [INPUT_RECORD; RECORDS_PER_READ] = Default::default();
        let limit = RECORDS_PER_READ.min(ARM_RETIRE_LIMIT - total);
        let count = dequeue(read_console, input, &mut records[..limit]).ok_or(false)?;
        if count == 0 {
            return Ok(escapes);
        }
        escapes += records[..count]
            .iter()
            .filter(|record| is_bare_escape_record(record))
            .count();
        total += count;
    }
}
#[cfg(test)]
static BEFORE_DEQUEUE: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn before_dequeue() {
    let hook = BEFORE_DEQUEUE.lock().expect("dequeue hook lock").take();
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::mpsc;
    use windows_sys::Win32::System::Console::{FlushConsoleInputBuffer, WriteConsoleInputW};
    use windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE;

    #[test]
    fn console_dequeue_survives_competing_drain() {
        const CHILD: &str = "DISSECT3D_TEST_CONSOLE_COMPETING_DRAIN";
        if std::env::var_os(CHILD).is_some() {
            run_competing_drain();
            return;
        }
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "console::windows::tests::console_dequeue_survives_competing_drain",
            ])
            .arg("--nocapture")
            .env(CHILD, "1")
            .creation_flags(CREATE_NEW_CONSOLE)
            .spawn()
            .expect("isolated native console");
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = child.try_wait().expect("poll console regression") {
                assert!(status.success(), "native competing drain failed: {status}");
                return;
            }
            if Instant::now() >= deadline {
                child.kill().expect("stop console regression");
                panic!("native console regression exceeded outer deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_competing_drain() {
        use std::os::windows::io::AsRawHandle;
        let console = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .expect("fresh console input");
        // SAFETY: the isolated child owns the console and the file stays live through the test.
        assert_ne!(
            unsafe {
                windows_sys::Win32::System::Console::SetStdHandle(
                    STD_INPUT_HANDLE,
                    console.as_raw_handle(),
                )
            },
            0
        );
        // SAFETY: the child installed a live input handle above.
        let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        {
            let mut original = 0;
            // SAFETY: the child owns its console and both out pointers are writable.
            assert_ne!(unsafe { GetConsoleMode(input, &mut original) }, 0);
            // SAFETY: only this regression uses the child's input buffer.
            assert_ne!(unsafe { FlushConsoleInputBuffer(input) }, 0);
            let (drained_tx, drained_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let competing_input = SendHandle(input);
            *BEFORE_DEQUEUE.lock().expect("dequeue hook lock") = Some(Box::new(move || {
                let competing_input = competing_input;
                // SAFETY: this models a competing consumer of the live shared input buffer.
                assert_ne!(unsafe { FlushConsoleInputBuffer(competing_input.0) }, 0);
                drained_tx.send(()).expect("signal drain");
                resume_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("resume dequeue");
            }));
            let guard = activate(|_| panic!("drained record must not be delivered"))
                .expect("active native console");
            let (arm_tx, arm_rx) = mpsc::channel();
            let request_arm = |guard: &WindowsEscGuard, arm_tx: mpsc::Sender<_>| {
                guard
                    .request_arm(Box::new(move |result| {
                        arm_tx.send(result).expect("signal arm");
                    }))
                    .expect("request arm");
            };
            let mut record = INPUT_RECORD {
                EventType: KEY_EVENT as u16,
                ..Default::default()
            };
            record.Event.KeyEvent = windows_sys::Win32::System::Console::KEY_EVENT_RECORD {
                bKeyDown: 1,
                wVirtualKeyCode: super::super::VK_ESCAPE,
                wRepeatCount: 1,
                ..Default::default()
            };
            let mut written = 0;
            // SAFETY: one initialized input record and a writable count.
            assert_ne!(
                unsafe { WriteConsoleInputW(input, &record, 1, &mut written) },
                0
            );
            assert_eq!(written, 1);
            drained_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("competing drain");
            resume_tx.send(()).expect("resume dequeue");
            request_arm(&guard, arm_tx);
            match arm_rx.recv_timeout(Duration::from_millis(1500)) {
                Ok(Ok(_)) => {}
                other => {
                    eprintln!("reader did not return to arming after competing drain: {other:?}");
                    std::process::exit(70);
                }
            }
            drop(guard);
            let mut restored = 0;
            // SAFETY: the child's input handle is still live.
            assert_ne!(unsafe { GetConsoleMode(input, &mut restored) }, 0);
            assert_eq!(restored, original);
        }
    }
}
