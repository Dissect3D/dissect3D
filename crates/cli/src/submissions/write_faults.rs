//! Test-only durable-write fault seam for recovery records (`WE-S18`, `WE-P11.2`).
//!
//! The armed fault is thread-local and fires once, on the `nth_write`
//! recovery-record write made by this thread. Only writes that pass
//! validation and capacity checks and reach the file write are counted.

use std::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordWriteFault {
    /// Fail before anything is written, like a failed file `fsync`; the old
    /// record stays.
    BeforeRename,
    /// Perform the real write, then fail, like a failed directory `fsync`
    /// after a visible rename.
    AfterRename,
}

thread_local! {
    static ARMED: Cell<Option<(RecordWriteFault, u32)>> = const { Cell::new(None) };
}

/// Arm `fault` for the `nth_write` (1-based) recovery-record write on this thread.
pub(crate) fn arm(fault: RecordWriteFault, nth_write: u32) {
    ARMED.with(|armed| armed.set(Some((fault, nth_write))));
}

/// Count one write attempt; returns the fault when this is the armed write.
pub(super) fn take() -> Option<RecordWriteFault> {
    ARMED.with(|armed| match armed.get() {
        Some((fault, remaining)) if remaining <= 1 => {
            armed.set(None);
            Some(fault)
        }
        Some((fault, remaining)) => {
            armed.set(Some((fault, remaining - 1)));
            None
        }
        None => None,
    })
}
