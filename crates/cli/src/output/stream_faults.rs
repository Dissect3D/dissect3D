//! Test-only output-stream fault seam (`WE-S18`, `WE-P11.2`).
//!
//! Both controls are thread-local. `fail_stdout` fails the next stdout write
//! stream requested on this thread; `capture_stderr` redirects stderr on this
//! thread until the returned guard is dropped.

use super::StreamKind;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;

type Buffer = Rc<RefCell<Vec<u8>>>;

thread_local! {
    static FAIL_STDOUT: Cell<bool> = const { Cell::new(false) };
    static STDERR: RefCell<Option<Buffer>> = const { RefCell::new(None) };
}

/// Make the next stdout stream on this thread fail every write.
pub(crate) fn fail_stdout() {
    FAIL_STDOUT.with(|fail| fail.set(true));
}

/// Capture stderr written on this thread until the guard is dropped.
pub(crate) fn capture_stderr() -> CapturedStderr {
    let buffer = Buffer::default();
    STDERR.with(|slot| slot.replace(Some(Rc::clone(&buffer))));
    CapturedStderr(buffer)
}

pub(crate) struct CapturedStderr(Buffer);

impl CapturedStderr {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }
}

impl Drop for CapturedStderr {
    fn drop(&mut self) {
        STDERR.with(|slot| slot.replace(None));
    }
}

/// The redirected stream for `kind`, or `None` for the real process stream.
pub(super) fn redirect(kind: StreamKind) -> Option<Box<dyn Write>> {
    match kind {
        StreamKind::Stdout if FAIL_STDOUT.with(|fail| fail.replace(false)) => {
            Some(Box::new(FailingWriter))
        }
        StreamKind::Stdout => None,
        StreamKind::Stderr => STDERR.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|buffer| Box::new(SharedBuffer(Rc::clone(buffer))) as Box<dyn Write>)
        }),
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected stdout failure"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct SharedBuffer(Buffer);

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
