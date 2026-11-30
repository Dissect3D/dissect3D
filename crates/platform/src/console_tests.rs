use super::*;

#[test]
fn background_pgid_requires_known_foreign_foreground_group() {
    // `tcgetpgrp` failing (`-1`, e.g. a PTY without a controlling terminal)
    // must not be misclassified as a background process group.
    assert!(!is_background_pgid(-1, 100));
    assert!(!is_background_pgid(100, 100));
    assert!(is_background_pgid(200, 100));
}

#[test]
fn bare_escape_key_accepts_lock_state_bits_only() {
    assert!(is_bare_escape_key(1, VK_ESCAPE, 0));
    assert!(is_bare_escape_key(1, VK_ESCAPE, NUMLOCK_ON));
    assert!(is_bare_escape_key(1, VK_ESCAPE, CAPSLOCK_ON));
    assert!(is_bare_escape_key(1, VK_ESCAPE, SCROLLLOCK_ON));
    assert!(is_bare_escape_key(
        1,
        VK_ESCAPE,
        NUMLOCK_ON | CAPSLOCK_ON | SCROLLLOCK_ON
    ));
}

#[test]
fn bare_escape_key_rejects_modifiers_key_up_and_other_keys() {
    for modifier in [
        RIGHT_ALT_PRESSED,
        LEFT_ALT_PRESSED,
        RIGHT_CTRL_PRESSED,
        LEFT_CTRL_PRESSED,
        LEFT_ALT_PRESSED | NUMLOCK_ON,
    ] {
        assert!(!is_bare_escape_key(1, VK_ESCAPE, modifier), "{modifier:#x}");
    }
    assert!(!is_bare_escape_key(0, VK_ESCAPE, 0));
    assert!(!is_bare_escape_key(1, 0x41, 0));
    assert!(!is_bare_escape_key(1, 0x26, 0));
}

#[cfg(unix)]
mod unix_reader {
    use super::super::unix::{pipe_cloexec, run_escape_reader};
    use super::TerminalKey;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::mpsc;
    use std::time::Duration;

    const DISAMBIGUATE_MS: i32 = 50;
    const JOIN_TIMEOUT: Duration = Duration::from_secs(5);

    struct Harness {
        input: Option<File>,
        wake: Option<File>,
        events: mpsc::Receiver<TerminalKey>,
        done: mpsc::Receiver<()>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Harness {
        fn start() -> Self {
            let (input_read, input_write) = pipe_cloexec().unwrap();
            let (wake_read, wake_write) = pipe_cloexec().unwrap();
            let (event_tx, events) = mpsc::channel();
            let (done_tx, done) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                let input_read: OwnedFd = input_read;
                let wake_read: OwnedFd = wake_read;
                run_escape_reader(
                    input_read.as_raw_fd(),
                    wake_read.as_raw_fd(),
                    DISAMBIGUATE_MS,
                    move |key| {
                        let _ = event_tx.send(key);
                    },
                );
                let _ = done_tx.send(());
            });
            Self {
                input: Some(File::from(input_write)),
                wake: Some(File::from(wake_write)),
                events,
                done,
                thread: Some(thread),
            }
        }

        fn send(&mut self, bytes: &[u8]) {
            self.input.as_mut().unwrap().write_all(bytes).unwrap();
        }

        fn await_event(&self) -> TerminalKey {
            self.events
                .recv_timeout(JOIN_TIMEOUT)
                .expect("expected an Esc event")
        }

        /// Closes input (EOF), waits for the reader to exit, and returns how
        /// many further events it emitted.
        fn finish(mut self) -> usize {
            drop(self.input.take());
            self.done
                .recv_timeout(JOIN_TIMEOUT)
                .expect("reader did not exit on EOF");
            self.thread.take().unwrap().join().unwrap();
            self.events.try_iter().count()
        }
    }

    #[test]
    fn bare_escape_emits_after_disambiguation_window() {
        let mut harness = Harness::start();
        harness.send(b"\x1b");
        assert_eq!(harness.await_event(), TerminalKey::Esc);
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn ordinary_bytes_never_emit() {
        let mut harness = Harness::start();
        harness.send(b"abc\r\n q");
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn csi_ss3_and_unknown_sequences_never_emit() {
        for sequence in [
            &b"\x1b[A"[..],
            b"\x1b[1;5C",
            b"\x1bOP",
            b"\x1bx",
            b"\x1b[38;2;255;0;0m",
        ] {
            let mut harness = Harness::start();
            harness.send(sequence);
            assert_eq!(harness.finish(), 0, "{sequence:?}");
        }
    }

    #[test]
    fn overlong_csi_is_capped_without_emitting() {
        let mut sequence = b"\x1b[".to_vec();
        sequence.extend(std::iter::repeat_n(b'1', 63));
        assert_eq!(sequence.len(), 65);
        let mut harness = Harness::start();
        harness.send(&sequence);
        // The reader recovers after the cap: a later bare Esc still emits.
        harness.send(b"\x1b");
        assert_eq!(harness.await_event(), TerminalKey::Esc);
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn arrow_then_bare_escape_emits_exactly_once() {
        let mut harness = Harness::start();
        harness.send(b"\x1b[A\x1b");
        assert_eq!(harness.await_event(), TerminalKey::Esc);
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn fresh_escape_inside_csi_reenters_disambiguation() {
        let mut harness = Harness::start();
        harness.send(b"\x1b[1\x1b");
        assert_eq!(harness.await_event(), TerminalKey::Esc);
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn eof_during_disambiguation_exits_without_emitting() {
        let mut harness = Harness::start();
        harness.send(b"\x1b");
        // EOF arrives well inside the 50 ms window and ends the reader
        // without emitting the pending Esc.
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn hangup_exits_cleanly_without_emitting() {
        let harness = Harness::start();
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn wakeup_interrupts_idle_wait() {
        let mut harness = Harness::start();
        harness.wake.as_mut().unwrap().write_all(&[1]).unwrap();
        harness
            .done
            .recv_timeout(JOIN_TIMEOUT)
            .expect("reader did not exit on wakeup");
        harness.thread.take().unwrap().join().unwrap();
        assert_eq!(harness.events.try_iter().count(), 0);
    }
}
