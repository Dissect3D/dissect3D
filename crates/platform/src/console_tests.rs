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

fn recorded_arm() -> (ArmCallback, std::sync::mpsc::Receiver<ArmResult>) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let callback: ArmCallback = Box::new(move |result| {
        let _ = sender.send(result);
    });
    (callback, receiver)
}

#[test]
fn arming_request_is_one_shot_and_taken_once() {
    let slot = ArmSlot::default();
    let (first, acknowledged) = recorded_arm();
    assert!(slot.request(first, || true).is_ok());
    let (second, _) = recorded_arm();
    assert_eq!(
        slot.request(second, || true),
        Err(EscUnavailableReason::SetupFailed)
    );
    let taken = slot.take().expect("pending request");
    assert!(slot.take().is_none());
    let boundary = Instant::now();
    taken(Ok(boundary));
    assert_eq!(acknowledged.try_recv(), Ok(Ok(boundary)));
    let (late, _) = recorded_arm();
    assert!(slot.request(late, || true).is_err());
}

#[test]
fn closing_the_reader_fails_a_pending_request_and_refuses_later_ones() {
    let slot = ArmSlot::default();
    let (pending, acknowledged) = recorded_arm();
    slot.request(pending, || true).unwrap();
    slot.close();
    assert_eq!(
        acknowledged.try_recv(),
        Ok(Err(EscUnavailableReason::SetupFailed))
    );
    let (late, late_ack) = recorded_arm();
    assert!(slot.request(late, || true).is_err());
    assert!(late_ack.try_recv().is_err());
}

#[test]
fn a_failed_wakeup_leaves_the_slot_unrequested() {
    let slot = ArmSlot::default();
    let (callback, _) = recorded_arm();
    assert!(slot.request(callback, || false).is_err());
    assert!(slot.take().is_none());
    let (retry, _) = recorded_arm();
    assert!(slot.request(retry, || true).is_ok());
}

#[test]
fn sequence_tracker_marks_partial_escape_sequences() {
    let feed = |bytes: &[u8]| {
        let mut tracker = SequenceTracker::default();
        for &byte in bytes {
            tracker.feed(byte);
        }
        tracker
    };
    assert!(!feed(b"abc").is_partial());
    assert!(feed(b"\x1b").is_partial());
    assert!(feed(b"\x1b[").is_partial());
    assert!(feed(b"\x1b[1;5").is_partial());
    assert!(!feed(b"\x1b[A").is_partial());
    assert!(feed(b"\x1bO").is_partial());
    assert!(!feed(b"\x1bOP").is_partial());
    assert!(!feed(b"\x1bx").is_partial());
    // A fresh `ESC` inside a sequence restarts it, as in the classifier.
    assert!(feed(b"\x1b[1\x1b").is_partial());
    // Overlong CSI ends at the classifier's cap.
    let mut overlong = vec![0x1B, b'['];
    overlong.extend(std::iter::repeat_n(b'1', SequenceTracker::MAX_CSI_BYTES));
    assert!(!feed(&overlong).is_partial());
}

#[cfg(unix)]
mod unix_arming {
    use super::super::unix::{ReaderInput, pipe_cloexec, run_reader};
    use super::{ArmResult, ArmSlot, EscUnavailableReason, TerminalKey};
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    const WAIT: Duration = Duration::from_secs(5);

    struct Harness {
        input: Option<File>,
        wake: Option<File>,
        arm: Arc<ArmSlot>,
        events: mpsc::Receiver<Instant>,
        done: mpsc::Receiver<()>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Harness {
        fn start() -> Self {
            Self::with_foreground_check(|| Ok(()))
        }

        fn with_foreground_check(
            foreground: impl Fn() -> Result<(), EscUnavailableReason> + Send + 'static,
        ) -> Self {
            let (input_read, input_write) = pipe_cloexec().unwrap();
            let (wake_read, wake_write) = pipe_cloexec().unwrap();
            let arm = Arc::new(ArmSlot::default());
            let reader_arm = Arc::clone(&arm);
            let (event_tx, events) = mpsc::channel();
            let (done_tx, done) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                let input_read: OwnedFd = input_read;
                let wake_read: OwnedFd = wake_read;
                run_reader(
                    ReaderInput {
                        poll_fd: input_read.as_raw_fd(),
                        read_fd: input_read.as_raw_fd(),
                    },
                    wake_read.as_raw_fd(),
                    &reader_arm,
                    foreground,
                    move |TerminalKey::Esc { observed_at }| {
                        let _ = event_tx.send(observed_at);
                    },
                );
                reader_arm.close();
                drop(wake_read);
                let _ = done_tx.send(());
            });
            Self {
                input: Some(File::from(input_write)),
                wake: Some(File::from(wake_write)),
                arm,
                events,
                done,
                thread: Some(thread),
            }
        }

        fn send(&mut self, bytes: &[u8]) {
            self.input.as_mut().unwrap().write_all(bytes).unwrap();
        }

        fn request_arm(&self) -> mpsc::Receiver<ArmResult> {
            let (sender, acknowledged) = mpsc::channel();
            let mut wake = self.wake.as_ref().unwrap();
            self.arm
                .request(
                    Box::new(move |result| {
                        let _ = sender.send(result);
                    }),
                    || wake.write_all(&[1]).is_ok(),
                )
                .unwrap();
            acknowledged
        }

        fn finish(mut self) -> usize {
            drop(self.input.take());
            drop(self.wake.take());
            self.done.recv_timeout(WAIT).expect("reader did not exit");
            self.thread.take().unwrap().join().unwrap();
            self.events.try_iter().count()
        }
    }

    #[test]
    fn disarmed_reader_consumes_escape_without_emitting() {
        let mut harness = Harness::start();
        harness.send(b"\x1b");
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn arming_retires_queued_escape_and_only_a_fresh_escape_emits() {
        let mut harness = Harness::start();
        // The old key is still unread in the queue when arming is requested.
        harness.send(b"\x1b");
        let acknowledged = harness.request_arm();
        let boundary = acknowledged
            .recv_timeout(WAIT)
            .expect("arming acknowledgment")
            .expect("armed");
        assert!(
            harness
                .events
                .recv_timeout(Duration::from_millis(150))
                .is_err()
        );
        harness.send(b"\x1b");
        let observed_at = harness.events.recv_timeout(WAIT).expect("fresh Esc");
        assert!(observed_at > boundary);
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn a_split_sequence_tail_after_arming_is_not_a_bare_escape() {
        let mut harness = Harness::start();
        harness.send(b"\x1b[1;");
        let acknowledged = harness.request_arm();
        acknowledged.recv_timeout(WAIT).unwrap().unwrap();
        harness.send(b"5A");
        std::thread::sleep(Duration::from_millis(150));
        assert!(harness.events.try_recv().is_err());
        harness.send(b"\x1b");
        harness.events.recv_timeout(WAIT).expect("fresh Esc");
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn loss_of_foreground_ownership_refuses_arming() {
        let harness =
            Harness::with_foreground_check(|| Err(EscUnavailableReason::BackgroundProcessGroup));
        assert_eq!(
            harness.request_arm().recv_timeout(WAIT).unwrap(),
            Err(EscUnavailableReason::BackgroundProcessGroup)
        );
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn closing_input_before_arming_fails_the_acknowledgment() {
        let mut harness = Harness::start();
        drop(harness.input.take());
        harness
            .done
            .recv_timeout(WAIT)
            .expect("reader exits on EOF");
        let (sender, acknowledged) = mpsc::channel::<ArmResult>();
        let refused = harness.arm.request(
            Box::new(move |result| {
                let _ = sender.send(result);
            }),
            || true,
        );
        assert_eq!(refused, Err(EscUnavailableReason::SetupFailed));
        assert!(acknowledged.try_recv().is_err());
        harness.thread.take().unwrap().join().unwrap();
    }

    #[test]
    fn shutdown_while_arming_fails_the_acknowledgment() {
        let mut harness = Harness::start();
        // A continuous partial sequence keeps retirement busy until the
        // guard closes the wake pipe.
        harness.send(b"\x1b[");
        let acknowledged = harness.request_arm();
        drop(harness.wake.take());
        let result = acknowledged.recv_timeout(WAIT).expect("acknowledgment");
        // Either the request was serviced before the hangup or it failed.
        if let Err(reason) = result {
            assert_eq!(reason, EscUnavailableReason::SetupFailed);
        }
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn retirement_that_never_reaches_a_quiet_queue_fails_at_its_bound() {
        let mut harness = Harness::start();
        let mut writer = harness.input.take().unwrap();
        let (stop_tx, stop) = mpsc::channel::<()>();
        let flood = std::thread::spawn(move || {
            while stop.try_recv().is_err() {
                if writer.write_all(&[b'x'; 512]).is_err() {
                    return;
                }
            }
        });
        // Let the flood fill the pipe so the queue is never observed empty.
        std::thread::sleep(Duration::from_millis(100));
        let acknowledged = harness.request_arm();
        let result = acknowledged.recv_timeout(WAIT).expect("acknowledgment");
        assert_eq!(result, Err(EscUnavailableReason::SetupFailed));
        let _ = stop_tx.send(());
        flood.join().unwrap();
        assert_eq!(harness.finish(), 0);
    }
}

#[cfg(unix)]
mod unix_reader {
    use super::super::unix::{ReaderInput, pipe_cloexec, run_escape_reader};
    use super::TerminalKey;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const DISAMBIGUATE_MS: i32 = 50;
    const JOIN_TIMEOUT: Duration = Duration::from_secs(5);

    struct Harness {
        input: Option<File>,
        wake: Option<File>,
        events: mpsc::Receiver<(TerminalKey, Instant)>,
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
                    ReaderInput {
                        poll_fd: input_read.as_raw_fd(),
                        read_fd: input_read.as_raw_fd(),
                    },
                    wake_read.as_raw_fd(),
                    DISAMBIGUATE_MS,
                    move |key| {
                        let _ = event_tx.send((key, Instant::now()));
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

        fn await_event(&self) -> (Instant, Instant) {
            let (TerminalKey::Esc { observed_at }, emitted_at) = self
                .events
                .recv_timeout(JOIN_TIMEOUT)
                .expect("expected an Esc event");
            (observed_at, emitted_at)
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
        let (observed_at, emitted_at) = harness.await_event();
        assert!(emitted_at.duration_since(observed_at) >= Duration::from_millis(45));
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
        harness.await_event();
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn arrow_then_bare_escape_emits_exactly_once() {
        let mut harness = Harness::start();
        harness.send(b"\x1b[A\x1b");
        harness.await_event();
        assert_eq!(harness.finish(), 0);
    }

    #[test]
    fn fresh_escape_inside_csi_reenters_disambiguation() {
        let mut harness = Harness::start();
        harness.send(b"\x1b[1\x1b");
        harness.await_event();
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
