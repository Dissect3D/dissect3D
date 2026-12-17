use super::*;

#[test]
fn a_shutdown_deadline_caps_a_pipe_drain_already_in_progress() {
    let (entered, begin_shutdown) = mpsc::sync_channel(1);
    let (_stdout, drain) = mpsc::channel::<Captured>();
    let deadline = std::sync::OnceLock::new();
    std::thread::scope(|scope| {
        let deadline_ref = &deadline;
        let waiter = scope.spawn(move || {
            let entered = std::cell::Cell::new(Some(entered));
            let shutdown = || {
                if let Some(entered) = entered.take() {
                    entered.send(()).unwrap();
                }
                deadline_ref.get().copied()
            };
            Cleanup::new(Cancellation::Shutdown(&shutdown)).wait(&drain)
        });
        begin_shutdown.recv_timeout(Duration::from_secs(1)).unwrap();
        let shutdown = Instant::now() + Duration::from_millis(50);
        deadline.set(shutdown).unwrap();
        assert!(matches!(
            waiter.join().unwrap(),
            Err(RecvTimeoutError::Timeout)
        ));
        assert!(Instant::now() < shutdown + Duration::from_millis(500));
    });
}

#[test]
fn an_expired_cleanup_budget_cannot_confirm_a_buffered_pipe() {
    let deadline = || Some(Instant::now());
    let cleanup = Cleanup::new(Cancellation::Shutdown(&deadline));
    let (send, receive) = mpsc::channel();
    send.send(()).unwrap();
    assert!(matches!(
        cleanup.wait(&receive),
        Err(RecvTimeoutError::Timeout)
    ));
}

#[test]
fn legacy_drain_preserves_its_grace_and_buffered_result_handling() {
    let cleanup = Cleanup {
        deadline: Instant::now(),
        shutdown: Cancellation::None,
    };
    let (send, receive) = mpsc::channel();
    send.send(()).unwrap();
    assert_eq!(cleanup.wait(&receive), Ok(()));
    assert!(cleanup.next_phase().remaining() > Duration::ZERO);
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FailureAt {
    JobSetup,
    BeforeCreate,
    AfterCreate,
}

#[cfg(windows)]
thread_local! {
    static FAILURE_AT: std::cell::Cell<Option<FailureAt>> = const { std::cell::Cell::new(None) };
}

#[cfg(windows)]
pub(super) fn inject_failure(stage: FailureAt) -> Result<(), ProbeError> {
    if FAILURE_AT.get() != Some(stage) {
        return Ok(());
    }
    let error = match stage {
        FailureAt::JobSetup => ProbeError::ContainmentFailed("injected probe job setup failure"),
        FailureAt::BeforeCreate | FailureAt::AfterCreate => {
            ProbeError::IoFailed(io::Error::from(io::ErrorKind::Other))
        }
    };
    Err(error)
}

#[cfg(windows)]
#[test]
fn windows_probe_error_carries_child_cleanup_evidence() {
    let command = ProbeCommand {
        executable: std::env::current_exe().unwrap(),
        // The test child can exit harmlessly even if it is resumed unexpectedly.
        args: vec!["--list".into()],
        env: std::env::var_os("SystemRoot")
            .map(|root| vec![("SystemRoot".into(), root)])
            .unwrap_or_default(),
        timeout: Duration::from_secs(3),
        max_stdout_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
        max_stderr_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
    };

    for (stage, expected_cleanup) in [
        (FailureAt::JobSetup, true),
        (FailureAt::BeforeCreate, true),
        (FailureAt::AfterCreate, false),
    ] {
        FAILURE_AT.set(Some(stage));
        let result = command.run_until_shutdown(|| None);
        FAILURE_AT.set(None);

        let ProbeRunError {
            error,
            cleanup_confirmed,
        } = result.unwrap_err();
        match stage {
            FailureAt::JobSetup => assert!(matches!(
                error,
                ProbeError::ContainmentFailed("injected probe job setup failure")
            )),
            FailureAt::BeforeCreate | FailureAt::AfterCreate => assert!(matches!(
                error,
                ProbeError::IoFailed(ref error) if error.kind() == io::ErrorKind::Other
            )),
        }
        assert_eq!(cleanup_confirmed, expected_cleanup, "{stage:?}");
    }
}
