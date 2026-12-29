use super::read_license_until_interrupted;
use std::time::Duration;

#[test]
fn interrupt_returns_while_license_input_is_pending() {
    let runtime = crate::commands::tokio_runtime();
    let (reading, started) = tokio::sync::oneshot::channel();
    let (release, pending) = std::sync::mpsc::channel::<()>();
    let error = runtime.block_on(async {
        let read = move || {
            assert!(reading.send(()).is_ok());
            let _ = pending.recv();
            Ok(())
        };
        let interrupt = async { assert!(started.await.is_ok()) };
        tokio::time::timeout(
            Duration::from_secs(5),
            read_license_until_interrupted(read, interrupt),
        )
        .await
        .expect("interrupt should stop waiting for license input")
        .expect_err("pending input cannot accept a license")
    });
    drop(release);
    assert_eq!((error.category, error.exit_code), ("interrupted", 18));
}
