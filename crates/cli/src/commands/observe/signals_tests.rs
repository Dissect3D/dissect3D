use super::*;

#[test]
fn termination_signals_install_inside_a_runtime() {
    let runtime = crate::commands::tokio_runtime();
    runtime.block_on(async {
        assert!(TerminationSignals::install().is_ok());
    });
}

#[cfg(unix)]
#[test]
fn sighup_is_delivered_to_the_listener() {
    let runtime = crate::commands::tokio_runtime();
    runtime.block_on(async {
        let Ok(mut signals) = TerminationSignals::install() else {
            panic!("termination listener must install");
        };
        // SIGHUP is raised to this test process only after the listener is
        // registered, so tokio's handler (not the default terminate action)
        // receives it.
        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        tokio::time::timeout(std::time::Duration::from_secs(5), signals.recv())
            .await
            .expect("SIGHUP was not delivered to TerminationSignals");
    });
}

#[cfg(not(unix))]
#[test]
fn listener_never_fires_without_unix_signals() {
    let runtime = crate::commands::tokio_runtime();
    runtime.block_on(async {
        let Ok(mut signals) = TerminationSignals::install() else {
            panic!("termination listener must install");
        };
        let waited =
            tokio::time::timeout(std::time::Duration::from_millis(100), signals.recv()).await;
        assert!(waited.is_err(), "Windows listener must stay pending");
    });
}
