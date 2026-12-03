//! Async termination-signal listener for observation loops (`FEAT-06a`
//! `C-01`).
//!
//! On Unix, `SIGTERM` and `SIGHUP` are received through tokio's signal
//! driver instead of a raw C handler, so the observation loop returns
//! normally and every RAII guard (notably the interactive `Esc` guard that
//! restores terminal mode) runs `Drop`. Receiving a signal never cancels the
//! accepted job. On Windows the listener never fires; console close and
//! logoff are outside this feature's scope.

use crate::commands::CommandError;

/// Pending-until-signalled termination listener.
pub(crate) struct TerminationSignals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
}

impl TerminationSignals {
    /// Registers the listeners. Must be called inside a tokio runtime.
    pub(crate) fn install() -> Result<Self, CommandError> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let terminate = signal(SignalKind::terminate()).map_err(|_| signal_setup_error())?;
            let hangup = signal(SignalKind::hangup()).map_err(|_| signal_setup_error())?;
            Ok(Self { terminate, hangup })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Completes when `SIGTERM` or `SIGHUP` arrives (never on Windows).
    pub(crate) async fn recv(&mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.terminate.recv() => {}
                _ = self.hangup.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(unix)]
fn signal_setup_error() -> CommandError {
    CommandError {
        category: "internal_error",
        message: "Termination signal listener could not be installed",
        exit_code: 19,
        context: None,
    }
}

#[cfg(test)]
#[path = "signals_tests.rs"]
mod tests;
