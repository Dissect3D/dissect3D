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

/// Retains a native Ctrl+C subscription across successive awaits.
pub(crate) struct CtrlCListener {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
    #[cfg(windows)]
    signal: tokio::signal::windows::CtrlC,
}

impl CtrlCListener {
    pub(crate) fn install() -> Result<Self, CommandError> {
        #[cfg(unix)]
        {
            let signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|_| CommandError {
                    category: "internal_error",
                    message: "Failed to install interrupt signal handler",
                    exit_code: 19,
                    context: None,
                })?;
            Ok(Self { signal })
        }
        #[cfg(windows)]
        {
            let signal = tokio::signal::windows::ctrl_c().map_err(|_| CommandError {
                category: "internal_error",
                message: "Failed to install console interrupt handler",
                exit_code: 19,
                context: None,
            })?;
            Ok(Self { signal })
        }
    }

    pub(crate) async fn recv(&mut self) {
        let _ = self.signal.recv().await;
    }
}

/// A single native subscription can follow a command across observation phases.
pub(crate) struct ObservationSignals {
    pub(crate) ctrl_c: CtrlCListener,
    pub(crate) terminate: TerminationSignals,
}

impl ObservationSignals {
    pub(crate) fn install() -> Result<Self, CommandError> {
        let _ = dissect3d_platform::enable_console_ctrl_c();
        Ok(Self {
            ctrl_c: CtrlCListener::install()?,
            terminate: TerminationSignals::install()?,
        })
    }

    pub(crate) async fn interrupted(&mut self) {
        tokio::select! {
            () = self.ctrl_c.recv() => {}
            () = self.terminate.recv() => {}
        }
    }
}

#[cfg(test)]
#[path = "signals_tests.rs"]
mod tests;
