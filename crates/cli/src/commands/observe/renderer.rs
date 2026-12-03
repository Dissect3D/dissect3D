//! Transport-agnostic observation rendering (`FEAT-06a` `C-02`).
//!
//! The renderer consumes typed [`ObservationEvent`]s and never touches HTTP,
//! so polling (`FEAT-06a`) and SSE (`FEAT-06b`) feed the same stderr display.
//! Every engine-supplied string is escaped per field with
//! [`escape_terminal_field`]; progress is shown only when the engine reports
//! it, and missing progress is never presented as a stall or failure.

use crate::output::{escape_terminal_field, write_stderr_line};
use dissect3d_api::{
    CleanupStatus, ExecutionJobSnapshot, ExecutionJobState, ExecutionJobSummary, JobId,
};

/// Which controls the readiness line advertises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlAnnouncement {
    /// Foreground `run` with interactive `Esc` listening active.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Selected by foreground run once FEAT-06a T-06 activates InteractiveEscGuard"
        )
    )]
    ForegroundEscActive,
    /// Foreground `run` where interactive `Esc` detach is unavailable.
    ForegroundEscUnavailable,
    /// `jobs watch` / `jobs wait`: Ctrl+C only stops observing.
    ObservationOnly,
}

/// One observation update, independent of transport.
pub(crate) enum ObservationEvent<'a> {
    Snapshot(&'a ExecutionJobSnapshot),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Emitted by the FEAT-06a T-05 bounded reconnect loop"
        )
    )]
    Reconnecting {
        job_id: &'a JobId,
        attempt: u32,
        max_attempts: u32,
    },
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Emitted by the FEAT-06a T-05 bounded reconnect loop"
        )
    )]
    Reconnected {
        job_id: &'a JobId,
    },
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Reserved for FEAT-06b SSE replay gap handling")
    )]
    ReplayGap {
        job_id: &'a JobId,
    },
}

/// Deduplication key: a line is emitted only when one of these changes.
#[derive(Clone, Debug, PartialEq)]
struct DisplayKey {
    state: ExecutionJobState,
    phase: String,
    progress: Option<(String, u8)>,
    blockers: Vec<String>,
    cleanup: CleanupStatus,
    cleanup_reason: Option<String>,
    cancel_requested: bool,
    outcome: Option<String>,
}

impl DisplayKey {
    fn of(summary: &ExecutionJobSummary) -> Self {
        Self {
            state: summary.state,
            phase: summary.phase.clone(),
            progress: progress_key(summary),
            blockers: summary.blockers.clone(),
            cleanup: summary.cleanup.status,
            cleanup_reason: summary.cleanup.reason.clone(),
            cancel_requested: summary.cancellation.requested,
            outcome: summary.outcome.as_ref().map(|outcome| outcome.code.clone()),
        }
    }
}

/// Renders the first snapshot as a readiness line and later changes as
/// single-line updates.
pub(crate) struct ObservationRenderer {
    controls: ControlAnnouncement,
    last_key: Option<DisplayKey>,
}

impl ObservationRenderer {
    pub(crate) fn new(controls: ControlAnnouncement) -> Self {
        Self {
            controls,
            last_key: None,
        }
    }

    /// The first-snapshot announcement with status fields and controls.
    pub(crate) fn readiness_line(&self, snapshot: &ExecutionJobSnapshot) -> String {
        let summary = &snapshot.summary;
        let verb = match self.controls {
            ControlAnnouncement::ObservationOnly => "observing",
            ControlAnnouncement::ForegroundEscActive
            | ControlAnnouncement::ForegroundEscUnavailable => "running",
        };
        let controls = match self.controls {
            ControlAnnouncement::ForegroundEscActive => {
                "press Esc to detach (job continues under engine ownership) or Ctrl+C to request cancellation (press Ctrl+C again to stop waiting)"
            }
            ControlAnnouncement::ForegroundEscUnavailable => {
                "interactive Esc detach is unavailable (use `dissect3d run --detach` for non-blocking submission); press Ctrl+C to request cancellation (press Ctrl+C again to stop waiting)"
            }
            ControlAnnouncement::ObservationOnly => {
                "press Ctrl+C to stop observing (job keeps running)"
            }
        };
        format!(
            "{verb} job {} ({}); {controls}",
            escape_terminal_field(summary.job_id.as_str()),
            status_fields(summary, false)
        )
    }

    /// Returns the line to print for `event`, or `None` when nothing changed.
    pub(crate) fn render_event(&mut self, event: ObservationEvent<'_>) -> Option<String> {
        match event {
            ObservationEvent::Snapshot(snapshot) => self.render_snapshot(snapshot),
            ObservationEvent::Reconnecting {
                job_id,
                attempt,
                max_attempts,
            } => Some(format!(
                "job {}: connection interrupted; reconnecting (attempt {attempt}/{max_attempts}); last known state may be stale",
                escape_terminal_field(job_id.as_str())
            )),
            ObservationEvent::Reconnected { job_id } => Some(format!(
                "job {}: reconnected; state refreshed",
                escape_terminal_field(job_id.as_str())
            )),
            ObservationEvent::ReplayGap { job_id } => Some(format!(
                "job {}: event history gap; refreshing from current state",
                escape_terminal_field(job_id.as_str())
            )),
        }
    }

    /// Renders `event` and writes any resulting line to stderr.
    pub(crate) fn emit(&mut self, event: ObservationEvent<'_>) {
        if let Some(line) = self.render_event(event) {
            write_stderr_line(&line);
        }
    }

    fn render_snapshot(&mut self, snapshot: &ExecutionJobSnapshot) -> Option<String> {
        let summary = &snapshot.summary;
        let key = DisplayKey::of(summary);
        let Some(previous) = self.last_key.replace(key.clone()) else {
            return Some(self.readiness_line(snapshot));
        };
        if previous == key {
            return None;
        }
        let blockers_cleared = !previous.blockers.is_empty() && summary.blockers.is_empty();
        let mut line = format!(
            "job {}: {}",
            escape_terminal_field(summary.job_id.as_str()),
            status_fields(summary, blockers_cleared)
        );
        if let Some(outcome) = &summary.outcome {
            line.push_str(&format!(
                " outcome={}",
                escape_terminal_field(&outcome.code)
            ));
        }
        Some(line)
    }
}

fn status_fields(summary: &ExecutionJobSummary, blockers_cleared: bool) -> String {
    let mut fields = format!(
        "state={} phase={} progress={} cancel_requested={} cleanup={}",
        state_label(summary.state),
        phase_label(&summary.phase),
        progress_label(summary),
        summary.cancellation.requested,
        cleanup_label(summary)
    );
    if !summary.blockers.is_empty() {
        let blockers = summary
            .blockers
            .iter()
            .map(|blocker| escape_terminal_field(blocker))
            .collect::<Vec<_>>()
            .join(",");
        fields.push_str(&format!(" blockers=[{blockers}]"));
    } else if blockers_cleared {
        fields.push_str(" blockers=none");
    }
    fields
}

/// Distinguishes model loading from inference so loading is never shown as
/// execution progress.
fn phase_label(phase: &str) -> String {
    match phase {
        "handshake" => "handshake(loading)".to_owned(),
        "loading" => "loading(model-load)".to_owned(),
        "executing" => "executing(inference)".to_owned(),
        other => escape_terminal_field(other),
    }
}

/// Engine-reported `(stage, percent)`, or `None` when progress is absent or
/// outside `0.0..=1.0` (never fabricated).
fn progress_key(summary: &ExecutionJobSummary) -> Option<(String, u8)> {
    let progress = summary.progress.as_ref()?;
    let fraction = progress.fraction;
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return None;
    }
    // `fraction` is finite and in range, so the rounded value is 0..=100.
    let percent = (fraction * 100.0).round().clamp(0.0, 100.0) as u8;
    Some((progress.stage.clone(), percent))
}

fn progress_label(summary: &ExecutionJobSummary) -> String {
    match progress_key(summary) {
        Some((stage, percent)) => format!("{}:{percent}%", escape_terminal_field(&stage)),
        None => "unknown".to_owned(),
    }
}

fn cleanup_label(summary: &ExecutionJobSummary) -> String {
    let status = match summary.cleanup.status {
        CleanupStatus::Pending => "pending",
        CleanupStatus::Confirmed => "confirmed",
        CleanupStatus::Fault => "fault",
    };
    match &summary.cleanup.reason {
        Some(reason) => format!("{status}({})", escape_terminal_field(reason)),
        None => status.to_owned(),
    }
}

fn state_label(state: ExecutionJobState) -> &'static str {
    match state {
        ExecutionJobState::Queued => "queued",
        ExecutionJobState::Running => "running",
        ExecutionJobState::CancelRequested => "cancel_requested",
        ExecutionJobState::Succeeded => "succeeded",
        ExecutionJobState::Partial => "partial",
        ExecutionJobState::Failed => "failed",
        ExecutionJobState::Canceled => "canceled",
        ExecutionJobState::Interrupted => "interrupted",
    }
}

#[cfg(test)]
#[path = "renderer_tests.rs"]
mod tests;
