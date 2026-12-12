//! Public attempt phase and progress shared by execution and the Store.

use std::borrow::Cow;

/// Engine-owned public phases of a running attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptPhase {
    Handshake,
    Loading,
    Executing,
    Stopping,
}
impl AttemptPhase {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Handshake => "handshake",
            Self::Loading => "loading",
            Self::Executing => "executing",
            Self::Stopping => "stopping",
        }
    }
}

/// Known progress: an allowlisted stage and a finite fraction in 0..=1.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct KnownProgress {
    pub(crate) stage: Cow<'static, str>,
    pub(crate) fraction: f64,
}

/// One snapshot the Store may persist.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ObservationUpdate {
    pub(crate) phase: AttemptPhase,
    pub(crate) progress: Option<KnownProgress>,
}

pub(crate) fn safe_stage(stage: &str) -> bool {
    (1..=64).contains(&stage.len())
        && stage
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._".contains(&b))
}
