//! Private, bounded diagnostics and conformance fixture observations.

#[cfg(feature = "test-support")]
use dissect3d_api::JobId;
use serde::{Deserialize, Serialize};
#[cfg(feature = "test-support")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::SyncSender,
};

#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptFact {
    CancelAcknowledged,
    NativeCleanup { confirmed: bool },
    LowestOmittedFace { index: u32 },
    OfflineGuard(OfflineGuard),
    End,
}

/// What the Python adapter host observed about its own offline guard: which
/// offline variables stayed set to `1`, and how many Python socket connects it
/// intercepted. It says nothing about process cleanup or an OS firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfflineGuard {
    pub(crate) hf_hub_offline: bool,
    pub(crate) transformers_offline: bool,
    pub(crate) offline_mode: bool,
    pub(crate) network_denied: bool,
    pub(crate) intercepted: u32,
}

impl OfflineGuard {
    const PREFIX: &[u8] = b"dissect3d-offline-guard ";

    /// The one complete guard line in an attempt's diagnostics. A missing,
    /// repeated, truncated or malformed line is no observation at all.
    pub(crate) fn from_diagnostics(diagnostics: &[u8]) -> Option<Self> {
        let mut lines = diagnostics
            .split_inclusive(|byte| *byte == b'\n')
            .filter_map(|line| line.strip_prefix(Self::PREFIX));
        let line = lines.next()?.strip_suffix(b"\n")?;
        if lines.next().is_some() {
            return None;
        }
        serde_json::from_slice(line).ok()
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptEvidence {
    pub(crate) job_id: JobId,
    pub(crate) attempt_id: String,
    pub(crate) launch_id: [u8; 32],
    pub(crate) fact: AttemptFact,
}

#[cfg(feature = "test-support")]
#[derive(Clone, Debug)]
pub(crate) struct EvidenceObserver {
    pub(crate) sender: SyncSender<AttemptEvidence>,
    pub(crate) lost: Arc<AtomicBool>,
}

#[cfg(feature = "test-support")]
impl EvidenceObserver {
    pub(crate) fn observe(&self, evidence: AttemptEvidence) {
        if self.sender.try_send(evidence).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OfflineGuard;

    const LINE: &str = concat!(
        "dissect3d-offline-guard {\"hf_hub_offline\":true,\"transformers_offline\":false,",
        "\"offline_mode\":true,\"network_denied\":true,\"intercepted\":2}"
    );

    #[test]
    fn only_one_complete_guard_line_is_an_observation() {
        let parse = |text: &str| OfflineGuard::from_diagnostics(text.as_bytes());
        for text in [
            format!("{{}}\nnoise\n{LINE}\n"),
            format!("{LINE}\r\ntrailing"),
        ] {
            let guard = parse(&text).unwrap();
            assert_eq!(
                (guard.transformers_offline, guard.intercepted),
                (false, 2),
                "{text}"
            );
        }
        for text in [
            String::new(),
            LINE.to_owned(),
            format!("{LINE}\n{LINE}\n"),
            format!("x{LINE}\n"),
            format!("{}\n", LINE.replace("2}", "-1}")),
            format!("{}\n", LINE.replace("2}", "2,\"extra\":1}")),
            format!("{}\n", LINE.replace("\"offline_mode\":true,", "")),
        ] {
            assert_eq!(parse(&text), None, "{text}");
        }
    }
}
