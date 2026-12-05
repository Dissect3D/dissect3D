//! Private, bounded observations used only by the explicit conformance host.

use dissect3d_api::JobId;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::SyncSender,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptFact {
    CancelAcknowledged,
    NativeCleanup { confirmed: bool },
    LowestOmittedFace { index: u32 },
    End,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptEvidence {
    pub(crate) job_id: JobId,
    pub(crate) attempt_id: String,
    pub(crate) launch_id: [u8; 32],
    pub(crate) fact: AttemptFact,
}

#[derive(Clone, Debug)]
pub(crate) struct EvidenceObserver {
    pub(crate) sender: SyncSender<AttemptEvidence>,
    pub(crate) lost: Arc<AtomicBool>,
}

impl EvidenceObserver {
    pub(crate) fn observe(&self, evidence: AttemptEvidence) {
        if self.sender.try_send(evidence).is_err() {
            self.lost.store(true, Ordering::Release);
        }
    }
}
