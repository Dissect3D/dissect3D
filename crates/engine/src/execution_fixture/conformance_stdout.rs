//! Opt-in private test-host pipe. The worker receives separate native control
//! and diagnostic streams and never inherits the test host's stdout.

use crate::domain::conformance::{AttemptEvidence, AttemptFact, EvidenceObserver};
use serde_json::json;
use std::io::{self, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, sync_channel},
};
use std::time::{Duration, Instant};

const RECORDS_MAX: usize = 4;
const RECORD_BYTES_MAX: usize = 512;

pub(crate) fn observe_one_attempt() -> EvidenceObserver {
    let (sender, receiver) = sync_channel(RECORDS_MAX);
    let lost = Arc::new(AtomicBool::new(false));
    let monitor_lost = lost.clone();
    // The collector can consume at most 2 KiB. It is independent of Tokio
    // and uses non-blocking sends on the producer path. A disconnected or
    // stalled reader cannot delay the engine or produce complete evidence.
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        let _ = write_attempt(&receiver, &monitor_lost, io::stdout().lock(), deadline);
    });
    EvidenceObserver { sender, lost }
}

fn write_attempt(
    records: &Receiver<AttemptEvidence>,
    lost: &AtomicBool,
    mut pipe: impl Write,
    deadline: Instant,
) -> io::Result<()> {
    let mut scope = None;
    for ordinal in 1..=RECORDS_MAX {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(record) = records.recv_timeout(remaining) else {
            break;
        };
        let key = (record.job_id, record.attempt_id, record.launch_id);
        if scope.get_or_insert_with(|| key.clone()) != &key {
            break;
        }
        let launch_id: String = key.2.iter().map(|byte| format!("{byte:02x}")).collect();
        let fact = match record.fact {
            AttemptFact::CancelAcknowledged => json!({"kind": "cancel_acknowledged"}),
            AttemptFact::NativeCleanup { confirmed } => {
                json!({"kind": "native_cleanup", "confirmed": confirmed})
            }
            AttemptFact::LowestOmittedFace { index } => {
                json!({"kind": "lowest_omitted_face", "index": index})
            }
            AttemptFact::OfflineGuard(guard) => json!({
                "kind": "offline_guard",
                "environment": {
                    "HF_HUB_OFFLINE": guard.hf_hub_offline,
                    "TRANSFORMERS_OFFLINE": guard.transformers_offline,
                    "DISSECT3D_OFFLINE_MODE": guard.offline_mode,
                    "DISSECT3D_NETWORK_DENIED": guard.network_denied,
                },
                "intercepted": guard.intercepted,
            }),
            AttemptFact::End => json!({"kind": "end", "complete": !lost.load(Ordering::Acquire)}),
        };
        let row = json!({
            "version": "1.0",
            "job_id": key.0,
            "attempt_id": key.1,
            "launch_id": launch_id,
            "ordinal": ordinal,
            "fact": fact,
        });
        let mut encoded = serde_json::to_vec(&row).map_err(io::Error::other)?;
        encoded.push(b'\n');
        if encoded.len() > RECORD_BYTES_MAX {
            break;
        }
        pipe.write_all(&encoded)?;
        pipe.flush()?;
        if record.fact == AttemptFact::End {
            break;
        }
    }
    Ok(())
}
