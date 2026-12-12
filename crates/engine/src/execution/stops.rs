//! Stop handles registered before launching a worker.

use crate::domain::attempt_outcome::StopIntent;
use crate::store::execution::DispatchRecord;
use dissect3d_api::JobId;
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::watch;

/// Stop handles of running attempts, keyed by attempt ID.
#[derive(Default)]
pub(crate) struct StopRegistry(Mutex<HashMap<String, (JobId, watch::Sender<StopIntent>)>>);
impl StopRegistry {
    /// Register before launch; `None` if this attempt is already registered.
    pub(super) fn register(&self, record: &DispatchRecord) -> Option<watch::Receiver<StopIntent>> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&record.attempt_id) {
            return None;
        }
        let (sender, receiver) = watch::channel(StopIntent::Continue);
        map.insert(record.attempt_id.clone(), (record.job_id.clone(), sender));
        Some(receiver)
    }
    pub(super) fn remove(&self, attempt_id: &str) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(attempt_id);
    }
    /// Deliver a committed stop intent to the job's running attempt. The
    /// first intent stays; returns whether an attempt was registered.
    pub(crate) fn signal(&self, job_id: &JobId, intent: StopIntent) -> bool {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        for (job, sender) in map.values() {
            if job == job_id {
                found = true;
                sender.send_if_modified(|current| {
                    let first = *current == StopIntent::Continue && intent != StopIntent::Continue;
                    if first {
                        *current = intent;
                    }
                    first
                });
            }
        }
        found
    }
    /// Deliver an engine-wide stop intent to every registered attempt; each
    /// keeps an earlier intent (a user cancellation stays a cancellation).
    pub(super) fn signal_all(&self, intent: StopIntent) {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for (_, sender) in map.values() {
            sender.send_if_modified(|current| {
                let first = *current == StopIntent::Continue && intent != StopIntent::Continue;
                if first {
                    *current = intent;
                }
                first
            });
        }
    }
    #[cfg(feature = "test-support")]
    pub(super) fn has_job(&self, job_id: &JobId) -> bool {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.values().any(|(job, _)| job == job_id)
    }
}
