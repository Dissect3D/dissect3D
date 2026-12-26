//! Bounded reconciliation of abandoned publication allocations and files.

use super::HttpError;
use crate::Store;
use crate::publication::storage::{
    AuditCursor, ReclaimCursor, audit_turn_until, reclaim_turn_until,
};
use dissect3d_platform::OwnedRoot;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

const RECOVERY_INTERVAL: Duration = Duration::from_millis(250);

pub(super) struct PublicationRecovery {
    store: Arc<Store>,
    root: Arc<OwnedRoot>,
}

impl PublicationRecovery {
    pub(super) fn new(store: Arc<Store>, root: Arc<OwnedRoot>) -> Self {
        Self { store, root }
    }

    pub(super) async fn run(
        self,
        mut shutdown: watch::Receiver<Option<Instant>>,
    ) -> Result<(), HttpError> {
        let mut reclaim = ReclaimCursor::default();
        let mut audit = AuditCursor::default();
        loop {
            let store = self.store.clone();
            let root = self.root.clone();
            let turn_shutdown = shutdown.clone();
            // Keep the Store's authority lease in the native task and await
            // every started turn. A filesystem operation already in progress
            // can outlive the deadline, in which case shutdown is unconfirmed.
            (reclaim, audit) = tokio::task::spawn_blocking(move || {
                let stopping =
                    || turn_shutdown.borrow().is_some() || turn_shutdown.has_changed().is_err();
                if !stopping() {
                    let _ = reclaim_turn_until(&store, &root, &mut reclaim, stopping);
                }
                if !stopping()
                    && audit_turn_until(&store, &root, &mut audit, stopping)
                        .is_ok_and(|report| report.exhausted)
                {
                    audit = AuditCursor::default();
                }
                (reclaim, audit)
            })
            .await
            .map_err(|_| HttpError::Store)?;

            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(()),
                _ = tokio::time::sleep(RECOVERY_INTERVAL) => {}
            }
        }
    }
}
