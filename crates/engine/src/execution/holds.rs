//! Autonomous recovery of unresolved accelerator holds (FEAT-07b T-05, AC-03,
//! CT-WORKER §5 CR-RM-01, CT-JOB-LIFECYCLE §5 CR-RM-02).
//!
//! A hold is registered only after its native whole-tree verdict is
//! established: by the supervisor's witness when initial reclamation failed,
//! or by restart reconciliation under CT-WORKER §3. The engine then re-probes
//! the hold's own physical GPU, independently of clients and queued work, and
//! offers a qualifying sample to the Store, which alone decides and commits
//! the release. A healthy inventory refresh never releases anything.
//!
//! One task owns every hold and takes one sample at a time through the shared
//! probe slot, so at most one probe is in flight per hold. Each hold is
//! re-probed no sooner than the recovery cooldown (1,000 ms by default)
//! after its registration or its previous probe completed, rotating among
//! ready holds. Each sample has its own bound, the smaller of the reclamation
//! window and the probe timeout, capped by any shutdown deadline. A missed
//! slot, a failed or insufficient sample, or an unestablished Store reply
//! reschedules the hold, which stays held. Shutdown stops the task and any
//! later completion is discarded. Release removes the hold for good.
use super::loaded::LoadedProfile;
use super::shutdown::ShutdownClock;
use crate::CoreError;
use crate::domain::resources::{DeviceSample, SampledMemory, memory_has_reclaimed};
use crate::resources::{DeviceSelector, ResourceMonitor};
use crate::store::allocations::{AllocationGrant, AllocationId};
use crate::store::cleanup::{AttemptRef, CleanupEvidence};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};

/// What an unresolved hold belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HoldTarget {
    /// A job attempt's grant: released with the job's cleanup revision.
    Job(AttemptRef),
    /// A standalone idle grant: released by an allocation-only write.
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "only the explicit execution host recovers idle grants"
        )
    )]
    Standalone(AllocationId),
}

/// One allocation whose native cleanup is established and whose memory
/// evidence is still missing.
#[derive(Clone, Debug)]
pub(crate) struct UnresolvedHold {
    pub(crate) target: HoldTarget,
    /// The established native verdict a qualifying sample is attached to.
    pub(crate) evidence: CleanupEvidence,
    pub(crate) grant: AllocationGrant,
    /// Free bytes of the sealed occupied anchor, if one was sealed.
    pub(crate) occupied_free: Option<u64>,
    /// The recorded reclamation fault, if any.
    pub(crate) reason: Option<String>,
    /// The loaded profile, when restart reconstructs the projection.
    pub(crate) profile: Option<LoadedProfile>,
}

impl UnresolvedHold {
    /// The device to sample: the grant's physical GPU wherever it is now.
    fn selector(&self) -> DeviceSelector {
        self.grant.physical_id.clone().map_or_else(
            || DeviceSelector::Ordinal(self.grant.device_id.clone()),
            DeviceSelector::Physical,
        )
    }
    /// The same convergence rule the Store applies when it commits. A
    /// sample of another GPU, another total, or an unrelated memory model
    /// never qualifies; the Store rechecks every field.
    pub(crate) fn qualifies(&self, sample: &DeviceSample) -> bool {
        if sample.started < self.evidence.confirmed_at() {
            return false;
        }
        match (&sample.memory, self.grant.baseline, &self.grant.physical_id) {
            (
                SampledMemory::Discrete {
                    physical_id,
                    total_bytes,
                    free_bytes,
                },
                Some((total, baseline)),
                Some(granted),
            ) => {
                physical_id == granted
                    && *total_bytes == total
                    && free_bytes <= total_bytes
                    && memory_has_reclaimed(
                        total,
                        baseline,
                        *free_bytes,
                        self.occupied_free.zip(self.grant.tracked_bytes),
                    )
            }
            (SampledMemory::Unified, None, None) => sample.device_id == self.grant.device_id,
            _ => false,
        }
    }
}

/// Holds handed to the recovery task. Registration never blocks and never
/// drops a hold.
#[derive(Debug, Default)]
pub(crate) struct HoldQueue {
    pending: Mutex<Vec<UnresolvedHold>>,
    notify: Notify,
}
impl HoldQueue {
    pub(crate) fn register(&self, hold: UnresolvedHold) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(hold);
        self.notify.notify_one();
    }
    fn take(&self) -> Vec<UnresolvedHold> {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The Store write that settles one hold with a qualifying sample.
pub(crate) trait HoldSettlement: Send + Sync + 'static {
    /// Commit the release, or confirm it was already committed. `Conflict`
    /// means the Store refused the evidence; nothing was written.
    fn settle_hold(
        &self,
        hold: &UnresolvedHold,
        sample: DeviceSample,
        deadline: Instant,
    ) -> Result<(), CoreError>;
}

/// Run until shutdown begins. Released holds are sent on `released` after
/// their Store commit, so the controller can clear the projection and wake
/// eligible work.
pub(crate) async fn run<S: HoldSettlement + ?Sized>(
    queue: Arc<HoldQueue>,
    resources: Arc<ResourceMonitor>,
    store: Arc<S>,
    clock: Arc<ShutdownClock>,
    released: mpsc::UnboundedSender<UnresolvedHold>,
) {
    let policy = resources.policy();
    let cooldown = Duration::from_millis(policy.recovery_probe_cooldown_ms);
    let window = Duration::from_millis(policy.reclamation_timeout_ms.min(policy.probe_timeout_ms));
    let mut holds: VecDeque<(UnresolvedHold, tokio::time::Instant)> = VecDeque::new();
    loop {
        for hold in queue.take() {
            // One entry per allocation; a repeat registration changes nothing.
            if !holds.iter().any(|(held, _)| held.target == hold.target) {
                holds.push_back((hold, tokio::time::Instant::now() + cooldown));
            }
        }
        let next = holds.iter().map(|(_, at)| *at).min();
        tokio::select! {
            biased;
            _ = clock.started() => return,
            () = queue.notify.notified() => continue,
            () = async {
                if let Some(at) = next {
                    tokio::time::sleep_until(at).await;
                }
            }, if next.is_some() => {}
        }
        // The first ready hold in rotation order; it goes to the back after.
        let now = tokio::time::Instant::now();
        let Some(index) = holds.iter().position(|(_, at)| *at <= now) else {
            continue;
        };
        let Some((hold, _)) = holds.remove(index) else {
            continue;
        };
        let deadline = clock.cap_deadline(Instant::now() + window);
        let selector = hold.selector();
        let sample = tokio::select! {
            biased;
            _ = clock.started() => return,
            sample = resources.fresh_sample(&selector, deadline) => sample,
        };
        // A completion after shutdown began is no evidence.
        if clock.deadline().is_some() {
            return;
        }
        let settled = match sample {
            Ok(sample) if hold.qualifies(&sample) => {
                let store = Arc::clone(&store);
                let offered = hold.clone();
                tokio::task::spawn_blocking(move || store.settle_hold(&offered, sample, deadline))
                    .await
                    .unwrap_or(Err(CoreError::StoreUnavailable))
            }
            _ => Err(CoreError::Conflict),
        };
        match settled {
            Ok(()) => {
                let _ = released.send(hold);
            }
            // Refused, failed or ambiguous: the hold stays and is retried;
            // a committed release answers a retry as already settled.
            Err(_) => holds.push_back((hold, tokio::time::Instant::now() + cooldown)),
        }
    }
}

#[cfg(test)]
#[path = "holds_tests.rs"]
mod tests;
