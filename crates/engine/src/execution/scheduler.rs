//! One central dispatch turn.
//!
//! Queue order is acceptance sequence among currently eligible jobs. The turn
//! reads queued jobs oldest first in bounded pages and asks the caller's
//! eligibility check about each:
//! - A blocked job keeps its place and never reaches the reservation
//!   transaction.
//! - A ready job is offered to the Store with its exact captured revision,
//!   resolution and complete resource set. The Store reserves that whole set
//!   atomically or refuses: `Busy` defers the job to a later turn.
//!   `Conflict`/`NotFound` skip a stale candidate, for example a job canceled
//!   before dispatch.
//! - An error that may hide a committed dispatch is never guessed. The
//!   identical request is replayed once, and only a returned record settles
//!   it: the Store's duplicate path returns the live attempt, or the replay
//!   dispatches exactly once if nothing committed. Any refusal stays
//!   uncertain, because a COMMIT that landed but reported an error never
//!   reached the Store's live set and its replay answers `Conflict` (or `Busy`
//!   while stopping). The turn then stops and reports the job.
//!
//! The SQLite queue is authoritative; the turn keeps no queue of its own. It
//! is driven by one controller, so a returned record is launched once. Unlike
//! a head-of-line scheduler, a blocked oldest job does not hold back eligible
//! work behind it, and nothing is retried automatically.
use crate::CoreError;
use crate::domain::preparation::{
    DispatchReadiness, DispatchReadinessWitness, StoredReadinessScope,
};
use crate::domain::resources::vram_is_insufficient;
use crate::execution::loaded::{DeviceUsage, LoadedWorkers};
use crate::preparation::HostSource;
use crate::resources::{DeviceDispatchState, ResourceMonitor};
use crate::store::allocations::{DispatchEvidence, physical_reservation_key};
use crate::store::execution::{CANDIDATE_PAGE, DispatchRecord, DispatchRequest, QueuedCandidate};
use dissect3d_api::JobId;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// The Store operations a dispatch turn needs.
pub(crate) trait DispatchStore {
    fn queued_candidates(
        &self,
        after_sequence: i64,
        limit: usize,
    ) -> Result<Vec<QueuedCandidate>, CoreError>;
    fn dispatch(&self, request: DispatchRequest) -> Result<DispatchRecord, CoreError>;
    fn dispatch_with_evidence(
        &self,
        _request: DispatchRequest,
        _evidence: DispatchEvidence,
    ) -> Result<DispatchRecord, CoreError> {
        Err(CoreError::Conflict)
    }
    fn dispatch_managed(
        &self,
        _request: DispatchRequest,
        _evidence: Option<Box<DispatchEvidence>>,
        _witness: Arc<DispatchReadinessWitness>,
    ) -> Result<DispatchRecord, CoreError> {
        Err(CoreError::Conflict)
    }
}

impl DispatchStore for crate::Store {
    fn queued_candidates(
        &self,
        after_sequence: i64,
        limit: usize,
    ) -> Result<Vec<QueuedCandidate>, CoreError> {
        crate::Store::queued_candidates(self, after_sequence, limit)
    }
    fn dispatch(&self, request: DispatchRequest) -> Result<DispatchRecord, CoreError> {
        self.dispatch_attempt(request)
    }
    fn dispatch_with_evidence(
        &self,
        request: DispatchRequest,
        evidence: DispatchEvidence,
    ) -> Result<DispatchRecord, CoreError> {
        self.dispatch_attempt_with_evidence(request, evidence)
    }
    fn dispatch_managed(
        &self,
        request: DispatchRequest,
        evidence: Option<Box<DispatchEvidence>>,
        witness: Arc<DispatchReadinessWitness>,
    ) -> Result<DispatchRecord, CoreError> {
        self.dispatch_managed_attempt(request, evidence, witness)
    }
}

/// The caller's verdict on one queued job, from verified prepared support,
/// readiness and input facts held outside the Store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Eligibility {
    /// Executable now, needing exactly this resource set.
    Ready { resources: Vec<String> },
    /// A fresh accelerator observation for this dispatch only.
    #[cfg(feature = "test-support")]
    Observed(Box<DispatchEvidence>),
    Managed {
        resources: Vec<String>,
        evidence: Option<Box<DispatchEvidence>>,
        witness: Arc<DispatchReadinessWitness>,
    },
    /// The shared shutdown barrier ended this turn.
    Stopping,
    /// Not executable now, with a safe blocker code; nothing is reserved.
    Blocked(&'static str),
}

/// What one turn did. Records in `dispatched` are committed attempts that
/// the caller must supervise; none is ever dropped.
#[derive(Debug, Default)]
pub(crate) struct DispatchTurn {
    pub(crate) dispatched: Vec<DispatchRecord>,
    pub(crate) blocked: Vec<(JobId, &'static str)>,
    /// Ready, but the Store deferred dispatch with `Busy`.
    pub(crate) waiting: Vec<JobId>,
    /// A dispatch whose commit could not be established.
    pub(crate) uncertain: Option<JobId>,
    /// Why the turn ended early, if it did.
    pub(crate) stopped: Option<CoreError>,
}

/// Whether a dispatch error may hide a committed attempt.
fn may_have_committed(error: CoreError) -> bool {
    matches!(error, CoreError::StoreUnavailable)
}

/// Run one turn, dispatching at most `max_dispatch` attempts.
pub(crate) fn dispatch_turn(
    store: &impl DispatchStore,
    eligibility: impl Fn(&QueuedCandidate) -> Eligibility,
    max_dispatch: usize,
) -> DispatchTurn {
    let mut turn = DispatchTurn::default();
    let mut after = 0;
    while turn.dispatched.len() < max_dispatch {
        let page = match store.queued_candidates(after, CANDIDATE_PAGE) {
            Ok(page) => page,
            Err(error) => {
                turn.stopped = Some(error);
                return turn;
            }
        };
        let Some(last) = page.last() else {
            return turn;
        };
        after = last.acceptance_sequence;
        for candidate in page {
            if turn.dispatched.len() >= max_dispatch {
                return turn;
            }
            let (resources, evidence, witness) = if !candidate.storage_verified {
                turn.blocked
                    .push((candidate.job_id, "storage_integrity_fault"));
                continue;
            } else {
                match eligibility(&candidate) {
                    Eligibility::Ready { resources } => (resources, None, None),
                    #[cfg(feature = "test-support")]
                    Eligibility::Observed(evidence) => (
                        vec![evidence.sample.device_id.clone()],
                        Some(evidence),
                        None,
                    ),
                    Eligibility::Managed {
                        resources,
                        evidence,
                        witness,
                    } => (resources, evidence, Some(witness)),
                    Eligibility::Stopping => return turn,
                    Eligibility::Blocked(code) => {
                        turn.blocked.push((candidate.job_id, code));
                        continue;
                    }
                }
            };
            let request = DispatchRequest {
                job_id: candidate.job_id.clone(),
                expected_revision: candidate.snapshot_revision,
                resolved_json: candidate.resolved_json,
                resources,
            };
            let submit = |request| match (&witness, &evidence) {
                (Some(witness), _) => {
                    store.dispatch_managed(request, evidence.clone(), witness.clone())
                }
                (None, Some(evidence)) => {
                    store.dispatch_with_evidence(request, (**evidence).clone())
                }
                (None, None) => store.dispatch(request),
            };
            let mut outcome = submit(request.clone());
            if let Err(first) = outcome
                && may_have_committed(first)
            {
                // Only a returned record settles it. A refusal may mean the
                // first COMMIT landed without reaching the live set.
                match submit(request) {
                    Ok(record) => outcome = Ok(record),
                    Err(_) => {
                        turn.uncertain = Some(candidate.job_id);
                        turn.stopped = Some(first);
                        return turn;
                    }
                }
            }
            match outcome {
                Ok(record) => turn.dispatched.push(record),
                Err(CoreError::Busy) => turn.waiting.push(candidate.job_id),
                Err(CoreError::Conflict | CoreError::NotFound) => {}
                Err(error) => {
                    turn.stopped = Some(error);
                    return turn;
                }
            }
        }
    }
    turn
}

/// Resource policy for one queued job whose captured preparation is usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueuedDevice {
    pub(crate) device_id: String,
    pub(crate) required_bytes: Option<u64>,
    pub(crate) fixture: bool,
    pub(crate) readiness: Option<Arc<DispatchReadiness>>,
}

impl QueuedDevice {
    fn check(
        &self,
        state: &DeviceDispatchState,
        usage: DeviceUsage,
        headroom: u64,
    ) -> Result<(), &'static str> {
        if self.fixture && matches!(state, DeviceDispatchState::Unavailable) {
            return Err("device_unavailable");
        }
        if usage.unconfirmed {
            return Err("cleanup_unconfirmed");
        }
        match state {
            DeviceDispatchState::Available {
                effective_free_bytes,
                ..
            } if (self.fixture && usage.unloading)
                || vram_is_insufficient(self.required_bytes, *effective_free_bytes, headroom) =>
            {
                Err("insufficient_memory")
            }
            DeviceDispatchState::Available { .. } => Ok(()),
            DeviceDispatchState::ProbeFailed => Err("hardware_unknown"),
            DeviceDispatchState::Unavailable => Err("device_unavailable"),
            DeviceDispatchState::Unhealthy(_) => Err("device_unhealthy"),
        }
    }

    pub(crate) fn eligibility(
        &self,
        monitor: &ResourceMonitor,
        loaded: &LoadedWorkers,
    ) -> Eligibility {
        let usage = loaded
            .device_usage()
            .get(&self.device_id)
            .copied()
            .unwrap_or_default();
        let state = monitor.device_state(&self.device_id, usage.tracked_bytes);
        match self.check(&state, usage, monitor.policy().vram_headroom_bytes) {
            Ok(()) => Eligibility::Ready {
                resources: vec![self.device_id.clone()],
            },
            Err(code) => Eligibility::Blocked(code),
        }
    }

    fn observe(
        &self,
        monitor: &ResourceMonitor,
        usage: DeviceUsage,
    ) -> Result<(Option<String>, u64), &'static str> {
        let (state, physical, generation) =
            monitor.device_state_with_identity(&self.device_id, usage.tracked_bytes);
        self.check(&state, usage, monitor.policy().vram_headroom_bytes)?;
        if self.device_id.starts_with("mps:") {
            return Ok((Some(self.device_id.clone()), generation));
        }
        // An ordinal-only CUDA hold fences dispatch, but proves no physical match.
        Ok((physical.as_ref().map(physical_reservation_key), generation))
    }
}

pub(crate) enum QueueEligibility {
    Checked(Eligibility),
    Device(QueuedDevice),
}

impl From<Eligibility> for QueueEligibility {
    fn from(eligibility: Eligibility) -> Self {
        Self::Checked(eligibility)
    }
}

/// The scan caches preparation results. Resource facts are resolved at read time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QueuedBlocker {
    Eligibility(&'static str),
    SelectedDevice {
        selection: QueuedDevice,
        fresh_probe_failed: Option<u64>,
    },
}

pub(crate) fn queued_blockers<E: Into<QueueEligibility>>(
    store: &impl DispatchStore,
    eligibility: impl Fn(&QueuedCandidate) -> E,
) -> Result<Vec<(JobId, QueuedBlocker)>, CoreError> {
    let mut blocked = Vec::new();
    let mut after = 0;
    loop {
        let page = store.queued_candidates(after, CANDIDATE_PAGE)?;
        let Some(last) = page.last() else {
            return Ok(blocked);
        };
        after = last.acceptance_sequence;
        for candidate in page {
            let blocker = if !candidate.storage_verified {
                QueuedBlocker::Eligibility("storage_integrity_fault")
            } else {
                match eligibility(&candidate).into() {
                    QueueEligibility::Checked(Eligibility::Blocked(code)) => {
                        QueuedBlocker::Eligibility(code)
                    }
                    QueueEligibility::Device(selection) => QueuedBlocker::SelectedDevice {
                        selection,
                        fresh_probe_failed: None,
                    },
                    QueueEligibility::Checked(_) => continue,
                }
            };
            blocked.push((candidate.job_id, blocker));
        }
    }
}

/// A dispatch-only probe failure can be more specific than the latest cached
/// reading. Keep it until another observation, without masking current device
/// failures or dropping the prepared selection.
pub(crate) fn merge_dispatch_blocker(
    blockers: &mut HashMap<JobId, QueuedBlocker>,
    job: &JobId,
    code: &'static str,
    monitor: Option<&ResourceMonitor>,
) {
    // This projection was collected after dispatch and may already reflect
    // a physical change in the same report that lacked usable telemetry.
    if matches!(
        blockers.get(job),
        Some(QueuedBlocker::Eligibility(
            "not_prepared" | "incompatible_profile"
        ))
    ) {
        return;
    }
    if let Some(QueuedBlocker::SelectedDevice {
        fresh_probe_failed, ..
    }) = blockers.get_mut(job)
    {
        match code {
            "hardware_unknown" => {
                *fresh_probe_failed = monitor.map(ResourceMonitor::observation_generation);
                return;
            }
            "device_unhealthy"
            | "device_unavailable"
            | "cleanup_unconfirmed"
            | "insufficient_memory" => return,
            _ => {}
        }
    }
    blockers.insert(job.clone(), QueuedBlocker::Eligibility(code));
}

pub(crate) fn observe_blocker(
    blocker: &QueuedBlocker,
    monitor: Option<&ResourceMonitor>,
    usage: &HashMap<String, DeviceUsage>,
) -> Result<Option<String>, &'static str> {
    match blocker {
        QueuedBlocker::Eligibility(code) => Err(code),
        QueuedBlocker::SelectedDevice {
            selection,
            fresh_probe_failed,
        } => {
            let Some(monitor) = monitor else {
                return Ok(None);
            };
            let usage = usage.get(&selection.device_id).copied().unwrap_or_default();
            let (observed, generation) = selection.observe(monitor, usage)?;
            if *fresh_probe_failed == Some(generation) {
                return Err("hardware_unknown");
            }
            Ok(observed)
        }
    }
}

fn readiness(blocker: &QueuedBlocker) -> Option<&DispatchReadiness> {
    match blocker {
        QueuedBlocker::SelectedDevice { selection, .. } => selection.readiness.as_deref(),
        QueuedBlocker::Eligibility(_) => None,
    }
}

fn scope_matches(check: &DispatchReadiness, scope: Option<&StoredReadinessScope>) -> bool {
    scope.is_some_and(|scope| scope.invalidations_from(&check.scope).is_empty())
}

/// One Store read per authorized page or snapshot. Verify immutable readiness
/// and exclusive holds together, then recheck the cheap live projections.
pub(crate) fn verified_blockers(
    store: &crate::Store,
    monitor: Option<&ResourceMonitor>,
    loaded: &LoadedWorkers,
    host: Option<&HostSource>,
    candidates: HashMap<JobId, QueuedBlocker>,
) -> HashMap<JobId, &'static str> {
    let usage = loaded.device_usage();
    let scope = host.and_then(|host| host.readiness_scope(store));
    let checks = candidates
        .values()
        .filter_map(|blocker| {
            let check = readiness(blocker)?;
            scope_matches(check, scope.as_ref()).then(|| check.check_id.clone())
        })
        .collect::<HashSet<_>>();
    let keys = candidates
        .values()
        .filter(|blocker| readiness(blocker).is_none_or(|check| checks.contains(&check.check_id)))
        .filter_map(|blocker| observe_blocker(blocker, monitor, &usage).ok().flatten())
        .collect::<HashSet<_>>();
    let (verified, usage, scope) = if keys.is_empty() && checks.is_empty() {
        (None, usage, scope)
    } else {
        (
            store.device_reservation_facts(keys, checks).ok(),
            loaded.device_usage(),
            host.and_then(|host| host.readiness_scope(store)),
        )
    };
    candidates
        .into_iter()
        .filter_map(|(job, blocker)| {
            let prepared = readiness(&blocker);
            if let Some(check) = prepared
                && (!scope_matches(check, scope.as_ref())
                    || verified
                        .as_ref()
                        .is_some_and(|facts| !facts.ready_checks.contains(&check.check_id)))
            {
                return Some((job, "not_prepared"));
            }
            match observe_blocker(&blocker, monitor, &usage) {
                Err(code) => Some((job, code)),
                Ok(Some(key))
                    if verified
                        .as_ref()
                        .is_some_and(|facts| facts.held_keys.contains(&key)) =>
                {
                    Some((job, "device_reserved"))
                }
                Ok(_) => None,
            }
        })
        .collect()
}
