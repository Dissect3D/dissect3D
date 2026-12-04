//! Workers the controller holds loaded (WE-P06/6). A worker counts as loaded
//! from its supervisor's first `executing` phase (the worker acknowledged its
//! load) until whole-tree cleanup of that attempt is confirmed. Preparation
//! or a dispatch alone never counts. When cleanup is uncertain the entry
//! stays, marked unconfirmed: a held allocation is never reported released
//! on a guess. Restart reconciliation of such entries is WE-P07.
//!
//! Accelerator memory is tracked from dispatch (FEAT-07a AC-05): an attempt
//! reserved with [`LoadedWorkers::reserve_active`] counts towards
//! [`LoadedWorkers::tracked_by_device`] at once, but appears loaded only after
//! its load acknowledgement.
//!
//! A `test-support` host may hold a successful attempt's allocation idle
//! after it ends (`--fixture-hold-idle-loaded`); `models.unload` (FEAT-07a
//! C-03) then releases it through [`LoadedWorkers::begin_unload`], keeping
//! the memory tracked until reclamation converges.
use dissect3d_api::{MemoryModel, ResolvedJob};
use std::collections::HashMap;
use std::sync::Mutex;

/// The exact selection a loaded worker serves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LoadedProfile {
    pub(crate) support_ref: String,
    pub(crate) task_id: String,
    pub(crate) task_version: String,
    pub(crate) runtime_ref: String,
    pub(crate) variant: String,
}
impl LoadedProfile {
    /// The profile of a captured resolution; `None` if it cannot be read.
    pub(crate) fn of_resolution(resolved_json: &str) -> Option<Self> {
        let resolved: ResolvedJob = serde_json::from_str(resolved_json).ok()?;
        let selection = resolved.selection;
        Some(Self {
            support_ref: selection.support_ref,
            task_id: selection.task.id,
            task_version: selection.task.version,
            runtime_ref: selection.runtime_ref,
            variant: selection.variant,
        })
    }
}

/// One held worker as discovery may report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedWorker {
    pub(crate) profile: LoadedProfile,
    /// When the load acknowledgement was observed (Unix ms).
    pub(crate) since_ms: u64,
    /// The reserved resources the attempt holds.
    pub(crate) resources: Vec<String>,
    /// The attempt ended but its cleanup is not confirmed.
    pub(crate) cleanup_unconfirmed: bool,
}

/// What an entry currently holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoadedKind {
    /// A dispatched attempt; loaded once its worker acknowledged the load.
    Active { load_acknowledged: bool },
    /// The attempt ended but its cleanup is not confirmed.
    Unconfirmed,
    /// The attempt succeeded and its allocation is held loaded and idle.
    Idle,
    /// A `models.unload` is releasing the idle allocation; its memory stays
    /// tracked until reclamation converges.
    Unloading,
}

/// An idle allocation a `models.unload` is releasing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnloadingAllocation {
    pub(crate) attempt_id: String,
    pub(crate) reservation: Reservation,
}

/// What a `models.unload` must wait for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnloadStart {
    /// Idle allocations this unload now releases.
    pub(crate) started: Vec<UnloadingAllocation>,
    /// Matching allocations another unload is already releasing.
    pub(crate) joined: Vec<String>,
}

impl UnloadStart {
    /// Nothing matching is loaded.
    pub(crate) fn is_empty(&self) -> bool {
        self.started.is_empty() && self.joined.is_empty()
    }
}

/// Why a `models.unload` cannot start now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnloadConflict {
    /// A matching attempt is executing; it is never canceled.
    ActiveExecutionProtected { active_attempt_count: usize },
    /// A matching attempt's cleanup is unconfirmed; its memory is never
    /// claimed freed.
    CleanupUnconfirmed,
}

/// The pre-attempt accelerator facts the post-exit reclamation gate needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reservation {
    pub(crate) device_id: Option<String>,
    pub(crate) memory_bytes: u64,
    pub(crate) baseline_free_bytes: Option<u64>,
    pub(crate) memory_model: Option<MemoryModel>,
}

#[derive(Debug)]
struct Entry {
    profile: LoadedProfile,
    since_ms: u64,
    resources: Vec<String>,
    kind: LoadedKind,
    reservation: Reservation,
}

impl Entry {
    fn visible(&self) -> bool {
        !matches!(
            self.kind,
            LoadedKind::Active {
                load_acknowledged: false
            }
        )
    }
    fn view(&self) -> LoadedWorker {
        LoadedWorker {
            profile: self.profile.clone(),
            since_ms: self.since_ms,
            resources: self.resources.clone(),
            cleanup_unconfirmed: self.kind == LoadedKind::Unconfirmed,
        }
    }
}

/// Loaded workers by attempt ID.
#[derive(Debug, Default)]
pub(crate) struct LoadedWorkers {
    entries: Mutex<HashMap<String, Entry>>,
    /// `test-support`: hold a successful attempt's allocation idle.
    hold_idle: bool,
}
impl LoadedWorkers {
    /// Workers of a host that holds successful allocations idle
    /// (`--fixture-hold-idle-loaded`).
    #[cfg(feature = "test-support")]
    pub(crate) fn holding_idle() -> Self {
        Self {
            entries: Mutex::default(),
            hold_idle: true,
        }
    }
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Record a dispatched attempt before it starts: its memory counts on
    /// its device at once; it is not loaded until acknowledged.
    pub(crate) fn reserve_active(
        &self,
        attempt_id: &str,
        profile: LoadedProfile,
        resources: Vec<String>,
        reservation: Reservation,
    ) {
        self.map()
            .entry(attempt_id.to_owned())
            .or_insert_with(|| Entry {
                profile,
                since_ms: now_ms(),
                resources,
                kind: LoadedKind::Active {
                    load_acknowledged: false,
                },
                reservation,
            });
    }
    /// The attempt's worker acknowledged its load. Repeats keep the first time.
    pub(crate) fn loaded(&self, attempt_id: &str, profile: LoadedProfile, resources: Vec<String>) {
        let mut map = self.map();
        let entry = map.entry(attempt_id.to_owned()).or_insert_with(|| Entry {
            profile,
            since_ms: now_ms(),
            resources,
            kind: LoadedKind::Active {
                load_acknowledged: false,
            },
            reservation: Reservation {
                device_id: None,
                memory_bytes: 0,
                baseline_free_bytes: None,
                memory_model: None,
            },
        });
        if entry.kind
            == (LoadedKind::Active {
                load_acknowledged: false,
            })
        {
            entry.since_ms = now_ms();
            entry.kind = LoadedKind::Active {
                load_acknowledged: true,
            };
        }
    }
    /// Whole-tree cleanup (and any reclamation) of the attempt is
    /// established: nothing is held.
    pub(crate) fn cleaned(&self, attempt_id: &str) {
        self.map().remove(attempt_id);
    }
    /// The attempt ended with uncertain cleanup: keep it and its memory,
    /// marked unconfirmed, whether or not its load was acknowledged.
    pub(crate) fn cleanup_unconfirmed(&self, attempt_id: &str) {
        if let Some(entry) = self.map().get_mut(attempt_id) {
            entry.kind = LoadedKind::Unconfirmed;
        }
    }
    /// The attempt succeeded: hold its allocation idle when this host holds
    /// idle workers. False (nothing changed) otherwise; the caller then
    /// clears the entry.
    pub(crate) fn hold_idle(&self, attempt_id: &str) -> bool {
        if !self.hold_idle {
            return false;
        }
        match self.map().get_mut(attempt_id) {
            Some(entry) if matches!(entry.kind, LoadedKind::Active { .. }) => {
                entry.kind = LoadedKind::Idle;
                true
            }
            _ => false,
        }
    }
    /// Start releasing the idle allocations serving `support_ref` (`None`:
    /// every one), atomically with the conflicts that forbid it. A matching
    /// active attempt, or one with unconfirmed cleanup, refuses the whole
    /// unload and changes nothing. Returned entries stay tracked as
    /// `Unloading` until [`Self::finish_unload`] or
    /// [`Self::fail_unload_unconfirmed`].
    pub(crate) fn begin_unload(
        &self,
        support_ref: Option<&str>,
    ) -> Result<UnloadStart, UnloadConflict> {
        let mut map = self.map();
        let matches =
            |entry: &Entry| support_ref.is_none_or(|wanted| entry.profile.support_ref == wanted);
        let active_attempt_count = map
            .values()
            .filter(|entry| matches(entry) && matches!(entry.kind, LoadedKind::Active { .. }))
            .count();
        if active_attempt_count > 0 {
            return Err(UnloadConflict::ActiveExecutionProtected {
                active_attempt_count,
            });
        }
        if map
            .values()
            .any(|entry| matches(entry) && entry.kind == LoadedKind::Unconfirmed)
        {
            return Err(UnloadConflict::CleanupUnconfirmed);
        }
        let mut joined: Vec<String> = map
            .iter()
            .filter(|(_, entry)| matches(entry) && entry.kind == LoadedKind::Unloading)
            .map(|(attempt_id, _)| attempt_id.clone())
            .collect();
        joined.sort();
        let mut started: Vec<_> = map
            .iter_mut()
            .filter(|(_, entry)| matches(entry) && entry.kind == LoadedKind::Idle)
            .map(|(attempt_id, entry)| {
                entry.kind = LoadedKind::Unloading;
                UnloadingAllocation {
                    attempt_id: attempt_id.clone(),
                    reservation: entry.reservation.clone(),
                }
            })
            .collect();
        started.sort_by(|a, b| a.attempt_id.cmp(&b.attempt_id));
        Ok(UnloadStart { started, joined })
    }
    /// For allocations another unload is releasing: whether any is still
    /// being released, and whether any ended unconfirmed.
    pub(crate) fn joined_state(&self, attempt_ids: &[String]) -> (bool, bool) {
        let map = self.map();
        let kinds: Vec<_> = attempt_ids
            .iter()
            .filter_map(|id| map.get(id).map(|entry| entry.kind))
            .collect();
        (
            kinds.contains(&LoadedKind::Unloading),
            kinds.contains(&LoadedKind::Unconfirmed),
        )
    }
    /// Return allocations a refused unload had started releasing to idle.
    pub(crate) fn abort_unload(&self, attempt_ids: &[String]) {
        self.set_unloading(attempt_ids, Some(LoadedKind::Idle));
    }
    /// Reclamation of the released allocations converged: nothing is held.
    pub(crate) fn finish_unload(&self, attempt_ids: &[String]) {
        self.set_unloading(attempt_ids, None);
    }
    /// Reclamation of the released allocations faulted: keep their memory,
    /// marked unconfirmed.
    pub(crate) fn fail_unload_unconfirmed(&self, attempt_ids: &[String]) {
        self.set_unloading(attempt_ids, Some(LoadedKind::Unconfirmed));
    }
    fn set_unloading(&self, attempt_ids: &[String], next: Option<LoadedKind>) {
        let mut map = self.map();
        for attempt_id in attempt_ids {
            match (map.get_mut(attempt_id), next) {
                (Some(entry), Some(kind)) if entry.kind == LoadedKind::Unloading => {
                    entry.kind = kind;
                }
                (Some(entry), None) if entry.kind == LoadedKind::Unloading => {
                    map.remove(attempt_id);
                }
                _ => {}
            }
        }
    }
    /// Whether an allocation on `device_id` is being released.
    pub(crate) fn is_unloading_for_device(&self, device_id: &str) -> bool {
        self.map().values().any(|entry| {
            entry.kind == LoadedKind::Unloading
                && entry.reservation.device_id.as_deref() == Some(device_id)
        })
    }
    /// Engine shutdown: idle allocations end with their engine.
    pub(crate) fn clear_all_idle(&self) {
        self.map().retain(|_, entry| entry.kind != LoadedKind::Idle);
    }
    /// Whether any ended worker's cleanup is still unconfirmed.
    pub(crate) fn any_unconfirmed(&self) -> bool {
        self.map()
            .values()
            .any(|entry| entry.kind == LoadedKind::Unconfirmed)
    }
    /// Fold a fresher pre-attempt observation into the attempt's baseline.
    /// It may only raise the baseline: a stale-low cache is corrected, but a
    /// reading taken once the job is visible as running, which may already
    /// include the attempt's own allocation, never lowers it.
    pub(crate) fn observe_baseline(
        &self,
        attempt_id: &str,
        free_bytes: Option<u64>,
        memory_model: MemoryModel,
    ) {
        if let Some(entry) = self.map().get_mut(attempt_id) {
            let reservation = &mut entry.reservation;
            reservation.baseline_free_bytes = match (reservation.baseline_free_bytes, free_bytes) {
                (Some(cached), Some(fresh)) => Some(cached.max(fresh)),
                (cached, fresh) => cached.or(fresh),
            };
            reservation.memory_model.get_or_insert(memory_model);
        }
    }
    /// Whether an attempt on `device_id` ended with unconfirmed cleanup.
    pub(crate) fn unconfirmed_on(&self, device_id: &str) -> bool {
        self.map().values().any(|entry| {
            entry.kind == LoadedKind::Unconfirmed
                && entry.reservation.device_id.as_deref() == Some(device_id)
        })
    }
    /// The accelerator facts recorded at dispatch for `attempt_id`.
    pub(crate) fn reservation(&self, attempt_id: &str) -> Option<Reservation> {
        self.map()
            .get(attempt_id)
            .map(|entry| entry.reservation.clone())
    }
    /// Engine-tracked bytes per device: active (from dispatch), loaded and
    /// cleanup-unconfirmed attempts alike.
    pub(crate) fn tracked_by_device(&self) -> HashMap<String, u64> {
        let mut tracked = HashMap::new();
        for entry in self.map().values() {
            if let Some(device_id) = &entry.reservation.device_id {
                let bytes = tracked.entry(device_id.clone()).or_insert(0u64);
                *bytes = bytes.saturating_add(entry.reservation.memory_bytes);
            }
        }
        tracked
    }
    /// Held workers serving `profile`; a dispatched attempt whose load is
    /// not yet acknowledged is not held.
    pub(crate) fn for_profile(&self, profile: &LoadedProfile) -> Vec<LoadedWorker> {
        let mut found: Vec<_> = self
            .map()
            .values()
            .filter(|entry| &entry.profile == profile && entry.visible())
            .map(Entry::view)
            .collect();
        found.sort_by_key(|worker| worker.since_ms);
        found
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(variant: &str) -> LoadedProfile {
        LoadedProfile {
            support_ref: "s@r".into(),
            task_id: "t".into(),
            task_version: "1.0".into(),
            runtime_ref: "rt@r".into(),
            variant: variant.into(),
        }
    }

    #[test]
    fn only_confirmed_cleanup_clears_a_loaded_worker() {
        let workers = LoadedWorkers::default();
        workers.loaded("a1", profile("v"), vec!["cpu:fixture".into()]);
        let first = workers.for_profile(&profile("v"));
        workers.loaded("a1", profile("v"), vec![]);
        assert_eq!(workers.for_profile(&profile("v")), first, "first load kept");
        assert!(workers.for_profile(&profile("other")).is_empty());
        assert!(!workers.any_unconfirmed());
        workers.cleanup_unconfirmed("a1");
        assert!(workers.any_unconfirmed());
        let held = workers.for_profile(&profile("v"));
        assert_eq!(held.len(), 1);
        assert!(held[0].cleanup_unconfirmed);
        assert_eq!(held[0].resources, vec!["cpu:fixture".to_owned()]);
        workers.cleaned("a1");
        assert!(workers.for_profile(&profile("v")).is_empty());
        // Unknown attempts change nothing.
        workers.cleanup_unconfirmed("a2");
        assert!(workers.for_profile(&profile("v")).is_empty());
    }

    fn gpu(memory_bytes: u64) -> Reservation {
        Reservation {
            device_id: Some("cuda:0".into()),
            memory_bytes,
            baseline_free_bytes: Some(15_000_000_000),
            memory_model: Some(MemoryModel::DiscreteVram),
        }
    }

    #[test]
    fn a_dispatched_attempt_is_tracked_at_once_but_loaded_only_after_acknowledgement() {
        let workers = LoadedWorkers::default();
        workers.reserve_active(
            "a1",
            profile("v"),
            vec!["cuda:0".into()],
            gpu(4_000_000_000),
        );
        assert_eq!(
            workers.tracked_by_device(),
            HashMap::from([("cuda:0".to_owned(), 4_000_000_000)])
        );
        assert!(
            workers.for_profile(&profile("v")).is_empty(),
            "not loaded yet"
        );
        assert_eq!(workers.reservation("a1"), Some(gpu(4_000_000_000)));

        workers.loaded("a1", profile("v"), vec!["cuda:0".into()]);
        let held = workers.for_profile(&profile("v"));
        assert_eq!(held.len(), 1);
        assert!(!held[0].cleanup_unconfirmed);
        assert_eq!(held[0].resources, vec!["cuda:0".to_owned()]);
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);

        workers.reserve_active(
            "a2",
            profile("w"),
            vec!["cuda:0".into()],
            gpu(1_000_000_000),
        );
        assert_eq!(workers.tracked_by_device()["cuda:0"], 5_000_000_000);
        workers.cleaned("a1");
        workers.cleaned("a2");
        assert!(workers.tracked_by_device().is_empty());
    }

    #[test]
    fn unconfirmed_cleanup_keeps_memory_even_before_acknowledgement() {
        let workers = LoadedWorkers::default();
        workers.reserve_active(
            "a1",
            profile("v"),
            vec!["cuda:0".into()],
            gpu(4_000_000_000),
        );
        workers.cleanup_unconfirmed("a1");
        let held = workers.for_profile(&profile("v"));
        assert_eq!(held.len(), 1);
        assert!(held[0].cleanup_unconfirmed);
        assert!(workers.any_unconfirmed());
        assert!(workers.unconfirmed_on("cuda:0"));
        assert!(!workers.unconfirmed_on("cuda:1"));
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
        // A late acknowledgement never hides an unconfirmed hold.
        workers.loaded("a1", profile("v"), vec![]);
        assert!(workers.for_profile(&profile("v"))[0].cleanup_unconfirmed);
    }

    #[test]
    fn a_fresh_observation_only_raises_the_baseline() {
        let workers = LoadedWorkers::default();
        let baseline = |workers: &LoadedWorkers| {
            workers
                .reservation("a1")
                .and_then(|reservation| reservation.baseline_free_bytes)
        };
        workers.reserve_active(
            "a1",
            profile("v"),
            vec!["cuda:0".into()],
            gpu(4_000_000_000),
        );
        // A low reading once running (perhaps our own allocation) is ignored.
        workers.observe_baseline("a1", Some(1_000_000_000), MemoryModel::DiscreteVram);
        assert_eq!(baseline(&workers), Some(15_000_000_000));
        // A stale-low cache is corrected upwards.
        workers.observe_baseline("a1", Some(16_000_000_000), MemoryModel::DiscreteVram);
        assert_eq!(baseline(&workers), Some(16_000_000_000));
        workers.observe_baseline("a1", None, MemoryModel::DiscreteVram);
        assert_eq!(baseline(&workers), Some(16_000_000_000));
    }

    fn idle_host(attempts: &[(&str, &str)]) -> LoadedWorkers {
        let workers = LoadedWorkers {
            entries: Mutex::default(),
            hold_idle: true,
        };
        for (attempt_id, support_ref) in attempts {
            let mut profile = profile("v");
            profile.support_ref = (*support_ref).into();
            workers.reserve_active(
                attempt_id,
                profile,
                vec!["cuda:0".into()],
                gpu(4_000_000_000),
            );
        }
        workers
    }

    #[test]
    fn idle_holding_is_opt_in_and_keeps_the_allocation_loaded() {
        let plain = LoadedWorkers::default();
        plain.reserve_active("a1", profile("v"), vec![], gpu(1));
        assert!(!plain.hold_idle("a1"), "a normal host never holds idle");
        let workers = idle_host(&[("a1", "s@r")]);
        assert!(workers.hold_idle("a1"));
        assert!(!workers.hold_idle("missing"));
        let held = workers.for_profile(&profile("v"));
        assert_eq!(held.len(), 1);
        assert!(!held[0].cleanup_unconfirmed);
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
        workers.clear_all_idle();
        assert!(workers.tracked_by_device().is_empty());
    }

    #[test]
    fn begin_unload_refuses_active_and_unconfirmed_matches_and_changes_nothing() {
        let workers = idle_host(&[("a1", "s@r"), ("a2", "s@r"), ("b1", "other@r")]);
        assert!(workers.hold_idle("a1"));
        // a2 is still executing on the same model.
        assert_eq!(
            workers.begin_unload(Some("s@r")),
            Err(UnloadConflict::ActiveExecutionProtected {
                active_attempt_count: 1
            })
        );
        assert_eq!(
            workers.begin_unload(None),
            Err(UnloadConflict::ActiveExecutionProtected {
                active_attempt_count: 2
            })
        );
        assert!(
            !workers.is_unloading_for_device("cuda:0"),
            "nothing started"
        );
        workers.cleanup_unconfirmed("a2");
        assert_eq!(
            workers.begin_unload(Some("s@r")),
            Err(UnloadConflict::CleanupUnconfirmed)
        );
        // Another model's executing attempt does not block this one.
        workers.cleaned("a2");
        let started = workers.begin_unload(Some("s@r")).unwrap().started;
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].attempt_id, "a1");
        assert_eq!(started[0].reservation, gpu(4_000_000_000));
        assert!(workers.is_unloading_for_device("cuda:0"));
        // Unloading memory stays tracked and is not re-released.
        assert_eq!(workers.tracked_by_device()["cuda:0"], 8_000_000_000);
        // A second unload joins the release in progress instead of claiming
        // the model already unloaded.
        let second = workers.begin_unload(Some("s@r")).unwrap();
        assert!(second.started.is_empty());
        assert_eq!(second.joined, vec!["a1".to_owned()]);
        assert_eq!(workers.joined_state(&second.joined), (true, false));
        workers.finish_unload(&["a1".to_owned()]);
        assert_eq!(workers.joined_state(&second.joined), (false, false));
        assert!(workers.begin_unload(Some("s@r")).unwrap().is_empty());
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
        assert!(!workers.is_unloading_for_device("cuda:0"));
    }

    #[test]
    fn a_faulted_unload_keeps_its_memory_unconfirmed_and_an_aborted_one_stays_idle() {
        let workers = idle_host(&[("a1", "s@r")]);
        assert!(workers.hold_idle("a1"));
        let ids = vec!["a1".to_owned()];
        workers.begin_unload(None).unwrap();
        workers.abort_unload(&ids);
        assert!(!workers.is_unloading_for_device("cuda:0"));
        assert_eq!(workers.begin_unload(None).unwrap().started.len(), 1);
        workers.fail_unload_unconfirmed(&ids);
        assert_eq!(workers.joined_state(&ids), (false, true));
        assert!(workers.unconfirmed_on("cuda:0"));
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
        assert_eq!(
            workers.begin_unload(None),
            Err(UnloadConflict::CleanupUnconfirmed)
        );
        // Shutdown never clears an unconfirmed hold.
        workers.clear_all_idle();
        assert!(workers.unconfirmed_on("cuda:0"));
    }

    #[test]
    fn cpu_attempts_track_no_device_memory() {
        let workers = LoadedWorkers::default();
        workers.reserve_active(
            "a1",
            profile("v"),
            vec!["cpu:fixture".into()],
            Reservation {
                device_id: None,
                memory_bytes: 0,
                baseline_free_bytes: None,
                memory_model: None,
            },
        );
        assert!(workers.tracked_by_device().is_empty());
    }
}
