//! A worker counts as loaded from the supervisor's first `executing` phase,
//! after load acknowledgement, until confirmed whole-tree cleanup. Preparation
//! or a dispatch alone never counts. When cleanup is uncertain the entry
//! stays, marked unconfirmed: a held allocation is never reported released
//! on a guess. Startup reconciliation checks the retained launch evidence.
//!
//! Accelerator memory is tracked from dispatch. An attempt
//! reserved with [`LoadedWorkers::reserve_active`] counts towards
//! [`LoadedWorkers::tracked_by_device`] at once, but appears loaded only after
//! its load acknowledgement.
//!
//! A `test-support` host may hold a successful attempt's allocation idle
//! after it ends (`--fixture-hold-idle-loaded`). A standalone
//! idle allocation is keyed by its allocation ID, with the engine's own
//! native tree handle ([`LoadedWorkers::attach_tree`]). `models.unload` is
//! accepted durably by the Store; this projection only refuses early
//! ([`LoadedWorkers::unload_conflicts`]) and keeps released memory tracked as
//! unloading until the Store release commits.
use crate::domain::resources::PhysicalDeviceId;
use dissect3d_api::{MemoryModel, ProbeDeviceDescriptor, ResolvedJob};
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
    pub(crate) allocation: Option<crate::store::allocations::AllocationGrant>,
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

#[derive(Clone, Copy, Default)]
pub(crate) struct DeviceUsage {
    pub(crate) tracked_bytes: u64,
    pub(crate) unconfirmed: bool,
    pub(crate) unloading: bool,
}
/// Loaded workers by attempt ID, or by allocation ID for a standalone idle
/// allocation.
#[derive(Debug, Default)]
pub(crate) struct LoadedWorkers {
    entries: Mutex<HashMap<String, Entry>>,
    /// `test-support`: hold a successful attempt's allocation idle.
    hold_idle: bool,
    /// Live native trees of standalone idle allocations, by allocation ID:
    /// the engine's own handles, taken once by the allocation's release.
    trees: Mutex<HashMap<String, LiveTree>>,
    /// Unload release sequences still running; shutdown drains them.
    releases: tokio::sync::watch::Sender<usize>,
}

/// One running unload release sequence ([`LoadedWorkers::release_started`]).
pub(crate) struct ReleaseGuard(std::sync::Arc<LoadedWorkers>);
impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        self.0.releases.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// The engine-owned native handle of a live idle tree.
pub(crate) struct LiveTree {
    pub(crate) process: dissect3d_platform::WorkerProcess,
    #[cfg(feature = "test-support")]
    pub(crate) stop_gate: Option<std::path::PathBuf>,
    #[cfg(feature = "test-support")]
    pub(crate) occupancy: Option<super::reclamation::IdleOccupancy>,
}
#[cfg(feature = "test-support")]
impl LiveTree {
    pub(crate) fn fixture(
        process: dissect3d_platform::WorkerProcess,
        dir: std::path::PathBuf,
        occupancy: Option<super::reclamation::IdleOccupancy>,
    ) -> Self {
        Self {
            process,
            stop_gate: Some(dir.join("allow-stop")),
            occupancy,
        }
    }
}
impl std::fmt::Debug for LiveTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveTree")
    }
}
impl LoadedWorkers {
    /// Workers of a host that holds successful allocations idle
    /// (`--fixture-hold-idle-loaded`).
    #[cfg(feature = "test-support")]
    pub(crate) fn holding_idle() -> Self {
        Self {
            entries: Mutex::default(),
            hold_idle: true,
            trees: Mutex::default(),
            releases: tokio::sync::watch::Sender::default(),
        }
    }
    /// A release sequence starts; the guard ends it, even on a panic.
    pub(crate) fn release_started(self: &std::sync::Arc<Self>) -> ReleaseGuard {
        self.releases.send_modify(|n| *n += 1);
        ReleaseGuard(std::sync::Arc::clone(self))
    }
    /// Wait until no release sequence runs, or the deadline. Whether drained.
    pub(crate) async fn releases_drained(&self, deadline: std::time::Instant) -> bool {
        let mut running = self.releases.subscribe();
        matches!(
            tokio::time::timeout_at(deadline.into(), running.wait_for(|n| *n == 0)).await,
            Ok(Ok(_))
        )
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
    /// Reconstruct an earlier attempt's unresolved hold after restart. Its
    /// memory stays tracked and it shows as loaded with
    /// unconfirmed cleanup until the Store releases it.
    pub(crate) fn restore_unconfirmed(
        &self,
        attempt_id: &str,
        profile: LoadedProfile,
        reservation: Reservation,
    ) {
        self.map()
            .entry(attempt_id.to_owned())
            .or_insert_with(|| Entry {
                profile,
                since_ms: now_ms(),
                resources: reservation.allocation.as_ref().map_or_else(
                    || reservation.device_id.iter().cloned().collect(),
                    |grant| vec![grant.device_id.clone()],
                ),
                kind: LoadedKind::Unconfirmed,
                reservation,
            });
    }

    /// Attribute unresolved holds only to a uniquely observed physical GPU.
    pub(crate) fn bind_recovered_devices(&self, devices: &[ProbeDeviceDescriptor]) {
        let mut ordinals = HashMap::new();
        for device in devices {
            if let Some(id) = device
                .physical_device_id
                .as_deref()
                .and_then(PhysicalDeviceId::parse)
            {
                ordinals
                    .entry(id)
                    .and_modify(|ordinal| *ordinal = None)
                    .or_insert(Some(&device.device_id));
            }
        }
        for entry in self.map().values_mut() {
            if entry.kind != LoadedKind::Unconfirmed {
                continue;
            }
            if let Some(physical) = entry
                .reservation
                .allocation
                .as_ref()
                .and_then(|grant| grant.physical_id.as_ref())
            {
                entry.reservation.device_id = ordinals.get(physical).copied().flatten().cloned();
            }
        }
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
                allocation: None,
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
    /// Whether matching work forbids `models.unload`. The Store rechecks inside
    /// the acceptance transaction. A
    /// matching active attempt, or one with unconfirmed cleanup, refuses the
    /// whole unload. Nothing changes.
    pub(crate) fn unload_conflicts(&self, support_ref: Option<&str>) -> Result<(), UnloadConflict> {
        let map = self.map();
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
        Ok(())
    }
    /// Idle entries serving `support_ref` (`None`: every one) that are still
    /// keyed by their attempt: the test-support accounting holds the Store
    /// has no standalone row for yet, each with whether it tracks
    /// accelerator memory. Sorted.
    pub(crate) fn idle_attempts(&self, support_ref: Option<&str>) -> Vec<(String, bool)> {
        let mut found: Vec<(String, bool)> = self
            .map()
            .iter()
            .filter(|(key, entry)| {
                entry.kind == LoadedKind::Idle
                    && !key.starts_with("alc_")
                    && support_ref.is_none_or(|wanted| entry.profile.support_ref == wanted)
            })
            .map(|(key, entry)| {
                let reservation = &entry.reservation;
                (
                    key.clone(),
                    reservation.device_id.is_some() && reservation.memory_bytes > 0,
                )
            })
            .collect();
        found.sort();
        found
    }
    /// Keep the live native tree of a standalone idle allocation.
    pub(crate) fn attach_tree(&self, key: &str, tree: LiveTree) {
        self.trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_owned(), tree);
    }
    /// The live tree of `key`, once: its one cleanup sequence owns it.
    pub(crate) fn take_tree(&self, key: &str) -> Option<LiveTree> {
        self.trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key)
    }
    #[cfg(feature = "test-support")]
    pub(crate) fn fixture_receipt_gate(&self, key: &str) -> Option<std::path::PathBuf> {
        self.trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)?
            .stop_gate
            .as_ref()
            .map(|gate| gate.with_file_name("hold-receipt"))
    }
    /// Hold a standalone idle allocation under its allocation ID.
    pub(crate) fn insert_idle(&self, key: &str, profile: LoadedProfile, reservation: Reservation) {
        self.map().entry(key.to_owned()).or_insert_with(|| Entry {
            profile,
            since_ms: now_ms(),
            resources: reservation.device_id.iter().cloned().collect(),
            kind: LoadedKind::Idle,
            reservation,
        });
    }
    /// Move an entry to a new key (an accounting hold the Store retained as
    /// an allocation), keeping its kind and memory.
    pub(crate) fn rekey(
        &self,
        from: &str,
        to: &str,
        allocation: Option<crate::store::allocations::AllocationGrant>,
    ) {
        let mut map = self.map();
        if let Some(mut entry) = map.remove(from) {
            if allocation.is_some() {
                entry.reservation.allocation = allocation;
            }
            map.entry(to.to_owned()).or_insert(entry);
        }
    }
    /// Idle entries an accepted unload now releases; their memory stays
    /// tracked as `Unloading` until [`Self::finish_unload`] or
    /// [`Self::fail_unload_unconfirmed`]. Returns each moved entry's
    /// reservation.
    pub(crate) fn mark_unloading(&self, key: &str) -> Option<Reservation> {
        let mut map = self.map();
        let entry = map.get_mut(key)?;
        (entry.kind == LoadedKind::Idle).then(|| {
            entry.kind = LoadedKind::Unloading;
            entry.reservation.clone()
        })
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
    pub(crate) fn has_live_trees(&self) -> bool {
        !self
            .trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }
    #[cfg(feature = "test-support")]
    pub(crate) fn stop_idle_observations(&self) {
        let mut trees = self.trees.lock().unwrap_or_else(|e| e.into_inner());
        for tree in trees.values_mut() {
            if let Some(occupancy) = tree.occupancy.as_mut() {
                occupancy.stop_sampling();
            }
        }
    }
    /// Whether any ended worker's cleanup is still unconfirmed.
    pub(crate) fn any_unconfirmed(&self) -> bool {
        self.map()
            .values()
            .any(|entry| entry.kind == LoadedKind::Unconfirmed)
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
        self.device_usage()
            .into_iter()
            .map(|(device, usage)| (device, usage.tracked_bytes))
            .collect()
    }

    /// Capture memory and lifecycle facts together for all selected devices.
    pub(crate) fn device_usage(&self) -> HashMap<String, DeviceUsage> {
        let mut devices: HashMap<String, DeviceUsage> = HashMap::new();
        for entry in self.map().values() {
            if let Some(device_id) = &entry.reservation.device_id {
                let usage = devices.entry(device_id.clone()).or_default();
                usage.tracked_bytes = usage
                    .tracked_bytes
                    .saturating_add(entry.reservation.memory_bytes);
                usage.unconfirmed |= entry.kind == LoadedKind::Unconfirmed;
                usage.unloading |= entry.kind == LoadedKind::Unloading;
            }
        }
        devices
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
            allocation: None,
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

    fn idle_host(attempts: &[(&str, &str)]) -> LoadedWorkers {
        let workers = LoadedWorkers {
            entries: Mutex::default(),
            hold_idle: true,
            trees: Mutex::default(),
            releases: tokio::sync::watch::Sender::default(),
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
    fn unload_conflicts_refuse_active_and_unconfirmed_matches_and_change_nothing() {
        let workers = idle_host(&[("a1", "s@r"), ("a2", "s@r"), ("b1", "other@r")]);
        assert!(workers.hold_idle("a1"));
        // a2 is still executing on the same model.
        assert_eq!(
            workers.unload_conflicts(Some("s@r")),
            Err(UnloadConflict::ActiveExecutionProtected {
                active_attempt_count: 1
            })
        );
        assert_eq!(
            workers.unload_conflicts(None),
            Err(UnloadConflict::ActiveExecutionProtected {
                active_attempt_count: 2
            })
        );
        workers.cleanup_unconfirmed("a2");
        assert_eq!(
            workers.unload_conflicts(Some("s@r")),
            Err(UnloadConflict::CleanupUnconfirmed)
        );
        // Another model's executing attempt does not block this one.
        workers.cleaned("a2");
        assert_eq!(workers.unload_conflicts(Some("s@r")), Ok(()));
        assert_eq!(
            workers.idle_attempts(Some("s@r")),
            vec![("a1".to_owned(), true)]
        );
        assert!(
            workers.idle_attempts(Some("other@r")).is_empty(),
            "b1 is active"
        );
        assert!(
            !workers.is_unloading_for_device("cuda:0"),
            "nothing started"
        );
    }

    #[test]
    fn a_retained_hold_is_rekeyed_then_unloaded_or_kept_unconfirmed() {
        let workers = idle_host(&[("a1", "s@r")]);
        assert!(workers.hold_idle("a1"));
        workers.rekey("a1", "alc_one", None);
        assert!(
            workers.idle_attempts(None).is_empty(),
            "retained under its allocation"
        );
        assert_eq!(workers.mark_unloading("alc_one"), Some(gpu(4_000_000_000)));
        assert_eq!(
            workers.mark_unloading("alc_one"),
            None,
            "one release per allocation"
        );
        assert!(workers.is_unloading_for_device("cuda:0"));
        // Unloading memory stays tracked.
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
        workers.fail_unload_unconfirmed(&["alc_one".to_owned()]);
        assert!(workers.unconfirmed_on("cuda:0"));
        assert_eq!(
            workers.unload_conflicts(None),
            Err(UnloadConflict::CleanupUnconfirmed)
        );
        // Shutdown never clears an unconfirmed hold.
        workers.clear_all_idle();
        assert!(workers.unconfirmed_on("cuda:0"));
        workers.insert_idle("alc_two", profile("v"), gpu(1));
        assert_eq!(workers.mark_unloading("alc_two"), Some(gpu(1)));
        workers.finish_unload(&["alc_two".to_owned()]);
        assert_eq!(workers.tracked_by_device()["cuda:0"], 4_000_000_000);
    }

    #[tokio::test]
    async fn shutdown_drains_release_sequences_within_its_deadline() {
        let workers = std::sync::Arc::new(LoadedWorkers::default());
        assert!(workers.releases_drained(std::time::Instant::now()).await);
        let running = workers.release_started();
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(50);
        assert!(
            !workers.releases_drained(soon).await,
            "a running release is not drained"
        );
        drop(running);
        assert!(
            workers
                .releases_drained(std::time::Instant::now() + std::time::Duration::from_secs(1))
                .await
        );
    }

    #[test]
    fn cpu_attempts_track_no_device_memory() {
        let workers = LoadedWorkers::default();
        workers.reserve_active(
            "a1",
            profile("v"),
            vec!["cpu:fixture".into()],
            Reservation {
                allocation: None,
                device_id: None,
                memory_bytes: 0,
                baseline_free_bytes: None,
                memory_model: None,
            },
        );
        assert!(workers.tracked_by_device().is_empty());
    }
}
