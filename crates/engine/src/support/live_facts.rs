//! Discovery facts of an explicit execution host (WE-P06/6, SD-C06). Real
//! engine owners supply them: the verified prepared profile (installation and
//! readiness) and the dispatch controller's loaded workers. Installation,
//! readiness, authorization, loaded state and eligibility stay independent:
//! preparation never implies loaded, and loaded state clears only with
//! confirmed cleanup (the controller's rule).
//!
//! Live accelerator availability (FEAT-07a AC-03) overlays eligibility only:
//! a prepared profile keeps `readiness: passed` while its required device is
//! missing, unhealthy, short of memory or unobserved.
use super::observations::{InspectionScope, ObservationFacts, ObservationSource, reason};
use crate::resources::{DeviceDispatchState, ResourceMonitor};
use dissect3d_api::{ObservationReason, TaskKey};
use std::sync::Arc;

/// A verified executable profile of the host.
#[derive(Clone, Debug)]
pub(crate) struct PreparedProfile {
    pub(crate) support_ref: String,
    pub(crate) task: TaskKey,
    pub(crate) runtime_ref: String,
    pub(crate) variant: String,
    /// The installed runtime realization the readiness check named.
    pub(crate) realization: String,
    pub(crate) check_id: String,
    pub(crate) fingerprint: String,
}

/// What the controller holds loaded for one exact selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LoadedFacts {
    NotLoaded,
    /// Held workers: the earliest load time and every reserved resource.
    Loaded {
        since_ms: u64,
        allocation_ids: Vec<String>,
    },
    /// An ended worker whose cleanup is not confirmed: still reported held.
    Unconfirmed {
        since_ms: u64,
        allocation_ids: Vec<String>,
    },
}

/// The controller's loaded workers, looked up by exact selection.
pub(crate) trait LoadedLookup: Send + Sync {
    fn loaded(&self, profile: &PreparedProfile) -> LoadedFacts;
    /// Engine-tracked bytes held on `device_id` (active, loaded and
    /// cleanup-unconfirmed allocations).
    fn tracked_bytes(&self, device_id: &str) -> u64;
}

/// The device a prepared profile needs, as the host declares it.
pub(crate) struct DeviceRequirement {
    pub(crate) resources: Arc<ResourceMonitor>,
    pub(crate) device_id: String,
    /// `None` when the profile declares no memory requirement.
    pub(crate) required_vram_bytes: Option<u64>,
}

pub(crate) struct ExecutionHostFacts {
    profiles: Vec<(PreparedProfile, Option<DeviceRequirement>)>,
    loaded: Arc<dyn LoadedLookup>,
}
impl ExecutionHostFacts {
    #[cfg(test)]
    pub(crate) fn new(profile: PreparedProfile, loaded: Arc<dyn LoadedLookup>) -> Self {
        Self::with_resources(profile, loaded, None)
    }

    /// Facts of a host whose prepared profile requires an accelerator.
    #[cfg(test)]
    pub(crate) fn with_resources(
        profile: PreparedProfile,
        loaded: Arc<dyn LoadedLookup>,
        device: Option<DeviceRequirement>,
    ) -> Self {
        Self::with_profiles(vec![(profile, device)], loaded)
    }

    pub(crate) fn with_profiles(
        profiles: Vec<(PreparedProfile, Option<DeviceRequirement>)>,
        loaded: Arc<dyn LoadedLookup>,
    ) -> Self {
        Self { profiles, loaded }
    }

    /// Overlay the live state of the required device on `facts`: blockers
    /// for a missing, unhealthy or too-full device, `hardware_unknown` when
    /// the device or its fit is unobserved. Readiness is left untouched.
    fn overlay_device(&self, facts: &mut ObservationFacts, device: Option<&DeviceRequirement>) {
        let Some(device) = device else {
            return;
        };
        let tracked = self.loaded.tracked_bytes(&device.device_id);
        match device.resources.device_state(&device.device_id, tracked) {
            DeviceDispatchState::Unavailable => facts.blockers.push(device_unavailable()),
            DeviceDispatchState::Unhealthy(_) => facts.blockers.push(reason(
                "device_unhealthy",
                "hardware",
                "wait_for_device_recovery",
            )),
            DeviceDispatchState::ProbeFailed => facts.unknowns.push(hardware_unknown()),
            DeviceDispatchState::Available {
                effective_free_bytes,
                ..
            } => match (device.required_vram_bytes, effective_free_bytes) {
                (Some(required), Some(free)) if free < required => facts.blockers.push(reason(
                    "insufficient_memory",
                    "hardware",
                    "free_device_memory",
                )),
                (Some(_), Some(_)) => {}
                // Unknown requirement or unobserved free memory (unified
                // memory, missing telemetry): never claimed to fit.
                (None, _) | (Some(_), None) => facts.unknowns.push(hardware_unknown()),
            },
        }
    }

    /// Installed, verified and executable: the facts of the prepared
    /// selection and of its runtime. Only unresolved fields still block.
    fn prepared(profile: &PreparedProfile, base: ObservationFacts, now: u64) -> ObservationFacts {
        ObservationFacts {
            installation_status: "present".into(),
            realization: Some(profile.realization.clone()),
            readiness_status: "passed".into(),
            freshness: "current".into(),
            check_id: Some(profile.check_id.clone()),
            fingerprint: Some(profile.fingerprint.clone()),
            blockers: without(
                base.blockers.clone(),
                &["execution_unavailable", "not_prepared"],
            ),
            // The CPU fixture's only resource is the central one-slot
            // reservation; no hardware requirement is left unchecked.
            unknowns: Vec::new(),
            authorization_status: "allowed".into(),
            evaluation_required: false,
            authorization_reasons: Vec::new(),
            observed_at_ms: Some(now),
            ..base
        }
    }
}

fn device_unavailable() -> ObservationReason {
    reason(
        "device_unavailable",
        "hardware",
        "connect_supported_accelerator",
    )
}

fn hardware_unknown() -> ObservationReason {
    reason("hardware_unknown", "hardware", "retry_device_probe")
}

fn without(reasons: Vec<ObservationReason>, codes: &[&str]) -> Vec<ObservationReason> {
    reasons
        .into_iter()
        .filter(|reason| !codes.contains(&reason.code.as_str()))
        .collect()
}

impl ObservationSource for ExecutionHostFacts {
    fn facts(&self, scope: &InspectionScope) -> ObservationFacts {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let base = ObservationFacts::phase_two(scope);
        let mut matching = self.profiles.iter().filter(|(profile, _)| match scope {
            InspectionScope::Selection(selection) => {
                selection.support_ref == profile.support_ref
                    && selection.task == profile.task
                    && selection.runtime_ref == profile.runtime_ref
                    && selection.variant == profile.variant
            }
            InspectionScope::Runtime { runtime_ref, .. } => runtime_ref == &profile.runtime_ref,
            InspectionScope::Binding {
                support_ref, task, ..
            } => support_ref == &profile.support_ref && task == &profile.task,
        });
        let matched = matching.next();
        let unique = matching.clone().next().is_none();
        match (scope, matched) {
            (InspectionScope::Selection(_), Some((profile, device))) if unique => {
                let (status, at, allocation_ids) = match self.loaded.loaded(profile) {
                    LoadedFacts::NotLoaded => ("not_loaded", now, Vec::new()),
                    LoadedFacts::Loaded {
                        since_ms,
                        allocation_ids,
                    } => ("loaded", since_ms, allocation_ids),
                    LoadedFacts::Unconfirmed {
                        since_ms,
                        allocation_ids,
                    } => ("unknown", since_ms, allocation_ids),
                };
                let mut facts = ObservationFacts {
                    loaded_status: status.into(),
                    loaded_at_ms: Some(at),
                    allocation_ids,
                    ..Self::prepared(profile, base, now)
                };
                // Unconfirmed cleanup still holds its allocation (AC-03).
                if status == "unknown" {
                    facts.blockers.push(reason(
                        "cleanup_unconfirmed",
                        "execution",
                        "confirm_worker_cleanup",
                    ));
                }
                self.overlay_device(&mut facts, device.as_ref());
                facts
            }
            (InspectionScope::Runtime { .. }, Some((profile, _)))
                if matching.all(|(other, _)| {
                    other.realization == profile.realization
                        && other.check_id == profile.check_id
                        && other.fingerprint == profile.fingerprint
                }) =>
            {
                Self::prepared(profile, base, now)
            }
            (InspectionScope::Runtime { .. }, Some(_)) => ObservationFacts {
                installation_status: "present".into(),
                blockers: without(
                    base.blockers.clone(),
                    &["execution_unavailable", "not_prepared"],
                ),
                unknowns: vec![reason(
                    "selection_required",
                    "readiness",
                    "select_runtime_and_variant",
                )],
                observed_at_ms: Some(now),
                ..base
            },
            // SD-C06: realization-scoped facts stay unknown until the
            // selection is complete; readiness and loaded keep their binding
            // values. Authorization is sourced independently.
            (InspectionScope::Binding { .. }, Some((_, device))) => {
                let mut facts = ObservationFacts {
                    installation_status: "unknown".into(),
                    blockers: without(
                        base.blockers.clone(),
                        &["execution_unavailable", "not_prepared"],
                    ),
                    // The Phase 2 placeholder is replaced by live checks.
                    unknowns: Vec::new(),
                    authorization_status: "allowed".into(),
                    evaluation_required: false,
                    authorization_reasons: Vec::new(),
                    observed_at_ms: Some(now),
                    ..base
                };
                if unique {
                    self.overlay_device(&mut facts, device.as_ref());
                }
                facts
            }
            // Execution exists here, but this profile is not prepared.
            _ => ObservationFacts {
                blockers: without(base.blockers.clone(), &["execution_unavailable"]),
                authorization_reasons: vec![reason(
                    "not_prepared",
                    "execution_authorization",
                    "prepare_not_implemented",
                )],
                loaded_at_ms: matches!(scope, InspectionScope::Selection(_)).then_some(now),
                observed_at_ms: Some(now),
                ..base
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::InspectionSelection;
    use std::sync::Mutex;

    struct Fixed(Mutex<LoadedFacts>);
    impl LoadedLookup for Fixed {
        fn loaded(&self, _: &PreparedProfile) -> LoadedFacts {
            self.0.lock().unwrap().clone()
        }
        fn tracked_bytes(&self, _: &str) -> u64 {
            0
        }
    }

    fn host(loaded: LoadedFacts) -> (ExecutionHostFacts, Arc<Fixed>) {
        let lookup = Arc::new(Fixed(Mutex::new(loaded)));
        let facts = ExecutionHostFacts::new(
            PreparedProfile {
                support_ref: "s@r2".into(),
                task: TaskKey::new("t", "1.0").unwrap(),
                runtime_ref: "rt@r2".into(),
                variant: "v".into(),
                realization: "real".into(),
                check_id: "chk".into(),
                fingerprint: "f".repeat(64),
            },
            lookup.clone(),
        );
        (facts, lookup)
    }

    fn selection(support_ref: &str, unresolved: &[&str]) -> InspectionScope {
        InspectionScope::Selection(InspectionSelection {
            support_ref: support_ref.into(),
            task: TaskKey::new("t", "1.0").unwrap(),
            runtime_ref: "rt@r2".into(),
            variant: "v".into(),
            unresolved_paths: unresolved.iter().map(|p| (*p).to_owned()).collect(),
        })
    }

    fn codes(reasons: &[dissect3d_api::ObservationReason]) -> Vec<&str> {
        reasons.iter().map(|r| r.code.as_str()).collect()
    }

    #[test]
    fn the_prepared_selection_is_installed_ready_eligible_and_not_loaded() {
        let (host, _) = host(LoadedFacts::NotLoaded);
        let facts = host.facts(&selection("s@r2", &[]));
        assert_eq!(facts.installation_status, "present");
        assert_eq!(facts.realization.as_deref(), Some("real"));
        assert_eq!(
            (facts.readiness_status.as_str(), facts.freshness.as_str()),
            ("passed", "current")
        );
        assert_eq!(facts.check_id.as_deref(), Some("chk"));
        assert_eq!(facts.authorization_status, "allowed");
        assert!(facts.blockers.is_empty() && facts.unknowns.is_empty());
        assert_eq!(facts.eligibility_status(), "eligible");
        // Preparation never implies loaded.
        assert_eq!(facts.loaded_status, "not_loaded");
        assert!(facts.allocation_ids.is_empty());
        assert!(facts.observed_at_ms.is_some() && facts.loaded_at_ms.is_some());
        // An unresolved field still blocks.
        let unresolved = host.facts(&selection("s@r2", &["/parameters/x"]));
        assert_eq!(
            codes(&unresolved.blockers),
            ["required_feature_unsupported"]
        );
        assert_eq!(unresolved.eligibility_status(), "blocked");
    }

    #[test]
    fn loaded_follows_the_controller_and_uncertain_cleanup_stays_held() {
        let (host, lookup) = host(LoadedFacts::Loaded {
            since_ms: 7,
            allocation_ids: vec!["cpu:fixture".into()],
        });
        let facts = host.facts(&selection("s@r2", &[]));
        assert_eq!(facts.loaded_status, "loaded");
        assert_eq!(facts.loaded_at_ms, Some(7));
        assert_eq!(facts.allocation_ids, vec!["cpu:fixture".to_owned()]);
        *lookup.0.lock().unwrap() = LoadedFacts::Unconfirmed {
            since_ms: 7,
            allocation_ids: vec!["cpu:fixture".into()],
        };
        let facts = host.facts(&selection("s@r2", &[]));
        assert_eq!(facts.loaded_status, "unknown");
        assert_eq!(facts.allocation_ids, vec!["cpu:fixture".to_owned()]);
        *lookup.0.lock().unwrap() = LoadedFacts::NotLoaded;
        assert_eq!(
            host.facts(&selection("s@r2", &[])).loaded_status,
            "not_loaded"
        );
    }

    #[test]
    fn binding_runtime_and_other_scopes_keep_their_independent_facts() {
        let (host, _) = host(LoadedFacts::Loaded {
            since_ms: 1,
            allocation_ids: vec!["cpu:fixture".into()],
        });
        let binding = host.facts(&InspectionScope::Binding {
            support_ref: "s@r2".into(),
            task: TaskKey::new("t", "1.0").unwrap(),
            unresolved_paths: Vec::new(),
        });
        assert_eq!(binding.installation_status, "unknown");
        assert_eq!(binding.readiness_status, "not_checked");
        assert_eq!(binding.loaded_status, "unknown");
        assert!(binding.allocation_ids.is_empty() && binding.loaded_at_ms.is_none());
        assert!(!codes(&binding.blockers).contains(&"execution_unavailable"));

        let runtime = host.facts(&InspectionScope::Runtime {
            runtime_ref: "rt@r2".into(),
            unresolved_paths: Vec::new(),
        });
        assert_eq!(runtime.installation_status, "present");
        assert_eq!(runtime.eligibility_status(), "eligible");

        // Another profile: execution exists, the profile is not prepared.
        let other = host.facts(&selection("s@r1", &[]));
        assert_eq!(other.installation_status, "absent");
        assert_eq!(codes(&other.blockers), ["not_prepared"]);
        assert_eq!(other.loaded_status, "not_loaded");
        assert_eq!(other.eligibility_status(), "blocked");
        assert_eq!(codes(&other.authorization_reasons), ["not_prepared"]);
    }

    #[test]
    fn two_prepared_profiles_keep_checks_and_realizations_separate() {
        let (single, lookup) = host(LoadedFacts::NotLoaded);
        let first = single.profiles[0].0.clone();
        let second = PreparedProfile {
            support_ref: "s@r3".into(),
            realization: "other-realization".into(),
            check_id: "other-check".into(),
            ..first.clone()
        };
        let host = ExecutionHostFacts::with_profiles(vec![(first, None), (second, None)], lookup);
        let first = host.facts(&selection("s@r2", &[]));
        let second = host.facts(&selection("s@r3", &["tasks[0].task_shape"]));
        assert_eq!(first.check_id.as_deref(), Some("chk"));
        assert_eq!(second.check_id.as_deref(), Some("other-check"));
        assert_eq!(second.realization.as_deref(), Some("other-realization"));
        assert_eq!(second.readiness_status, "passed");
        assert_eq!(second.eligibility_status(), "blocked");
        let runtime = host.facts(&InspectionScope::Runtime {
            runtime_ref: "rt@r2".into(),
            unresolved_paths: Vec::new(),
        });
        assert_eq!(runtime.installation_status, "present");
        assert!(runtime.realization.is_none());
        assert_ne!(runtime.eligibility_status(), "eligible");
        assert_eq!(
            host.facts(&selection("s@r1", &[])).installation_status,
            "absent"
        );
    }
}

#[cfg(test)]
#[path = "live_facts_tests.rs"]
mod resource_tests;
