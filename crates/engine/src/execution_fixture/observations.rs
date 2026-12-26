//! Discovery facts of the explicit execution host come from the verified
//! prepared profile from the readiness snapshot built at `load()`, and the
//! controller's loaded workers.
use crate::execution::loaded::{LoadedProfile, LoadedWorkers};
use crate::submission_fixture::PreparedReadiness;
use crate::support::live_facts::{
    DeviceRequirement, ExecutionHostFacts, LoadedFacts, LoadedLookup, PreparedProfile,
};
use std::sync::Arc;

impl LoadedLookup for LoadedWorkers {
    fn loaded(&self, profile: &PreparedProfile) -> LoadedFacts {
        LoadedFacts::for_profile(
            self,
            &LoadedProfile {
                support_ref: profile.support_ref.clone(),
                task_id: profile.task.id().to_owned(),
                task_version: profile.task.version().to_owned(),
                runtime_ref: profile.runtime_ref.clone(),
                variant: profile.variant.clone(),
            },
        )
    }

    fn tracked_bytes(&self, device_id: &str) -> u64 {
        self.tracked_by_device()
            .get(device_id)
            .copied()
            .unwrap_or(0)
    }
}

/// The execution host's observation source; `device` is the accelerator its
/// first prepared profile requires, if any. Python adapter profiles use CPU.
pub(crate) fn host_facts(
    readiness: &PreparedReadiness,
    python: &[PreparedReadiness],
    loaded: Arc<LoadedWorkers>,
    device: Option<DeviceRequirement>,
) -> ExecutionHostFacts {
    let profile = |readiness: &PreparedReadiness| {
        let resolved = &readiness.resolved;
        PreparedProfile {
            support_ref: resolved.support_ref.clone(),
            task: resolved.task.clone(),
            runtime_ref: resolved.runtime_ref.clone(),
            variant: resolved.variant.clone(),
            realization: readiness.snapshot.runtime_realization.clone(),
            check_id: readiness.snapshot.check_id.clone(),
            fingerprint: readiness.snapshot.fingerprint.as_str().to_owned(),
        }
    };
    let mut profiles = vec![(profile(readiness), device)];
    profiles.extend(python.iter().map(|readiness| (profile(readiness), None)));
    ExecutionHostFacts::with_profiles(profiles, loaded)
}
