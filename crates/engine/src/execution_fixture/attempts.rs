//! WE-P06/3 attempt source for the explicitly prepared r2 package: the
//! controller's eligibility and attempt preparation from verified prepared
//! support, its readiness facts and the job's exact captured resolution.
//!
//! Only the captured `ResolvedJob` bytes from the Store are read; nothing is
//! re-resolved, remapped or re-read from a source. A job whose captured
//! selection or readiness is not exactly this prepared profile (for example an
//! r1 job) stays blocked with its place, and is never remapped to r2. Each
//! attempt re-verifies the installed worker before launch, writes its private
//! files and hands the worker only inherited read-only handles and one staging
//! folder. The worker is launched only through the contained platform launcher.
//!
//! A host started with `--fixture-require-device` gates eligibility on that
//! accelerator (FEAT-07a): the job reserves the device itself, so one attempt
//! holds it at a time, and the worker receives it as its device grant.
use super::preparation::PreparedExecutionFixture;
use super::{ADAPTER_ID, ADAPTER_REVISION, FEATURES, FixtureParameters, STAGES};
use crate::domain::resources::DeviceGrant;
use crate::execution::attempt_files::{AttemptInput, prepare_attempt_files};
use crate::execution::controller::{AttemptSource, PreparedAttempt};
use crate::execution::launcher::PlatformLauncher;
use crate::execution::legality::WorkerExpectation;
use crate::execution::loaded::LoadedWorkers;
use crate::execution::scheduler::Eligibility;
use crate::execution::types::{AttemptPlan, SupervisionLimits};
use crate::resources::{DeviceDispatchState, ResourceMonitor};
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use crate::submission::admission::PreparedAdmission;
use dissect3d_api::{AcceleratorKind, InputIdentity, ResolvedJob};
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::sync::{Arc, Mutex, PoisonError};

/// The one resource the CPU fixture profile reserves (WE-002).
pub(crate) const CPU_RESOURCE: &str = "cpu:fixture";
/// The fixture's single input role.
const MESH_ROLE: &str = "mesh";
/// Safe blocker for a captured job this prepared profile cannot execute.
pub(crate) const NOT_EXECUTABLE: &str = "profile_not_executable";

/// What one captured job needs from its resolution.
struct Captured {
    input: InputIdentity,
    parameters: FixtureParameters,
}

/// The accelerator a fixture host's profile requires.
pub(crate) struct DeviceGate {
    pub(crate) resources: Arc<ResourceMonitor>,
    /// The controller's workers, for engine-tracked device memory.
    pub(crate) loaded: Arc<LoadedWorkers>,
    pub(crate) device_id: String,
    pub(crate) required_vram_bytes: Option<u64>,
}

impl DeviceGate {
    /// Whether the device can take this attempt now, from live facts.
    fn eligibility(&self) -> Eligibility {
        let tracked = self
            .loaded
            .tracked_by_device()
            .get(&self.device_id)
            .copied()
            .unwrap_or(0);
        match self.resources.device_state(&self.device_id, tracked) {
            DeviceDispatchState::Unavailable => Eligibility::Blocked("device_unavailable"),
            // An escaped or uncertain process may still hold the device. This
            // precedes `device_unhealthy`, so a recovery probe (armed only by
            // that blocker) never restores health while the hold remains.
            _ if self.loaded.unconfirmed_on(&self.device_id) => {
                Eligibility::Blocked("cleanup_unconfirmed")
            }
            DeviceDispatchState::Unhealthy(_) => Eligibility::Blocked("device_unhealthy"),
            DeviceDispatchState::ProbeFailed => Eligibility::Blocked("hardware_unknown"),
            // An idle allocation being unloaded still occupies the device.
            _ if self.loaded.is_unloading_for_device(&self.device_id) => {
                Eligibility::Blocked("insufficient_memory")
            }
            DeviceDispatchState::Available {
                effective_free_bytes,
                ..
            } => match (self.required_vram_bytes, effective_free_bytes) {
                (Some(required), Some(free)) if free < required => {
                    Eligibility::Blocked("insufficient_memory")
                }
                // An unknown fit dispatches without a memory-fit claim.
                _ => Eligibility::Ready {
                    resources: vec![self.device_id.clone()],
                },
            },
        }
    }

    fn grant(&self) -> Option<DeviceGrant> {
        let accelerator_kind = if self.device_id.starts_with("cuda:") {
            AcceleratorKind::Cuda
        } else if self.device_id.starts_with("mps:") {
            AcceleratorKind::Mps
        } else {
            return None;
        };
        Some(DeviceGrant {
            device_id: self.device_id.clone(),
            accelerator_kind,
            memory_budget_bytes: self.required_vram_bytes,
        })
    }
}

pub(crate) struct FixtureAttempts {
    fixture: PreparedExecutionFixture,
    admission: PreparedAdmission,
    root: Arc<OwnedRoot>,
    limits: SupervisionLimits,
    device: Option<DeviceGate>,
    /// A failure code the next `fail_execution` attempt reports, once.
    fail_code_once: Mutex<Option<String>>,
}

impl FixtureAttempts {
    /// `root` is the prepared engine data root the fixture was loaded from.
    pub(crate) fn new(fixture: PreparedExecutionFixture, root: Arc<OwnedRoot>) -> Self {
        let admission = PreparedAdmission::from_verified_fixture(&fixture.readiness);
        Self {
            fixture,
            admission,
            root,
            limits: SupervisionLimits::CONTRACT,
            device: None,
            fail_code_once: Mutex::new(None),
        }
    }

    /// The next `fail_execution` attempt declares `code` (FEAT-07a S-06).
    pub(crate) fn with_fail_code_once(self, code: Option<String>) -> Self {
        *self
            .fail_code_once
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = code;
        self
    }

    /// The profile requires `device`: eligibility follows its live state.
    pub(crate) fn with_device(mut self, device: Option<DeviceGate>) -> Self {
        self.device = device;
        self
    }

    /// Test-only: tighter supervision bounds, never above the contract.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: SupervisionLimits) -> Self {
        assert!(limits.within_contract(), "test limits above the contract");
        self.limits = limits;
        self
    }

    /// The captured job, if it is exactly this prepared profile.
    fn captured(&self, resolved_json: &str) -> Option<Captured> {
        let resolved: ResolvedJob = serde_json::from_str(resolved_json).ok()?;
        if !self.admission.covers(&resolved) {
            return None;
        }
        let [(role, inputs)] =
            <[_; 1]>::try_from(resolved.inputs.into_iter().collect::<Vec<_>>()).ok()?;
        let [input] = <[_; 1]>::try_from(inputs).ok()?;
        if role != MESH_ROLE {
            return None;
        }
        let parameters = serde_json::to_vec(&resolved.effective_parameters).ok()?;
        let parameters = FixtureParameters::parse(&parameters)?;
        Some(Captured { input, parameters })
    }
}

impl AttemptSource for FixtureAttempts {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        match (self.captured(&candidate.resolved_json), &self.device) {
            (None, _) => Eligibility::Blocked(NOT_EXECUTABLE),
            (Some(_), Some(device)) => device.eligibility(),
            (Some(_), None) => Eligibility::Ready {
                resources: vec![CPU_RESOURCE.to_owned()],
            },
        }
    }

    fn device_id(&self, _record: &DispatchRecord) -> Option<String> {
        self.device.as_ref().map(|device| device.device_id.clone())
    }

    fn memory_bytes(&self, _record: &DispatchRecord) -> u64 {
        self.device
            .as_ref()
            .and_then(|device| device.required_vram_bytes)
            .unwrap_or(0)
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<PlatformLauncher>, ()> {
        let Captured { input, parameters } = self.captured(&record.resolved_json).ok_or(())?;
        // Re-verifies the installed worker (and guardian) bytes first.
        let mut command = self.fixture.command(&self.root).map_err(|_| ())?;
        // Consumed only once this attempt is fully prepared (below).
        let fail_code = parameters
            .fail_execution
            .then(|| {
                self.fail_code_once
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
            .flatten();
        if let Some(code) = &fail_code {
            command
                .environment
                .push((super::FAIL_CODE_ENV.into(), code.into()));
        }
        let path = RelativePath::parse(format!("inputs/data/{}.bin", input.input_id.as_str()))
            .map_err(|_| ())?;
        // The worker's inherited view shares this open's file offset on Unix
        // (a duplicated descriptor), so publication re-verifies the input
        // through its own independent open, never through this one.
        let worker_view = self.root.open_immutable_input(&path).map_err(|_| ())?;
        let input_reader = self.root.open_immutable_input(&path).map_err(|_| ())?;
        let handles = prepare_attempt_files(
            &self.root,
            &record.attempt_id,
            &self.fixture.resolution_document,
            &parameters.to_document(),
            &[AttemptInput {
                role: MESH_ROLE,
                reader: &worker_view,
                sha256: input.sha256.as_str(),
                byte_length: input.byte_length,
            }],
            &mut command,
        )
        .map_err(|_| ())?;
        let plan = AttemptPlan {
            expectation: WorkerExpectation {
                worker_build_sha256: self.fixture.worker_sha256.clone(),
                adapter_id: ADAPTER_ID.into(),
                adapter_revision: ADAPTER_REVISION.into(),
                required_features: FEATURES.iter().map(|f| (*f).to_owned()).collect(),
                resolution_sha256: handles.resolution_sha256,
            },
            resolution_handle: handles.resolution_handle,
            inputs: handles.inputs,
            output_staging_handle: handles.output_staging_handle,
            effective_parameters_handle: handles.effective_parameters_handle,
            stages: STAGES,
            limits: self.limits,
            device_grant: self.device.as_ref().and_then(DeviceGate::grant),
        };
        if fail_code.is_some() {
            // Prepared: this attempt launches with the one-shot code.
            self.fail_code_once
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        Ok(PreparedAttempt {
            plan,
            launcher: PlatformLauncher::new(command),
            staging: handles.staging,
            input,
            input_reader,
        })
    }
}

#[cfg(test)]
mod device_gate_tests {
    use super::*;
    use crate::domain::resources::ResourcePolicy;
    use crate::execution::loaded::{LoadedProfile, Reservation};
    use crate::resources::ProbeConfig;
    use dissect3d_api::MemoryModel;
    use dissect3d_platform::{ProbeExitStatus, ProbeOutput};

    fn monitor(free: Option<u64>) -> Arc<ResourceMonitor> {
        let script = move || {
            let stdout = free.map(|free| {
                format!(
                    r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
                    "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
                    "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
                    "total_bytes":17179869184,"driver_free_bytes":{free},
                    "total_unified_bytes":null,"recommended_working_set_bytes":null,
                    "current_allocated_bytes":null}}}}]}}"#
                )
            });
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(if stdout.is_some() { 0 } else { 1 }),
                stdout: stdout.unwrap_or_default().into_bytes(),
                stdout_truncated: false,
                stderr: Vec::new(),
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        };
        let monitor = Arc::new(ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(script)),
            ResourcePolicy::default(),
        ));
        monitor.refresh_blocking();
        monitor
    }

    fn gate(monitor: Arc<ResourceMonitor>, device_id: &str, required: Option<u64>) -> DeviceGate {
        DeviceGate {
            resources: monitor,
            loaded: Arc::new(LoadedWorkers::default()),
            device_id: device_id.into(),
            required_vram_bytes: required,
        }
    }

    fn blocked(gate: &DeviceGate) -> Option<&'static str> {
        match gate.eligibility() {
            Eligibility::Blocked(code) => Some(code),
            Eligibility::Ready { resources } => {
                assert_eq!(resources, vec![gate.device_id.clone()], "the device itself");
                None
            }
        }
    }

    fn hold(gate: &DeviceGate, attempt: &str, bytes: u64) {
        let profile = LoadedProfile {
            support_ref: "s@r2".into(),
            task_id: "t".into(),
            task_version: "1.0".into(),
            runtime_ref: "rt@r2".into(),
            variant: "v".into(),
        };
        gate.loaded.reserve_active(
            attempt,
            profile,
            vec![gate.device_id.clone()],
            Reservation {
                device_id: Some(gate.device_id.clone()),
                memory_bytes: bytes,
                baseline_free_bytes: Some(16_000_000_000),
                memory_model: Some(MemoryModel::DiscreteVram),
            },
        );
    }

    #[test]
    fn the_gate_reserves_the_device_and_blocks_on_live_facts() {
        let free = gate(monitor(Some(16_000_000_000)), "cuda:0", Some(4_000_000_000));
        assert_eq!(blocked(&free), None);
        assert_eq!(
            blocked(&gate(
                monitor(Some(1_000_000_000)),
                "cuda:0",
                Some(4_000_000_000)
            )),
            Some("insufficient_memory")
        );
        assert_eq!(
            blocked(&gate(monitor(Some(16_000_000_000)), "cuda:1", None)),
            Some("device_unavailable")
        );
        assert_eq!(
            blocked(&gate(monitor(None), "cuda:0", None)),
            Some("hardware_unknown")
        );
        // Unknown required memory dispatches without a fit claim.
        assert_eq!(blocked(&gate(monitor(Some(1)), "cuda:0", None)), None);

        let sick = gate(monitor(Some(16_000_000_000)), "cuda:0", None);
        sick.resources
            .mark_unhealthy("cuda:0", "reclamation_timeout");
        assert_eq!(blocked(&sick), Some("device_unhealthy"));
    }

    #[test]
    fn tracked_and_unconfirmed_holds_count_against_the_device() {
        // min(16 GB, 17.18 GB - 14 GB) < 4 GB.
        let gate = gate(monitor(Some(16_000_000_000)), "cuda:0", Some(4_000_000_000));
        hold(&gate, "a1", 14_000_000_000);
        assert_eq!(blocked(&gate), Some("insufficient_memory"));
        gate.loaded.cleaned("a1");
        assert_eq!(blocked(&gate), None);
        hold(&gate, "a2", 1);
        gate.loaded.cleanup_unconfirmed("a2");
        assert_eq!(blocked(&gate), Some("cleanup_unconfirmed"));
    }

    #[test]
    fn grants_name_the_one_device_and_its_budget() {
        let cuda = gate(monitor(None), "cuda:0", Some(4_000_000_000));
        assert_eq!(
            cuda.grant(),
            Some(DeviceGrant {
                device_id: "cuda:0".into(),
                accelerator_kind: AcceleratorKind::Cuda,
                memory_budget_bytes: Some(4_000_000_000),
            })
        );
        let mps = gate(monitor(None), "mps:0", None);
        assert_eq!(
            mps.grant()
                .map(|grant| (grant.accelerator_kind, grant.memory_budget_bytes)),
            Some((AcceleratorKind::Mps, None))
        );
    }
}
