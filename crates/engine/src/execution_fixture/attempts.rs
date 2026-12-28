//! The controller's attempt source for the prepared r2 package checks
//! eligibility and prepares each attempt using verified support, readiness
//! facts and the job's exact captured resolution.
//!
//! Only the captured `ResolvedJob` bytes from the Store are read; nothing is
//! re-resolved, remapped or re-read from a source. A job whose captured
//! selection or readiness is not exactly this prepared profile (for example an
//! r1 job) stays blocked with its place, and is never remapped to r2. Each
//! attempt re-verifies the installed worker before launch, writes its private
//! files and hands the worker only inherited read-only handles and one staging
//! folder. The worker is launched only through the contained platform launcher.
//!
//! A host started with `--fixture-require-device` gates the legacy r2
//! fixture on that accelerator. The job reserves the device and
//! its worker receives a device grant. Python profiles continue to use CPU.
use super::packages::{HostLaunch, PythonProfile};
use super::preparation::PreparedExecutionFixture;
use super::{ADAPTER_ID, ADAPTER_REVISION, FEATURES, FixtureParameters, STAGES};
use crate::domain::resources::{
    DeviceGrant, SampledMemory, effective_free_bytes, vram_is_insufficient,
};
use crate::execution::attempt_files::{AttemptInput, prepare_attempt_files};
use crate::execution::controller::{AttemptSource, BoundAttempt, PreparedAttempt};
use crate::execution::launcher::PlatformLauncher;
use crate::execution::legality::WorkerExpectation;
use crate::execution::loaded::LoadedWorkers;
use crate::execution::scheduler::{Eligibility, QueueEligibility, QueuedDevice};
use crate::execution::shutdown::ShutdownClock;
use crate::execution::types::{AttemptPlan, SupervisionLimits};
use crate::resources::{DeviceDispatchState, DeviceSelector, ResourceMonitor};
use crate::store::allocations::DispatchEvidence;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use crate::submission::admission::PreparedAdmission;
use dissect3d_api::{AcceleratorKind, InputIdentity, ResolvedJob};
use dissect3d_platform::{OwnedRoot, RelativePath};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The one resource the CPU fixture profile reserves.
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

/// The prepared profile a captured job belongs to.
enum Profile<'a> {
    Fixture(Captured),
    Python(&'a PythonProfile, Box<ResolvedJob>),
}

/// Python adapter profiles of this host and their launch options.
pub(crate) struct PythonHost {
    pub(crate) profiles: Vec<PythonProfile>,
    pub(crate) launch: HostLaunch,
    pub(crate) host_sha256: String,
    pub(crate) repo_root: PathBuf,
    pub(crate) evidence: Option<crate::domain::conformance::EvidenceObserver>,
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
    async fn observe_dispatch(&self, model_id: String, shutdown: &ShutdownClock) -> Eligibility {
        if self.loaded.unconfirmed_on(&self.device_id) {
            return Eligibility::Blocked("cleanup_unconfirmed");
        }
        if self.loaded.is_unloading_for_device(&self.device_id) {
            return Eligibility::Blocked("insufficient_memory");
        }
        if matches!(
            self.resources.device_state(&self.device_id, 0),
            DeviceDispatchState::Unhealthy(_)
        ) {
            return Eligibility::Blocked("device_unhealthy");
        }
        let policy = self.resources.policy();
        let deadline = Instant::now()
            + Duration::from_millis(policy.probe_timeout_ms.min(policy.reclamation_timeout_ms));
        let selector = DeviceSelector::Ordinal(self.device_id.clone());
        let sample = tokio::select! {
            biased;
            _ = shutdown.started() => return Eligibility::Stopping,
            sample = self.resources.fresh_sample(&selector, deadline) => sample,
        };
        let Ok(sample) = sample else {
            return Eligibility::Blocked("hardware_unknown");
        };
        let tracked_on_device = self
            .loaded
            .tracked_by_device()
            .get(&self.device_id)
            .copied()
            .unwrap_or(0);
        match &sample.memory {
            SampledMemory::Discrete {
                total_bytes,
                free_bytes,
                ..
            } if self.device_id.starts_with("cuda:") => {
                if vram_is_insufficient(
                    self.required_vram_bytes,
                    effective_free_bytes(Some(*total_bytes), Some(*free_bytes), tracked_on_device),
                    policy.vram_headroom_bytes,
                ) {
                    return Eligibility::Blocked("insufficient_memory");
                }
            }
            SampledMemory::Unified if self.device_id.starts_with("mps:") => {}
            _ => return Eligibility::Blocked("hardware_unknown"),
        }
        Eligibility::Observed(Box::new(DispatchEvidence {
            model_id,
            sample,
            deadline,
            required_bytes: self.required_vram_bytes,
            tracked_on_device,
        }))
    }

    fn queued_device(&self) -> QueuedDevice {
        QueuedDevice {
            device_id: self.device_id.clone(),
            required_bytes: self.required_vram_bytes,
            fixture: true,
            readiness: None,
        }
    }

    /// Whether the device can take this attempt now, from live facts.
    fn eligibility(&self) -> Eligibility {
        self.queued_device()
            .eligibility(&self.resources, &self.loaded)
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
    python: Option<(PythonHost, Vec<PreparedAdmission>)>,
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
            python: None,
        }
    }

    /// Also execute the Python adapter profiles.
    pub(crate) fn with_python(mut self, host: Option<PythonHost>) -> Self {
        self.python = host.map(|host| {
            let admissions = host
                .profiles
                .iter()
                .map(|profile| PreparedAdmission::from_verified_fixture(&profile.readiness))
                .collect();
            (host, admissions)
        });
        self
    }

    /// The next `fail_execution` attempt declares `code`.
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

    /// Test-only supervision bounds capped by `SupervisionLimits::CONTRACT`.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: SupervisionLimits) -> Self {
        assert!(
            limits.within(SupervisionLimits::CONTRACT),
            "test limits above the contract"
        );
        self.limits = limits;
        self
    }

    /// The prepared profile of a captured job, if any covers it exactly.
    fn profile(&self, resolved_json: &str) -> Option<Profile<'_>> {
        if let Some(captured) = self.captured(resolved_json) {
            return Some(Profile::Fixture(captured));
        }
        let (host, admissions) = self.python.as_ref()?;
        let resolved: ResolvedJob = serde_json::from_str(resolved_json).ok()?;
        let index = admissions
            .iter()
            .position(|admission| admission.covers(&resolved))?;
        Some(Profile::Python(&host.profiles[index], Box::new(resolved)))
    }

    /// The captured job, if it is exactly the r2 fixture profile.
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

    fn legacy_device(&self, resolved_json: &str) -> Option<&DeviceGate> {
        let device = self.device.as_ref()?;
        self.captured(resolved_json).map(|_| device)
    }

    fn python_cuda_mismatch(&self) -> bool {
        self.python
            .as_ref()
            .is_some_and(|(host, _)| host.launch.fixture_cuda_mismatch)
    }
}

impl FixtureAttempts {
    /// Prepare one shared-host attempt: every captured input as a role-tagged
    /// inherited handle, the profile's resolution document, a private scratch
    /// folder, and a part-set publication bound to the declared policy.
    fn prepare_python(
        &self,
        record: &DispatchRecord,
        profile: &PythonProfile,
        resolved: ResolvedJob,
    ) -> Result<PreparedAttempt<PlatformLauncher>, ()> {
        let (host, _) = self.python.as_ref().ok_or(())?;
        let parameters = serde_json::to_vec(&resolved.effective_parameters).map_err(|_| ())?;
        let mut roles = Vec::new();
        for (role, identity) in resolved.inputs.into_iter().flat_map(|(role, identities)| {
            identities
                .into_iter()
                .map(move |input| (role.clone(), input))
        }) {
            let path =
                RelativePath::parse(format!("inputs/data/{}.bin", identity.input_id.as_str()))
                    .map_err(|_| ())?;
            // Separate opens: the worker's view may share its file offset.
            let worker_view = self.root.open_immutable_input(&path).map_err(|_| ())?;
            let reader = self.root.open_immutable_input(&path).map_err(|_| ())?;
            roles.push((role, identity, worker_view, reader));
        }
        let folder =
            crate::execution::attempt_files::attempt_folder(&record.attempt_id).map_err(|_| ())?;
        let scratch_path = self.root.path_for_native_vfs(&folder).join("scratch");
        let mut command = profile
            .command(
                &host.launch,
                &host.repo_root,
                self.fixture.guardian(),
                &scratch_path,
            )
            .map_err(|_| ())?;
        let attempt_inputs: Vec<AttemptInput<'_>> = roles
            .iter()
            .map(|(role, identity, view, _)| AttemptInput {
                role,
                reader: view,
                sha256: identity.sha256.as_str(),
                byte_length: identity.byte_length,
            })
            .collect();
        let handles = prepare_attempt_files(
            &self.root,
            &record.attempt_id,
            &profile.resolution_document,
            &parameters,
            &attempt_inputs,
            &mut command,
        )
        .map_err(|_| ())?;
        let scratch =
            RelativePath::parse(format!("{}/scratch", folder.as_str())).map_err(|_| ())?;
        self.root
            .ensure_private_directory(&scratch)
            .map_err(|_| ())?;
        let mut launcher = PlatformLauncher::new(command);
        // The shared Python host recognizes the CUDA gate. The legacy CPU
        // executable never receives it, even when testing synthetic VRAM.
        let device_grant = if let Some(grant) = &record.allocation {
            if let Some(physical) = &grant.physical_id {
                launcher = launcher.with_start_gate(Some(physical)).map_err(|_| ())?;
                Some(DeviceGrant {
                    device_id: grant.device_id.clone(),
                    accelerator_kind: AcceleratorKind::Cuda,
                    memory_budget_bytes: grant.tracked_bytes,
                })
            } else {
                return Err(());
            }
        } else {
            None
        };
        let plan = AttemptPlan {
            expectation: WorkerExpectation {
                worker_build_sha256: host.host_sha256.clone(),
                adapter_id: profile.adapter_id.clone(),
                adapter_revision: profile.adapter_revision.clone(),
                required_features: profile.required_features.clone(),
                resolution_sha256: handles.resolution_sha256,
            },
            resolution_handle: handles.resolution_handle,
            inputs: handles.inputs,
            output_staging_handle: handles.output_staging_handle,
            effective_parameters_handle: handles.effective_parameters_handle,
            stage_policy: crate::execution::progress::StagePolicy::BoundedSafeCode,
            publication_mode: crate::domain::publication_policy::PublicationLimitsMode::PartSet10,
            limits: self.limits,
            device_grant,
            qualification: None,
            #[cfg(feature = "test-support")]
            evidence: host.evidence.clone(),
        };
        let inputs = roles
            .into_iter()
            .map(
                |(role, identity, _, reader)| crate::execution::types::VerifiedAttemptInput {
                    role,
                    identity,
                    reader,
                },
            )
            .collect();
        Ok(PreparedAttempt {
            plan,
            launcher,
            staging: handles.staging,
            inputs,
            part_set: Some(profile.part_set.clone()),
        })
    }
}

impl AttemptSource for FixtureAttempts {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        match (self.profile(&candidate.resolved_json), &self.device) {
            (None, _) => Eligibility::Blocked(NOT_EXECUTABLE),
            (Some(Profile::Fixture(_)), Some(device)) => device.eligibility(),
            (Some(Profile::Python(..)), Some(device)) if self.python_cuda_mismatch() => {
                device.eligibility()
            }
            (Some(_), _) => Eligibility::Ready {
                resources: vec![CPU_RESOURCE.to_owned()],
            },
        }
    }

    fn queued_eligibility(&self, candidate: &QueuedCandidate) -> QueueEligibility {
        match (self.profile(&candidate.resolved_json), &self.device) {
            (Some(Profile::Fixture(_)), Some(device)) => {
                QueueEligibility::Device(device.queued_device())
            }
            (Some(Profile::Python(..)), Some(device)) if self.python_cuda_mismatch() => {
                QueueEligibility::Device(device.queued_device())
            }
            (None, _) => Eligibility::Blocked(NOT_EXECUTABLE).into(),
            (Some(_), _) => Eligibility::Ready {
                resources: vec![CPU_RESOURCE.to_owned()],
            }
            .into(),
        }
    }

    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        clock: &ShutdownClock,
    ) -> Eligibility {
        let uses_fixture_device = match self.profile(&candidate.resolved_json) {
            Some(Profile::Fixture(_)) => true,
            Some(Profile::Python(..)) => self.python_cuda_mismatch(),
            None => false,
        };
        let Some(device) = self.device.as_ref().filter(|_| uses_fixture_device) else {
            return self.eligibility(candidate);
        };
        let Ok(resolved) = serde_json::from_str::<ResolvedJob>(&candidate.resolved_json) else {
            return Eligibility::Blocked(NOT_EXECUTABLE);
        };
        tokio::runtime::Handle::current()
            .block_on(device.observe_dispatch(resolved.selection.support_id, clock))
    }

    fn device_id(&self, record: &DispatchRecord) -> Option<String> {
        self.legacy_device(&record.resolved_json)
            .map(|device| device.device_id.clone())
    }

    fn memory_bytes(&self, record: &DispatchRecord) -> u64 {
        self.legacy_device(&record.resolved_json)
            .and_then(|device| device.required_vram_bytes)
            .unwrap_or(0)
    }

    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        let selection = match self.profile(&record.resolved_json).ok_or(())? {
            Profile::Fixture(_) => &self.fixture.resolved,
            Profile::Python(profile, _) => &profile.readiness.resolved,
        };
        let binding = selection.task_type.binding().ok_or(())?;
        Ok((self.prepare(record)?, binding))
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<PlatformLauncher>, ()> {
        let Captured { input, parameters } = match self.profile(&record.resolved_json).ok_or(())? {
            Profile::Fixture(captured) => captured,
            Profile::Python(profile, resolved) => {
                return self.prepare_python(record, profile, *resolved);
            }
        };
        // Re-verifies the installed worker (and guardian) bytes first.
        let mut command = self.fixture.command(&self.root).map_err(|_| ())?;
        if let Some((payload, fault)) = crate::publication::surface_probe::worker_input() {
            command
                .environment
                .push(("D3D_SURFACE_PAYLOAD".into(), payload.into()));
            command
                .environment
                .push(("D3D_SURFACE_FAULT".into(), fault.into()));
        }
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
            stage_policy: crate::execution::progress::StagePolicy::Fixed(STAGES),
            publication_mode: crate::domain::publication_policy::PublicationLimitsMode::Rp01,
            limits: self.limits,
            device_grant: self.device.as_ref().and_then(DeviceGate::grant),
            qualification: None,
            #[cfg(feature = "test-support")]
            evidence: None,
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
            launcher: crate::execution::boundary_probe::verification(
                PlatformLauncher::new(command),
                &self.root,
            ),
            staging: handles.staging,
            inputs: vec![crate::execution::types::VerifiedAttemptInput {
                role: MESH_ROLE.into(),
                identity: input,
                reader: input_reader,
            }],
            part_set: None,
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
            Eligibility::Observed(_) | Eligibility::Managed { .. } | Eligibility::Stopping => {
                panic!("expected cached eligibility")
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
                allocation: None,
                device_id: Some(gate.device_id.clone()),
                memory_bytes: bytes,
                baseline_free_bytes: Some(16_000_000_000),
                memory_model: Some(MemoryModel::DiscreteVram),
            },
        );
    }

    #[test]
    fn legacy_device_gate_leaves_the_python_profile_on_cpu() {
        use super::super::packages::{load_package, python_profiles, repo_root};
        use super::super::preparation::load;
        use crate::execution::supervisor_tests::dispatch;
        use crate::submission_fixture::{PreparedReadiness, selection_snapshot_value};
        use crate::support::{Catalog, DiscoveryLimits};
        use dissect3d_platform::RootPurpose;
        use serde_json::json;

        let (_temp, root) = super::super::preparation_tests::prepared();
        let root = Arc::new(OwnedRoot::open(&root, RootPurpose::EngineData).unwrap());
        let fixture = load(&root).unwrap();
        let repo_root = repo_root();
        let package = load_package(&repo_root.join("adapters/reference/image-part-count")).unwrap();
        let catalog =
            Catalog::from_packages(vec![package.package.clone()], DiscoveryLimits::default())
                .unwrap();
        let launch = HostLaunch::default();
        let host_sha256 = "a".repeat(64);
        let profiles = python_profiles(&catalog, &[package], &launch, &host_sha256).unwrap();
        let resolution = |readiness: &PreparedReadiness, inputs| {
            json!({
                "selection": selection_snapshot_value(&readiness.resolved),
                "effective_parameters": {},
                "inputs": inputs,
                "readiness": readiness.snapshot,
                "validation": [],
                "evidence_scope": "controlled-test-only",
            })
            .to_string()
        };
        let legacy = resolution(
            &fixture.readiness,
            json!({"mesh": [{
                "input_id": format!("inp_{}", "a".repeat(32)),
                "media_type": "model/obj",
                "byte_length": 1,
                "sha256": "a".repeat(64),
            }]}),
        );
        let python = resolution(&profiles[0].readiness, json!({}));
        let device = "cuda:0";
        let budget = 4_000_000_000;
        let monitor = monitor(Some(16_000_000_000));
        let attempts = FixtureAttempts::new(fixture, root)
            .with_python(Some(PythonHost {
                profiles,
                launch,
                host_sha256,
                repo_root,
                evidence: None,
            }))
            .with_device(Some(gate(Arc::clone(&monitor), device, Some(budget))));

        let mut record = dispatch(None);
        let candidate = |resolved_json| QueuedCandidate {
            job_id: record.job_id.clone(),
            acceptance_sequence: 1,
            snapshot_revision: 1,
            resolved_json,
            storage_verified: true,
        };
        assert!(matches!(
            attempts.eligibility(&candidate(legacy.clone())),
            Eligibility::Ready { resources } if resources == [device]
        ));
        assert!(matches!(
            attempts.eligibility(&candidate(python.clone())),
            Eligibility::Ready { resources } if resources == [CPU_RESOURCE]
        ));
        monitor.mark_unhealthy(device, "reclamation_timeout");
        assert!(matches!(
            attempts.eligibility(&candidate(legacy.clone())),
            Eligibility::Blocked("device_unhealthy")
        ));
        assert!(matches!(
            attempts.eligibility(&candidate(python.clone())),
            Eligibility::Ready { resources } if resources == [CPU_RESOURCE]
        ));

        record.resolved_json = legacy;
        assert_eq!(attempts.device_id(&record).as_deref(), Some(device));
        assert_eq!(attempts.memory_bytes(&record), budget);
        record.resolved_json = python;
        assert_eq!(attempts.device_id(&record), None);
        assert_eq!(attempts.memory_bytes(&record), 0);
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
