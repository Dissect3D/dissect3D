//! Prepared execution over the retained Store resolution and a sealed model tree.

use super::attempt_files::{AttemptInput, attempt_folder, prepare_attempt_files_for_host};
use super::controller::{AttemptSource, BoundAttempt, PreparedAttempt};
use super::launcher::PlatformLauncher;
use super::legality::WorkerExpectation;
use super::loaded::{LoadedProfile, LoadedWorkers, now_ms};
use super::scheduler::{Eligibility, QueueEligibility, QueuedDevice};
use super::shutdown::ShutdownClock;
use super::types::{AttemptPlan, SupervisionLimits, VerifiedAttemptInput};
use crate::domain::adapter_platform::{
    PartSetPublishContext, bounded_prepared_resolution, supports_host_python,
};
use crate::domain::preparation::{
    DispatchReadiness, DispatchReadinessWitness, ReadinessInvalidationReason, StoredReadinessScope,
};
use crate::domain::qualification_observation::{
    AdapterIdentity, CandidateIdentity, QualificationTarget,
};
use crate::domain::resources::{
    DeviceGrant, SampledMemory, effective_free_bytes, vram_is_insufficient,
};
use crate::preparation::{PreparationService, PreparedExecution};
use crate::resources::{DeviceDispatchState, DeviceSelector, ResourceMonitor, SampleError};
use crate::store::Store;
use crate::store::allocations::DispatchEvidence;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use crate::support::declarations::evidence_attachment::{asset_digests, component_digests};
use crate::support::live_facts::{LoadedFacts, project_device};
use crate::support::{Catalog, InspectionScope, ModelRecord, ObservationFacts, ObservationSource};
use dissect3d_api::{AcceleratorKind, ErrorCode, ResolvedJob};
use dissect3d_platform::{OwnedRoot, RelativePath, WorkerCommand};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::ffi::OsString;
#[cfg(test)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) use crate::preparation::worker_resolution::sealed_host_digest;
#[cfg(test)]
use crate::preparation::worker_resolution::{HOST_FILES, HOST_PACKAGE, hex};
use crate::preparation::worker_resolution::{member_path, read_module};

/// Managed discovery overlays live worker and device facts on the Store's
/// recorded preparation observations.
pub(crate) struct ProductionFacts {
    pub(crate) base: Arc<dyn ObservationSource>,
    pub(crate) catalog: Arc<Catalog>,
    pub(crate) loaded: Arc<LoadedWorkers>,
    pub(crate) resources: Arc<ResourceMonitor>,
}

impl ObservationSource for ProductionFacts {
    fn active_model(&self, model: &ModelRecord) -> Option<(String, String)> {
        self.base.active_model(model)
    }

    fn facts(&self, scope: &InspectionScope) -> ObservationFacts {
        let mut facts = self.base.facts(scope);
        facts
            .blockers
            .retain(|reason| reason.code != "execution_unavailable");
        let InspectionScope::Selection(selection) = scope else {
            return facts;
        };
        let now = now_ms();
        let profile = LoadedProfile {
            support_ref: selection.support_ref.clone(),
            task_id: selection.task.id().into(),
            task_version: selection.task.version().into(),
            runtime_ref: selection.runtime_ref.clone(),
            variant: selection.variant.clone(),
        };
        LoadedFacts::for_profile(&self.loaded, &profile).project(&mut facts, now);
        facts.observed_at_ms = Some(now);
        if facts.installation_status == "installed" {
            self.project_availability(&mut facts, &selection.support_ref);
        }
        facts
    }
}

impl ProductionFacts {
    fn project_availability(&self, facts: &mut ObservationFacts, support_ref: &str) {
        let (state, required_bytes) = match facts.verified_device_id.as_deref() {
            Some(device_id) => {
                let tracked = self
                    .loaded
                    .device_usage()
                    .get(device_id)
                    .map_or(0, |usage| usage.tracked_bytes);
                let required = self
                    .catalog
                    .model(support_ref)
                    .and_then(|model| discrete_requirement(&model.declaration, device_id));
                (self.resources.device_state(device_id, tracked), required)
            }
            None => (DeviceDispatchState::ProbeFailed, None),
        };
        facts.unknowns.retain(|reason| {
            !(reason.code == "hardware_unknown"
                && reason.guidance == "resource_checks_not_implemented")
        });
        project_device(
            facts,
            state,
            required_bytes,
            self.resources.policy().vram_headroom_bytes,
        );
    }
}

pub(crate) struct ProductionAttemptSource {
    store: Arc<Store>,
    root: Arc<OwnedRoot>,
    catalog: Arc<Catalog>,
    preparation: Arc<PreparationService>,
    resources: Arc<ResourceMonitor>,
    loaded: Arc<LoadedWorkers>,
    guardian: Option<PathBuf>,
    #[cfg(test)]
    controlled_cpu: bool,
    #[cfg(test)]
    before_bind: Option<Arc<dyn Fn() + Send + Sync>>,
}

enum QueueSelection {
    Device {
        model_id: String,
        selection: QueuedDevice,
        witness: Arc<DispatchReadinessWitness>,
    },
    Checked(Eligibility),
}

fn readiness_blocker(error: dissect3d_api::ErrorCode) -> &'static str {
    match error {
        dissect3d_api::ErrorCode::IncompatibleProfile => "incompatible_profile",
        _ => "not_prepared",
    }
}

fn confirm_probe_readiness(
    refreshed: Result<DispatchReadinessWitness, dissect3d_api::ErrorCode>,
    matches: impl FnOnce(&DispatchReadinessWitness) -> bool,
) -> Result<(), &'static str> {
    if matches(&refreshed.map_err(readiness_blocker)?) {
        Ok(())
    } else {
        Err("not_prepared")
    }
}

impl ProductionAttemptSource {
    pub(crate) fn new(
        store: Arc<Store>,
        catalog: Arc<Catalog>,
        preparation: Arc<PreparationService>,
        resources: Arc<ResourceMonitor>,
        loaded: Arc<LoadedWorkers>,
    ) -> Self {
        let root = store.preparation_root();
        let guardian = if cfg!(unix) {
            std::env::current_exe()
                .ok()
                .map(|program| program.with_file_name("dissect3d-worker-guardian"))
        } else {
            None
        };
        Self {
            store,
            root,
            catalog,
            preparation,
            resources,
            loaded,
            guardian,
            #[cfg(test)]
            controlled_cpu: false,
            #[cfg(test)]
            before_bind: None,
        }
    }

    fn captured(&self, retained: &str) -> Result<ResolvedJob, ()> {
        let resolved: ResolvedJob =
            dissect3d_api::decode_submission_json(retained.as_bytes(), 262_144).map_err(|_| ())?;
        let selected = &resolved.selection;
        let model = self.catalog.model(&selected.support_ref).ok_or(())?;
        let runtime = self.catalog.runtime(&selected.runtime_ref).ok_or(())?;
        if model.test_only
            || runtime.test_only
            || runtime.declaration["execution_kind"] != "managed_python"
            || !runtime
                .realization
                .as_ref()
                .is_some_and(|runtime| supports_host_python(&runtime.python_spec.version))
        {
            return Err(());
        }
        if !self.catalog.matches_snapshot(selected) {
            return Err(());
        }
        Ok(resolved)
    }

    fn command(
        &self,
        installation: &PreparedExecution,
        module: &str,
        class: &str,
        adapter_digest: &str,
        scratch: &Path,
    ) -> Result<WorkerCommand, ErrorCode> {
        let adapter = member_path(
            &installation.module_dir,
            &format!("{}.py", module.replace('.', "/")),
        )
        .map_err(|()| ErrorCode::IncompatibleProfile)?;
        let (source, _) = read_module(&self.root, installation, &adapter, Some(adapter_digest))?;
        let mut command = WorkerCommand::new(installation.interpreter.clone());
        command.guardian = self.guardian.clone();
        command.args = [
            "-B",
            "-s",
            "-S",
            "-c",
            dissect3d_platform::MANAGED_HOST_BOOTSTRAP,
            "--adapter-module",
            module,
            "--adapter-class",
            class,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        command.args.extend([
            "--adapter-file".into(),
            self.root.path_for_native_vfs(&adapter).into_os_string(),
            "--adapter-sha256".into(),
            adapter_digest.into(),
        ]);
        #[cfg(windows)]
        {
            let handle = command
                .inherit_windows_adapter_source(&source)
                .map_err(|_| ErrorCode::StorageUnavailable)?;
            command
                .args
                .extend(["--adapter-source-handle".into(), handle.to_string().into()]);
        }
        #[cfg(not(windows))]
        drop(source);
        command.environment = offline_environment(
            &installation.python_home,
            &self.root.path_for_native_vfs(&installation.module_dir),
            scratch,
        )
        .map_err(|()| ErrorCode::IncompatibleProfile)?;
        Ok(command)
    }

    // A device replacement during the probe must invalidate the original selection.
    fn still_ready_after_probe(
        &self,
        candidate: &QueuedCandidate,
        witness: &DispatchReadinessWitness,
        device: &crate::resources::PrivateDeviceSnapshot,
    ) -> Result<(), &'static str> {
        let resolved = self
            .captured(&candidate.resolved_json)
            .map_err(|_| "not_prepared")?;
        confirm_probe_readiness(
            self.preparation.dispatch_readiness(&resolved),
            |refreshed| {
                witness == refreshed
                    && self
                        .preparation
                        .matches_dispatch_scope(&refreshed.scope, device)
            },
        )
    }

    fn queue_selection(&self, candidate: &QueuedCandidate) -> QueueSelection {
        let Ok(resolved) = self.captured(&candidate.resolved_json) else {
            return QueueSelection::Checked(Eligibility::Blocked("not_prepared"));
        };
        let readiness = match self.preparation.dispatch_readiness(&resolved) {
            Ok(witness) => witness,
            Err(error) => {
                return QueueSelection::Checked(Eligibility::Blocked(readiness_blocker(error)));
            }
        };
        let witness = Arc::new(readiness);
        #[cfg(test)]
        if self.controlled_cpu {
            return QueueSelection::Checked(Eligibility::Managed {
                resources: vec!["cpu:controlled-prepared".into()],
                evidence: None,
                witness,
            });
        }
        let Some(device) = witness.scope.ordinal().map(str::to_owned) else {
            return QueueSelection::Checked(Eligibility::Blocked("hardware_unknown"));
        };
        let Some(model) = self.catalog.model(&resolved.selection.support_ref) else {
            return QueueSelection::Checked(Eligibility::Blocked("not_prepared"));
        };
        let required_bytes = discrete_requirement(&model.declaration, &device);
        QueueSelection::Device {
            model_id: resolved.selection.support_id,
            selection: QueuedDevice {
                device_id: device,
                required_bytes,
                fixture: false,
                readiness: Some(Arc::new(DispatchReadiness {
                    check_id: witness.selected_check_id.clone(),
                    scope: witness.scope.clone(),
                })),
            },
            witness,
        }
    }
}

impl AttemptSource for ProductionAttemptSource {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        match self.queue_selection(candidate) {
            QueueSelection::Device { selection, .. } => {
                selection.eligibility(&self.resources, &self.loaded)
            }
            QueueSelection::Checked(result) => result,
        }
    }

    fn dispatch_host(&self) -> Option<crate::preparation::HostSource> {
        Some(self.preparation.dispatch_host())
    }

    fn worker_load_ceiling(&self) -> Duration {
        #[cfg(test)]
        if self.controlled_cpu {
            return SupervisionLimits::CONTRACT.load;
        }
        SupervisionLimits::managed(Some(AcceleratorKind::Cuda)).load
    }

    fn queued_eligibility(&self, candidate: &QueuedCandidate) -> QueueEligibility {
        match self.queue_selection(candidate) {
            QueueSelection::Device { selection, .. } => QueueEligibility::Device(selection),
            QueueSelection::Checked(result) => result.into(),
        }
    }

    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        shutdown: &ShutdownClock,
    ) -> Eligibility {
        let (model_id, selection, witness) = match self.queue_selection(candidate) {
            QueueSelection::Device {
                model_id,
                selection,
                witness,
            } => (model_id, selection, witness),
            QueueSelection::Checked(result) => return result,
        };
        if let blocked @ Eligibility::Blocked(_) =
            selection.eligibility(&self.resources, &self.loaded)
        {
            return blocked;
        }
        let QueuedDevice {
            device_id: device,
            required_bytes,
            ..
        } = selection;
        let policy = self.resources.policy();
        let deadline = Instant::now()
            + Duration::from_millis(policy.probe_timeout_ms.min(policy.reclamation_timeout_ms));
        let selector = DeviceSelector::Ordinal(device.clone());
        let result = tokio::runtime::Handle::current().block_on(async {
            tokio::select! {
                biased;
                _ = shutdown.started() => Err(Eligibility::Stopping),
                result = self.resources.fresh_sample_with_device(&selector, deadline) => {
                    result.map_err(|error| match error {
                        SampleError::NotReported
                        | SampleError::Invalid("missing_device_identity" | "ambiguous_device_identity") => {
                            Eligibility::Blocked("not_prepared")
                        }
                        _ => Eligibility::Blocked("hardware_unknown"),
                    })
                }
            }
        });
        let (sample, private) = match result {
            Ok(observation) => observation,
            Err(ineligible) => return ineligible,
        };
        if let Err(code) = self.still_ready_after_probe(candidate, &witness, &private) {
            return Eligibility::Blocked(code);
        }
        let tracked_on_device = self
            .loaded
            .tracked_by_device()
            .get(&device)
            .copied()
            .unwrap_or(0);
        match &sample.memory {
            SampledMemory::Discrete {
                total_bytes,
                free_bytes,
                ..
            } if device.starts_with("cuda:") => {
                if vram_is_insufficient(
                    required_bytes,
                    effective_free_bytes(Some(*total_bytes), Some(*free_bytes), tracked_on_device),
                    policy.vram_headroom_bytes,
                ) {
                    return Eligibility::Blocked("insufficient_memory");
                }
            }
            SampledMemory::Unified if device.starts_with("mps:") => {}
            _ => return Eligibility::Blocked("hardware_unknown"),
        }
        Eligibility::Managed {
            resources: vec![sample.device_id.clone()],
            evidence: Some(Box::new(DispatchEvidence {
                model_id,
                sample,
                deadline,
                required_bytes,
                tracked_on_device,
            })),
            witness,
        }
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        self.prepare_bound(record).map(|(prepared, _)| prepared)
    }

    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        let resolved = self.captured(&record.resolved_json)?;
        let witness = record.readiness_witness.as_ref().ok_or(())?;
        let check_runtime_error = |error| invalidate_runtime(&self.store, witness, error);
        let installation = self
            .preparation
            .prepared_dispatch_execution(&resolved, witness)
            .inspect_err(|error| check_runtime_error(*error))
            .map_err(|_| ())?;
        let selected = &resolved.selection;
        let model = self.catalog.model(&selected.support_ref).ok_or(())?;
        let runtime = self.catalog.runtime(&selected.runtime_ref).ok_or(())?;
        let entry = model.adapter_entrypoint.as_ref().ok_or(())?;
        let task = model
            .tasks
            .iter()
            .find(|task| task.id == selected.task_binding_id)
            .ok_or(())?;
        let binding = task.registered().ok_or(())?;
        let candidate_policy = binding.policy().candidate_policy();
        let task_alias = binding.managed_alias().ok_or(())?;
        let part_set_policy = if binding.policy()
            == crate::domain::publication_policy::PublicationLimitsMode::PartSet10
        {
            Some((
                task.registered_shape().ok_or(())?,
                task.output_policy.clone().ok_or(())?,
            ))
        } else {
            None
        };
        let folder = attempt_folder(&record.attempt_id).map_err(|_| ())?;
        let scratch = member_path(&folder, "scratch")?;
        let mut required_features = selected.adapter.required_worker_features.clone();
        for feature in crate::worker_protocol::MANAGED_REQUIRED_FEATURES {
            if !required_features.iter().any(|required| required == feature) {
                required_features.push(feature.into());
            }
        }
        let host_digest = sealed_host_digest(&self.root, &installation)
            .inspect_err(|error| check_runtime_error(*error))
            .map_err(|_| ())?;
        let resolution = bounded_prepared_resolution(
            selected,
            task_alias,
            &runtime.declared_cpu_fallbacks,
            &installation.asset_files,
            &host_digest,
            candidate_policy,
        )?;
        let mut command = self
            .command(
                &installation,
                &entry.module,
                &entry.class_name,
                &selected.adapter.sha256,
                &self.root.path_for_native_vfs(&scratch),
            )
            .inspect_err(|error| check_runtime_error(*error))
            .map_err(|_| ())?;
        let parameters = serde_json::to_vec(&resolved.effective_parameters).map_err(|_| ())?;
        let mut members = Vec::new();
        for (role, identities) in resolved.inputs {
            for identity in identities {
                let path =
                    RelativePath::parse(format!("inputs/data/{}.bin", identity.input_id.as_str()))
                        .map_err(|_| ())?;
                let reader = self.root.open_immutable_input(&path).map_err(|_| ())?;
                let worker = self.root.open_immutable_input(&path).map_err(|_| ())?;
                members.push((role.clone(), identity, worker, reader));
            }
        }
        let inputs: Vec<_> = members
            .iter()
            .map(|(role, identity, worker, _)| AttemptInput {
                role,
                reader: worker,
                sha256: identity.sha256.as_str(),
                byte_length: identity.byte_length,
            })
            .collect();
        let device = self.device_grant(record, &installation)?;
        let limits =
            SupervisionLimits::managed(device.as_ref().map(|grant| grant.accelerator_kind));
        let handles = prepare_attempt_files_for_host(
            &self.root,
            &record.attempt_id,
            (&resolution, &host_digest),
            &parameters,
            &inputs,
            &mut command,
        )
        .map_err(|_| ())?;
        self.root
            .ensure_private_directory(&scratch)
            .map_err(|_| ())?;
        let physical = record
            .allocation
            .as_ref()
            .and_then(|grant| grant.physical_id.as_ref())
            .filter(|_| {
                device
                    .as_ref()
                    .is_some_and(|grant| grant.accelerator_kind == AcceleratorKind::Cuda)
            });
        let (physical_scope, host_scope) = self
            .preparation
            .launch_physical_scope(device.as_ref().map(|grant| grant.device_id.as_str()))
            .map_err(|_| ())?;
        for (_, identity, worker, _) in &members {
            crate::publication::capture::verify_attempt_input(
                worker,
                identity,
                record.timing.deadline(),
            )
            .map_err(|_| ())?;
        }
        #[cfg(test)]
        if let Some(before_bind) = &self.before_bind {
            before_bind();
        }
        self.store
            .bind_dispatched_preparation_refs(
                record,
                installation.target.clone(),
                resolved.readiness.clone(),
                physical_scope,
            )
            .map_err(|_| ())?;
        // The manifest describes the scope that passed this attempt's bind.
        let conformance_kit_version = match &witness.scope {
            StoredReadinessScope::V2(scope) => Some(scope.active_kit_version.clone()),
            StoredReadinessScope::V1(_) => None,
        };
        let qualification = conformance_kit_version.as_ref().and_then(|_| {
            let asset_digests = asset_digests(model).ok()?;
            let component_digests = component_digests(runtime).ok()?;
            if asset_digests.len() > 1024 || component_digests.len() > 1024 {
                return None;
            }
            Some(Box::new(QualificationTarget {
                candidate: CandidateIdentity {
                    catalog_revision: witness.catalog_revision.clone(),
                    support_ref: selected.support_ref.clone(),
                    support_doc_sha256: selected.support_sha256.clone(),
                    runtime_ref: selected.runtime_ref.clone(),
                    runtime_doc_sha256: selected.runtime_sha256.clone(),
                    variant: selected.variant.clone(),
                    task_id: selected.task.id.clone(),
                    task_version: selected.task.version.clone(),
                    adapter: AdapterIdentity {
                        id: selected.adapter.id.clone(),
                        revision: selected.adapter.revision.clone(),
                        sha256: selected.adapter.sha256.clone(),
                        interface_version: selected.adapter.interface_version.clone(),
                    },
                    asset_digests: asset_digests.into_iter().map(str::to_owned).collect(),
                    runtime_component_digests: component_digests
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    worker_build_sha256: host_digest.clone(),
                },
                host_scope,
            }))
        });
        if qualification.is_some() {
            command.split_diagnostics();
        }
        let preparation = Arc::clone(&self.preparation);
        let store = Arc::clone(&self.store);
        let root = Arc::clone(&self.root);
        let bound_witness = Arc::clone(witness);
        let selection = selected.clone();
        let prepared_host_digest = host_digest.clone();
        let declared_cpu_fallbacks = runtime.declared_cpu_fallbacks.clone();
        let launcher = PlatformLauncher::new(command)
            .with_start_gate(physical)
            .map_err(|_| ())?
            .with_managed_installation_check(move |cancelled| {
                // The Store bind fixes the witness and the captured selection for this attempt.
                preparation
                    .recheck_bound_installation(&bound_witness, cancelled)
                    .map_err(|_| ())?;
                recheck_prepared_resolution(
                    &root,
                    &installation,
                    &selection,
                    task_alias,
                    &declared_cpu_fallbacks,
                    (&resolution, &prepared_host_digest, candidate_policy),
                    cancelled,
                )
                .inspect_err(|error| {
                    if !cancelled.load(std::sync::atomic::Ordering::Acquire) {
                        invalidate_runtime(&store, &bound_witness, *error);
                    }
                })
                .map_err(|_| ())?;
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(());
                }
                Ok(())
            });
        Ok((
            PreparedAttempt {
                plan: AttemptPlan {
                    expectation: WorkerExpectation {
                        worker_build_sha256: host_digest,
                        adapter_id: selected.adapter.id.clone(),
                        adapter_revision: selected.adapter.revision.clone(),
                        required_features,
                        resolution_sha256: handles.resolution_sha256,
                    },
                    resolution_handle: handles.resolution_handle,
                    inputs: handles.inputs,
                    output_staging_handle: handles.output_staging_handle,
                    effective_parameters_handle: handles.effective_parameters_handle,
                    stage_policy: super::progress::StagePolicy::BoundedSafeCode,
                    publication_mode: binding.policy(),
                    limits,
                    device_grant: device,
                    qualification,
                    #[cfg(feature = "test-support")]
                    evidence: None,
                },
                launcher,
                staging: handles.staging,
                inputs: members
                    .into_iter()
                    .map(|(role, identity, _, reader)| VerifiedAttemptInput {
                        role,
                        identity,
                        reader,
                    })
                    .collect(),
                part_set: part_set_policy.map(|(task_shape, output_policy)| {
                    PartSetPublishContext {
                        task_shape,
                        output_policy,
                        declared_cpu_fallbacks: runtime.declared_cpu_fallbacks.clone(),
                        intentional_modifications: selected
                            .code
                            .patches
                            .iter()
                            .map(|patch| format!("patch:{}", patch.id))
                            .collect(),
                        conformance_kit_version,
                        #[cfg(feature = "test-support")]
                        extra_required_features: Vec::new(),
                    }
                }),
            },
            binding,
        ))
    }
}

fn invalidate_runtime(store: &Store, witness: &DispatchReadinessWitness, error: ErrorCode) {
    if error == ErrorCode::IntegrityCheckFailed {
        let _ = store.invalidate_bound_installation(
            witness.clone(),
            ReadinessInvalidationReason::RuntimeIntegrityFailed,
        );
    }
}

pub(super) fn recheck_prepared_resolution(
    root: &OwnedRoot,
    installation: &PreparedExecution,
    selection: &dissect3d_api::SelectionSnapshot,
    task_shape: impl AsRef<str>,
    declared_cpu_fallbacks: &[String],
    (expected_bytes, expected_digest, policy): (
        &[u8],
        &str,
        crate::domain::publication_policy::CandidatePolicy,
    ),
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), ErrorCode> {
    let digest =
        crate::preparation::worker_resolution::checked_host_digest(root, installation, cancelled)?;
    if digest != expected_digest {
        return Err(ErrorCode::IntegrityCheckFailed);
    }
    let resolution = bounded_prepared_resolution(
        selection,
        task_shape,
        declared_cpu_fallbacks,
        &installation.asset_files,
        &digest,
        policy,
    )
    .map_err(|()| ErrorCode::IncompatibleProfile)?;
    if resolution != expected_bytes {
        return Err(ErrorCode::IntegrityCheckFailed);
    }
    Ok(())
}

fn discrete_requirement(
    declaration: &dissect3d_api::DeclarationValue,
    device: &str,
) -> Option<u64> {
    if device.starts_with("cuda:") {
        declaration["resources"]["vram_bytes"].as_u64()
    } else {
        None
    }
}

impl ProductionAttemptSource {
    fn device_grant(
        &self,
        record: &DispatchRecord,
        installed: &PreparedExecution,
    ) -> Result<Option<DeviceGrant>, ()> {
        #[cfg(test)]
        if self.controlled_cpu {
            return Ok(None);
        }
        let grant = record.allocation.as_ref().ok_or(())?;
        if installed.accelerator.as_deref() != Some(grant.device_id.as_str()) {
            return Err(());
        }
        let accelerator_kind =
            if grant.device_id.starts_with("cuda:") && grant.physical_id.is_some() {
                AcceleratorKind::Cuda
            } else if grant.device_id.starts_with("mps:") {
                AcceleratorKind::Mps
            } else {
                return Err(());
            };
        Ok(Some(DeviceGrant {
            device_id: grant.device_id.clone(),
            accelerator_kind,
            memory_budget_bytes: grant.tracked_bytes,
        }))
    }
}

fn offline_environment(
    home: &Path,
    packages: &Path,
    scratch: &Path,
) -> Result<Vec<(OsString, OsString)>, ()> {
    let mut environment: Vec<(OsString, OsString)> = [
        ("HF_HUB_OFFLINE", "1"),
        ("TRANSFORMERS_OFFLINE", "1"),
        ("DISSECT3D_OFFLINE_MODE", "1"),
        ("DISSECT3D_NETWORK_DENIED", "1"),
        ("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK", "1"),
        ("PYTORCH_ENABLE_MPS_FALLBACK", "0"),
        ("PYTHONUTF8", "1"),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into()))
    .collect();
    environment.push(("PYTHONHOME".into(), home.into()));
    environment.push((
        "PYTHONPATH".into(),
        std::env::join_paths([packages]).map_err(|_| ())?,
    ));
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SYSTEMROOT").ok_or(())?;
        environment.push(("SYSTEMROOT".into(), system_root));
        environment.push(("TEMP".into(), scratch.into()));
        environment.push(("TMP".into(), scratch.into()));
    }
    #[cfg(not(windows))]
    environment.push(("TMPDIR".into(), scratch.into()));
    Ok(environment)
}

#[cfg(test)]
#[path = "production_source_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "compatibility_regressions.rs"]
mod compatibility_regressions;
