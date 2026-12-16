//! Prepared execution over the retained Store resolution and a sealed model tree.

use super::attempt_files::{AttemptInput, attempt_folder, prepare_attempt_files};
use super::controller::{AttemptSource, PreparedAttempt};
use super::launcher::PlatformLauncher;
use super::legality::WorkerExpectation;
use super::loaded::LoadedWorkers;
use super::scheduler::{Eligibility, QueueEligibility, QueuedDevice};
use super::shutdown::ShutdownClock;
use super::types::{AttemptPlan, SupervisionLimits, VerifiedAttemptInput};
use crate::domain::adapter_platform::PartSetPublishContext;
use crate::domain::adapter_platform::supports_host_python;
use crate::domain::preparation::{
    DispatchReadiness, DispatchReadinessWitness, StoredReadinessScope,
};
use crate::domain::publication_policy::PublicationLimitsMode;
use crate::domain::qualification_observation::{
    AdapterIdentity, CandidateIdentity, QualificationTarget,
};
use crate::domain::resources::{DeviceGrant, SampledMemory, effective_free_bytes};
use crate::preparation::{PreparationService, PreparedExecution};
use crate::resources::{DeviceSelector, ResourceMonitor, SampleError};
use crate::store::Store;
use crate::store::allocations::DispatchEvidence;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use crate::support::Catalog;
use crate::support::declarations::evidence_attachment::{asset_digests, component_digests};
use dissect3d_api::{AcceleratorKind, ResolvedJob};
use dissect3d_platform::{OwnedRoot, RelativePath, WorkerCommand};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOST_PACKAGE: &str = "dissect3d_adapter_host";
const HOST_FILES: [&str; 6] = [
    "__init__.py",
    "__main__.py",
    "context.py",
    "gate.py",
    "host.py",
    "protocol.py",
];
const MODULE_MAX: u64 = 1 << 20;

pub(crate) struct ProductionFacts;

impl crate::support::ObservationSource for ProductionFacts {
    fn facts(&self, scope: &crate::support::InspectionScope) -> crate::support::ObservationFacts {
        let mut facts = crate::support::ObservationFacts::phase_two(scope);
        facts
            .blockers
            .retain(|reason| reason.code != "execution_unavailable");
        facts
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
    ) -> Result<(WorkerCommand, String), ()> {
        let adapter = member_path(
            &installation.module_dir,
            &format!("{}.py", module.replace('.', "/")),
        )?;
        let (source, _) = self.read_module(installation, &adapter, Some(adapter_digest))?;
        let mut host_digest = Sha256::new();
        for name in HOST_FILES {
            let path = member_path(&installation.module_dir, &format!("{HOST_PACKAGE}/{name}"))?;
            let (_, bytes) = self.read_module(installation, &path, None)?;
            host_digest.update(name.as_bytes());
            host_digest.update(b"\n");
            host_digest.update(bytes);
            host_digest.update(b"\n");
        }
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
                .map_err(|_| ())?;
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
        )?;
        Ok((command, hex(&host_digest.finalize())))
    }

    fn read_module(
        &self,
        installation: &PreparedExecution,
        path: &RelativePath,
        declaration: Option<&str>,
    ) -> Result<(File, Vec<u8>), ()> {
        let member = installation
            .runtime_files
            .iter()
            .find(|file| file.path() == path)
            .filter(|member| member.length() <= MODULE_MAX)
            .ok_or(())?;
        if declaration.is_some_and(|expected| expected != member.sha256()) {
            return Err(());
        }
        let mut file = self.root.open_read_only(path).map_err(|_| ())?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MODULE_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() as u64 != member.length() || hex(&Sha256::digest(&bytes)) != member.sha256()
        {
            return Err(());
        }
        file.seek(SeekFrom::Start(0)).map_err(|_| ())?;
        Ok((file, bytes))
    }

    // A device replacement during the probe must invalidate the original selection.
    fn still_ready_after_probe(
        &self,
        candidate: &QueuedCandidate,
        witness: &DispatchReadinessWitness,
        device: &crate::resources::PrivateDeviceSnapshot,
    ) -> bool {
        let Ok(resolved) = self.captured(&candidate.resolved_json) else {
            return false;
        };
        let Ok(refreshed) = self.preparation.dispatch_readiness(&resolved) else {
            return false;
        };
        *witness == refreshed
            && self
                .preparation
                .matches_dispatch_scope(&refreshed.scope, device)
    }

    fn queue_selection(&self, candidate: &QueuedCandidate) -> QueueSelection {
        let Ok(resolved) = self.captured(&candidate.resolved_json) else {
            return QueueSelection::Checked(Eligibility::Blocked("not_prepared"));
        };
        let Ok(readiness) = self.preparation.dispatch_readiness(&resolved) else {
            return QueueSelection::Checked(Eligibility::Blocked("not_prepared"));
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
        if !self.still_ready_after_probe(candidate, &witness, &private) {
            return Eligibility::Blocked("not_prepared");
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
                if insufficient_vram(
                    required_bytes,
                    effective_free_bytes(Some(*total_bytes), Some(*free_bytes), tracked_on_device),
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
        let resolved = self.captured(&record.resolved_json)?;
        let witness = record.readiness_witness.as_deref().ok_or(())?;
        let installation = self
            .preparation
            .prepared_dispatch_execution(&resolved, witness)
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
        let task_shape = task.task_shape.ok_or(())?;
        let output_policy = task.output_policy.clone().ok_or(())?;
        let folder = attempt_folder(&record.attempt_id).map_err(|_| ())?;
        let scratch = member_path(&folder, "scratch")?;
        let mut required_features = selected.adapter.required_worker_features.clone();
        for feature in ["cooperative_cancel", "release_outcome"] {
            if !required_features.iter().any(|required| required == feature) {
                required_features.push(feature.into());
            }
        }
        let (mut command, host_digest) = self.command(
            &installation,
            &entry.module,
            &entry.class_name,
            &selected.adapter.sha256,
            &self.root.path_for_native_vfs(&scratch),
        )?;
        let resolution = serde_json::to_vec(&serde_json::json!({
            "resolution_version": "ap-prepared-1.0",
            "support_ref": selected.support_ref,
            "task": selected.task,
            "task_shape": task_shape.as_str(),
            "runtime_ref": selected.runtime_ref,
            "variant": selected.variant,
            "declared_cpu_fallbacks": runtime.declared_cpu_fallbacks,
            "asset_files": installation.asset_files,
        }))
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
        let handles = prepare_attempt_files(
            &self.root,
            &record.attempt_id,
            &resolution,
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
                installation.target,
                resolved.readiness,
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
        let launcher = PlatformLauncher::new(command)
            .with_start_gate(physical)
            .map_err(|_| ())?;
        Ok(PreparedAttempt {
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
                publication_mode: PublicationLimitsMode::PartSet10,
                limits: SupervisionLimits::CONTRACT,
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
            part_set: Some(PartSetPublishContext {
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
            }),
        })
    }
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

fn insufficient_vram(required: Option<u64>, available: Option<u64>) -> bool {
    required
        .zip(available)
        .is_some_and(|(required, available)| available < required)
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

fn member_path(base: &RelativePath, suffix: &str) -> Result<RelativePath, ()> {
    RelativePath::parse(format!("{}/{suffix}", base.as_str())).map_err(|_| ())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[path = "production_source_tests.rs"]
mod tests;
