//! Engine-owned preparation tasks and the verified-file/Store commit boundary.

use super::acquisition::{
    AcquisitionConfig, AcquisitionEngine, AcquisitionError, AcquisitionSource, BlobFetchSpec,
    HttpTransport, OriginCredential, ResolvedRevision, resolve_file_url,
};
use super::hybrid_realizer::{INVENTORY_FILE, read_inventory, staging_entry_reserve};
use super::realizer::{RuntimeRealizer, StagingDir, check_cancelled, run_staged_verify_probes};
use super::{AcquisitionAuth, HostSource, SubmitError};
use crate::domain::preparation::{
    InstallationHmacKey, PreparedBlobRecord, PreparedRealizationRecord, ReadinessFreshness,
    ReadinessRecord, ReadinessStatus, ResolvedPreparationTarget, StoredReadinessScope,
};
use crate::execution::shutdown::ShutdownClock;
use crate::store::preparation::{ActivationOutcome, ManagedPreparationGuard, OperationUpdate};
use crate::store::{CoreError, Store};
use crate::support::Catalog;
use crate::support::declarations::{
    AccessPrerequisite, AssetClosure, RealizationDescriptor, RealizationKind,
};
use dissect3d_api::{ContentDigest, ErrorCode, OperationId, PreparationOperationPhase as Phase};
use dissect3d_platform::preparation_files::{
    VerifiedBlobFile, publish_immutable_dir, return_preparation_candidate,
    return_short_runtime_candidate, runtime_short_id, stage_preparation_blob,
    verify_preparation_tree,
};
use dissect3d_platform::{DeploymentDir, OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use url::Url;

const MAX_ACTIVE: u32 = 8;

pub(super) struct Coordinator {
    pub(super) root: Arc<OwnedRoot>,
    pub(super) store: Arc<Store>,
    acquisition: AcquisitionEngine,
    realizer: Option<Arc<dyn RuntimeRealizer>>,
    provider: Url,
    pub(super) cancel: AtomicBool,
    stop_fetches: watch::Sender<bool>,
    clock: ShutdownClock,
    admission: Mutex<()>,
    slots: Arc<Semaphore>,
}

impl Coordinator {
    #[cfg(test)]
    pub(super) fn new(
        store: Arc<Store>,
        realizer: Option<Arc<dyn RuntimeRealizer>>,
        provider: Url,
        config: AcquisitionConfig,
    ) -> Result<Self, AcquisitionError> {
        Self::with_set(store, realizer, provider, config, None)
    }

    pub(super) fn with_set(
        store: Arc<Store>,
        realizer: Option<Arc<dyn RuntimeRealizer>>,
        provider: Url,
        config: AcquisitionConfig,
        set: Option<Arc<DeploymentDir>>,
    ) -> Result<Self, AcquisitionError> {
        let root = store.preparation_root();
        let (stop_fetches, shutdown) = watch::channel(false);
        let source = match set {
            Some(set) => AcquisitionSource::Local(set),
            None => AcquisitionSource::Online(Arc::new(HttpTransport::new(&config)?)),
        };
        Ok(Self {
            acquisition: AcquisitionEngine::with_source(
                root.clone(),
                store.clone(),
                source,
                config,
                shutdown,
            ),
            root,
            store,
            realizer,
            provider,
            cancel: AtomicBool::new(false),
            stop_fetches,
            clock: ShutdownClock::default(),
            admission: Mutex::new(()),
            slots: Arc::new(Semaphore::new(MAX_ACTIVE as usize)),
        })
    }

    pub(super) fn uses_local_set(&self) -> bool {
        self.acquisition.is_local()
    }

    pub(super) fn reserve(&self) -> Result<OwnedSemaphorePermit, CoreError> {
        let _guard = self
            .admission
            .lock()
            .map_err(|_| CoreError::StoreUnavailable)?;
        if self.cancel.load(Ordering::Acquire) {
            return Err(CoreError::Busy);
        }
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| CoreError::Busy)
    }

    pub(super) fn begin_shutdown(&self, deadline: Instant) {
        let _admission = self.admission.lock();
        self.clock.begin(deadline);
        self.cancel.store(true, Ordering::Release);
        self.stop_fetches.send_replace(true);
    }

    pub(super) async fn drain(&self, deadline: Instant) -> bool {
        let deadline = self.clock.cap_deadline(deadline);
        let (operations, fetches) = tokio::join!(
            tokio::time::timeout_at(deadline.into(), self.slots.acquire_many(MAX_ACTIVE)),
            self.acquisition.drain_until(deadline.into()),
        );
        matches!(operations, Ok(Ok(_))) && fetches
    }

    pub(super) async fn run(
        self: Arc<Self>,
        operation: OperationId,
        request: Work,
        auth: Option<AcquisitionAuth>,
        _permit: OwnedSemaphorePermit,
    ) {
        if let Err(code) = self.prepare(&operation, request, auth).await {
            self.settle_error(operation, code).await;
        }
    }

    pub(super) async fn settle_error(&self, operation: OperationId, code: ErrorCode) {
        let store = self.store.clone();
        let stopping = self.cancel.load(Ordering::Acquire);
        let _settlement = tokio::task::spawn_blocking(move || {
            let interrupted = stopping || code == ErrorCode::EngineStopping || store.is_stopping();
            store.update_preparation_phase(
                operation,
                OperationUpdate {
                    phase: if interrupted {
                        Phase::Interrupted
                    } else {
                        Phase::Failed
                    },
                    findings: vec![],
                    progress: None,
                    error: (!interrupted).then_some(code),
                },
            )
        })
        .await;
    }

    async fn prepare(
        self: &Arc<Self>,
        operation: &OperationId,
        work: Work,
        auth: Option<AcquisitionAuth>,
    ) -> Result<(), ErrorCode> {
        check_cancelled(&self.cancel)?;
        self.phase(operation, Phase::Resolving).await?;
        let (plan, digest) = self.plan(&work, auth.as_ref()).await?;
        drop(auth);
        self.phase(operation, Phase::Staging).await?;
        let total = plan.len();
        let mut blobs = Vec::with_capacity(total);
        let mut verified_bytes = 0_u64;
        for file in plan {
            let blob = self
                .acquisition
                .acquire_blob_dedup(file.spec, file.credential)
                .await
                .map_err(acquisition_error)?;
            verified_bytes = verified_bytes
                .checked_add(blob.length())
                .ok_or(ErrorCode::CapacityExceeded)?;
            blobs.push((file.destination, blob));
            if blobs.len().is_multiple_of(16) || blobs.len() == total {
                let store = self.store.clone();
                let operation = operation.clone();
                let completed = blobs.len();
                tokio::task::spawn_blocking(move || {
                    store
                        .update_preparation_phase(
                            operation,
                            OperationUpdate {
                                phase: Phase::Staging,
                                findings: vec![],
                                progress: Some(serde_json::json!({
                                    "components_verified": completed,
                                    "components_total": total,
                                    "bytes_verified": verified_bytes,
                                })),
                                error: None,
                            },
                        )
                        .map_err(store_error)
                })
                .await
                .map_err(|_| ErrorCode::StoreUnavailable)??;
            }
        }
        let coordinator = self.clone();
        let operation = operation.clone();
        tokio::task::spawn_blocking(move || {
            coordinator.stage_and_activate(operation, work, blobs, digest)
        })
        .await
        .map_err(|_| ErrorCode::StoreUnavailable)?
    }

    async fn phase(&self, operation: &OperationId, phase: Phase) -> Result<(), ErrorCode> {
        let store = self.store.clone();
        let operation = operation.clone();
        tokio::task::spawn_blocking(move || update_phase(&store, operation, phase))
            .await
            .map_err(|_| ErrorCode::StoreUnavailable)?
    }

    async fn plan(
        &self,
        work: &Work,
        auth: Option<&AcquisitionAuth>,
    ) -> Result<(Vec<File>, ContentDigest), ErrorCode> {
        for asset in &work.assets {
            for file in &asset.files {
                crate::support::declarations::validate_manifest_relative_path(
                    file.relative_path.as_str(),
                )
                .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
                if file.sha256.is_none() {
                    return Err(ErrorCode::IntegrityCheckFailed);
                }
            }
        }
        let mut files = Vec::new();
        for component in &work.runtime.components {
            files.push(File {
                destination: None,
                spec: BlobFetchSpec {
                    url: Url::parse(&component.source_uri)
                        .map_err(|_| ErrorCode::IntegrityCheckFailed)?,
                    sha256: component.sha256.clone(),
                    byte_length: component.byte_length,
                },
                credential: None,
            });
        }
        let mut pins = HashMap::new();
        let mut resolved = Vec::with_capacity(work.assets.len());
        for asset in &work.assets {
            let repo = repo_name(asset)?;
            let credential = auth
                .filter(|_| asset.access_prerequisite == AccessPrerequisite::TokenRequired)
                .and_then(|value| {
                    OriginCredential::for_declared_source(value, &asset.provider_id, &self.provider)
                });
            let revision = match (&asset.immutable_revision, &asset.mutable_ref) {
                (Some(pin), None) => ResolvedRevision::from_pin(pin).map_err(acquisition_error)?,
                (None, Some(reference)) => {
                    let key = (repo, reference.as_str());
                    if let std::collections::hash_map::Entry::Vacant(entry) = pins.entry(key) {
                        let pin = self
                            .acquisition
                            .resolve_immutable_revision_once(
                                &self.provider,
                                repo,
                                reference,
                                credential.clone(),
                            )
                            .await
                            .map_err(acquisition_error)?;
                        entry.insert(pin);
                    }
                    pins.get(&key)
                        .cloned()
                        .ok_or(ErrorCode::IntegrityCheckFailed)?
                }
                _ => return Err(ErrorCode::IntegrityCheckFailed),
            };
            for file in &asset.files {
                files.push(File {
                    destination: Some(file.relative_path.clone()),
                    spec: BlobFetchSpec {
                        url: resolve_file_url(&self.provider, repo, &revision, &file.relative_path)
                            .map_err(acquisition_error)?,
                        sha256: file.sha256.clone().ok_or(ErrorCode::IntegrityCheckFailed)?,
                        byte_length: file.byte_length,
                    },
                    credential: credential.clone(),
                });
            }
            resolved.push(revision);
        }
        let digest = work.realization_digest(resolved.iter().map(ResolvedRevision::as_str))?;
        Ok((files, digest))
    }

    fn stage_and_activate(
        &self,
        operation: OperationId,
        work: Work,
        blobs: Vec<(Option<RelativePath>, VerifiedBlobFile)>,
        digest: ContentDigest,
    ) -> Result<(), ErrorCode> {
        check_cancelled(&self.cancel)?;
        let staged = RelativePath::parse(format!("staging/prep/{}", operation.as_str()))
            .map_err(platform_error)?;
        let staging = StagingDir {
            root: &self.root,
            path: &staged,
            cancelled: &self.cancel,
        };
        let mut asset_bytes = 0_u64;
        let mut runtime_blobs = Vec::new();
        let entry_overhead = if work.runtime.kind == RealizationKind::Hybrid {
            staging_entry_reserve(&staging)?
        } else {
            0
        };
        for (path, blob) in &blobs {
            if let Some(path) = path {
                let overhead = entry_overhead
                    .checked_mul(path.as_str().split('/').count() as u64 + 1)
                    .ok_or(ErrorCode::CapacityExceeded)?;
                asset_bytes = asset_bytes
                    .checked_add(blob.length())
                    .and_then(|total| total.checked_add(overhead))
                    .ok_or(ErrorCode::CapacityExceeded)?;
            } else {
                runtime_blobs.push(blob.clone());
            }
        }
        let length = work
            .realizer
            .staging_bytes(&work.runtime, &runtime_blobs, &staging)?
            .checked_add(asset_bytes)
            .ok_or(ErrorCode::CapacityExceeded)?;
        let _space = self
            .store
            .reserve_preparation_bytes(length)
            .map_err(store_error)?;
        self.root
            .ensure_private_directory(&staged)
            .map_err(platform_error)?;
        let result = self.activate(&operation, &work, blobs, &staged, digest);
        if !self.cancel.load(Ordering::Acquire) {
            discard_candidate(&self.root, &staged);
        }
        result
    }

    fn activate(
        &self,
        operation: &OperationId,
        work: &Work,
        blobs: Vec<(Option<RelativePath>, VerifiedBlobFile)>,
        staged: &RelativePath,
        digest: ContentDigest,
    ) -> Result<(), ErrorCode> {
        let staging = StagingDir {
            root: &self.root,
            path: staged,
            cancelled: &self.cancel,
        };
        let mut digests = Vec::with_capacity(blobs.len());
        let mut runtime = Vec::new();
        let mut files = Vec::new();
        for (path, blob) in blobs {
            digests.push(
                ContentDigest::parse(blob.sha256().to_owned())
                    .map_err(|_| ErrorCode::IntegrityCheckFailed)?,
            );
            if let Some(path) = path {
                let dest = staging.child(&format!("assets/{}", path.as_str()))?;
                files.push(
                    stage_preparation_blob(&self.root, &blob, &dest, false, &self.cancel)
                        .map_err(platform_error)?,
                );
            } else {
                runtime.push(blob);
            }
        }
        let staged_runtime = work.realizer.realize(&work.runtime, &runtime, &staging)?;
        if work.runtime.kind == RealizationKind::Hybrid {
            let path = staging.child(INVENTORY_FILE)?;
            let member = staged_runtime
                .files
                .iter()
                .find(|file| file.path() == &path)
                .ok_or(ErrorCode::IntegrityCheckFailed)?;
            let bytes = read_inventory(&staging, &path)?;
            let digest = ContentDigest::parse(member.sha256().to_owned())
                .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
            let mut writer = self
                .root
                .begin_blob(digest.as_str(), member.length())
                .map_err(inventory_storage_error)?;
            writer
                .write_chunk(&bytes)
                .map_err(inventory_storage_error)?;
            writer.finish().map_err(inventory_storage_error)?;
            self.store
                .record_verified_blob(PreparedBlobRecord {
                    digest: digest.clone(),
                    byte_length: member.length(),
                })
                .map_err(store_error)?;
            digests.push(digest);
        }
        update_phase(&self.store, operation.clone(), Phase::Verifying)?;
        run_staged_verify_probes(
            &staging,
            &staged_runtime,
            &work.runtime.verify_probes,
            &work.declared_cpu_fallbacks,
            &work.target,
        )?;
        files.extend(staged_runtime.files);
        verify_preparation_tree(&self.root, staged, &files, &self.cancel)
            .map_err(platform_error)?;
        if let Some(host) = &work.live_host
            && let (_, current) = host.fresh_observation(&self.store)
            && current.as_ref() != Some(&work.scope)
        {
            return Err(ErrorCode::IncompatibleProfile);
        }
        update_phase(&self.store, operation.clone(), Phase::Activating)?;
        check_cancelled(&self.cancel)?;
        let realization_id = format!("rel_{}", operation.as_str());
        let destination = installation_path(&work.target, &realization_id)?;
        let candidate = PreparedRealizationRecord {
            realization_id: realization_id.clone(),
            target: work.target.clone(),
            digest: digest.clone(),
            blobs: digests,
        };
        let mut readiness = work.readiness(operation, &realization_id, &digest)?;
        if self.uses_local_set() {
            readiness.findings.push(dissect3d_api::ObservationReason {
                code: "verified_local_set".into(),
                field: "acquisition".into(),
                guidance: "declared_component_digests_verified".into(),
            });
        }
        let active = self
            .store
            .query_active_installation(work.target.clone())
            .map_err(store_error)?;
        if let Some(active) = &active {
            self.check_existing_installation(work, active)
                .map_err(|_| ErrorCode::AlreadyPrepared)?;
        }
        let published = active.is_none();
        if published && let Err(error) = publish_immutable_dir(&self.root, staged, &destination) {
            // Publication can fail after rename but before its durability barrier.
            let _restored = return_candidate(&self.root, &work.target, &destination, staged);
            return Err(platform_error(error));
        }
        let outcome = self.store.activate_managed_preparation(
            operation.clone(),
            candidate,
            readiness,
            work.catalog_revision.clone(),
            work.requires_current_physical_scope,
        );
        match outcome {
            Ok(ActivationOutcome::Activated) if published => Ok(()),
            Ok(
                ActivationOutcome::AlreadyPreparedActiveReady
                | ActivationOutcome::AlreadyPreparedConflict,
            ) => {
                if published {
                    return_candidate(&self.root, &work.target, &destination, staged)
                        .map_err(platform_error)?;
                }
                if outcome == Ok(ActivationOutcome::AlreadyPreparedActiveReady) {
                    Ok(())
                } else {
                    Err(ErrorCode::AlreadyPrepared)
                }
            }
            Err(CoreError::Busy) => {
                if published {
                    return_candidate(&self.root, &work.target, &destination, staged)
                        .map_err(platform_error)?;
                }
                Err(ErrorCode::EngineStopping)
            }
            // An uncertain Store outcome never authorizes removal.
            Err(error) => Err(store_error(error)),
            Ok(ActivationOutcome::Activated) => Err(ErrorCode::StoreUnavailable),
        }
    }

    pub(super) fn work(
        &self,
        catalog: &Catalog,
        target: ResolvedPreparationTarget,
        kind: dissect3d_api::PreparationOperationKind,
        scope: StoredReadinessScope,
    ) -> Result<Work, SubmitError> {
        let realizer = self
            .realizer
            .clone()
            .ok_or(SubmitError::RealizerUnavailable)?;
        let (runtime_id, assets) = match &target {
            ResolvedPreparationTarget::Model {
                model_id,
                runtime_id,
                ..
            } => {
                let model = catalog
                    .model(model_id)
                    .ok_or(SubmitError::IncompatibleRealization)?;
                (runtime_id, model.asset_closures.clone())
            }
            ResolvedPreparationTarget::Runtime { runtime_id } => (runtime_id, vec![]),
        };
        let record = catalog
            .runtime(runtime_id)
            .ok_or(SubmitError::IncompatibleRealization)?;
        let runtime = record
            .realization
            .clone()
            .filter(|r| r.kind == realizer.kind())
            .ok_or(SubmitError::IncompatibleRealization)?;
        let binding = target.fingerprint(kind, None);
        let scope_key = if matches!(scope, StoredReadinessScope::V2(_)) {
            Some(self.store.installation_hmac_key()?)
        } else {
            None
        };
        Ok(Work {
            runtime,
            declared_cpu_fallbacks: record.declared_cpu_fallbacks.clone(),
            realizer,
            assets,
            target,
            binding,
            catalog_revision: catalog.revision.clone(),
            requires_current_physical_scope: false,
            scope,
            scope_key,
            live_host: None,
        })
    }
}

pub(super) struct Work {
    pub(super) realizer: Arc<dyn RuntimeRealizer>,
    pub(super) runtime: RealizationDescriptor,
    /// Effective catalog policy shared with the worker launch.
    pub(super) declared_cpu_fallbacks: Vec<String>,
    pub(super) assets: Vec<AssetClosure>,
    target: ResolvedPreparationTarget,
    binding: [u8; 32],
    catalog_revision: String,
    scope: StoredReadinessScope,
    scope_key: Option<InstallationHmacKey>,
    pub(super) live_host: Option<HostSource>,
    pub(super) requires_current_physical_scope: bool,
}

impl Work {
    fn realization_digest<'a>(
        &'a self,
        pins: impl IntoIterator<Item = &'a str>,
    ) -> Result<ContentDigest, ErrorCode> {
        let mut hash = Sha256::new_with_prefix(b"preparation-realization-v1\n");
        hash.update(self.binding);
        for field in pins
            .into_iter()
            .chain(
                self.runtime
                    .components
                    .iter()
                    .map(|component| component.sha256.as_str()),
            )
            .chain(
                self.assets
                    .iter()
                    .flat_map(|asset| asset.files.iter().filter_map(|file| file.sha256.as_deref())),
            )
        {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        ContentDigest::parse(hex(&hash.finalize())).map_err(|_| ErrorCode::IntegrityCheckFailed)
    }

    pub(super) fn readiness(
        &self,
        operation: &OperationId,
        realization_id: &str,
        digest: &ContentDigest,
    ) -> Result<ReadinessRecord, ErrorCode> {
        Ok(ReadinessRecord {
            check_id: format!("check_{}", operation.as_str()),
            configuration_id: self
                .target
                .readiness_configuration(realization_id, &self.catalog_revision),
            realization_id: realization_id.to_owned(),
            fingerprint: self
                .scope
                .fingerprint(digest, self.scope_key.as_ref())
                .map_err(|_| ErrorCode::IntegrityCheckFailed)?,
            scope: Some(self.scope.clone()),
            checked_at_ms: readiness_timestamp()?,
            status: ReadinessStatus::Ready,
            freshness: ReadinessFreshness::Fresh,
            findings: vec![],
            invalidation_reasons: vec![],
        })
    }

    pub(super) fn guard(&self) -> Result<ManagedPreparationGuard, SubmitError> {
        let expected = self
            .assets
            .iter()
            .map(|asset| asset.immutable_revision.as_deref())
            .collect::<Option<Vec<_>>>()
            .map(|pins| {
                let digest = self.realization_digest(pins)?;
                let fingerprint = self
                    .scope
                    .fingerprint(&digest, self.scope_key.as_ref())
                    .map_err(|_| ErrorCode::IntegrityCheckFailed)?;
                Ok((digest, fingerprint))
            })
            .transpose()
            .map_err(|_: ErrorCode| SubmitError::IncompatibleRealization)?;
        Ok(ManagedPreparationGuard {
            catalog_revision: self.catalog_revision.clone(),
            expected,
            requires_current_physical_scope: self.requires_current_physical_scope,
        })
    }
}

pub(super) fn readiness_timestamp() -> Result<i64, ErrorCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_millis()).ok())
        .ok_or(ErrorCode::StoreUnavailable)
}

struct File {
    destination: Option<RelativePath>,
    spec: BlobFetchSpec,
    credential: Option<Arc<OriginCredential>>,
}

fn repo_name(asset: &AssetClosure) -> Result<&str, ErrorCode> {
    if asset.provider_id != "huggingface" {
        return Err(ErrorCode::AcquisitionPrerequisiteMissing);
    }
    let name = asset
        .source_repo
        .strip_prefix("https://huggingface.co/")
        .unwrap_or(&asset.source_repo);
    Ok(name)
}

pub(crate) fn installation_path(
    target: &ResolvedPreparationTarget,
    realization_id: &str,
) -> Result<RelativePath, ErrorCode> {
    if let ResolvedPreparationTarget::Runtime { runtime_id } = target {
        let short_id = runtime_short_id(runtime_id.as_str(), realization_id);
        return RelativePath::parse(format!("installations/r/{short_id}")).map_err(platform_error);
    }
    legacy_installation_path(target, realization_id)
}

pub(crate) fn legacy_installation_path(
    target: &ResolvedPreparationTarget,
    realization_id: &str,
) -> Result<RelativePath, ErrorCode> {
    let (kind, identifier) = target.key();
    RelativePath::parse(format!(
        "installations/{kind}s/{identifier}/{realization_id}"
    ))
    .map_err(platform_error)
}

fn return_candidate(
    root: &OwnedRoot,
    target: &ResolvedPreparationTarget,
    destination: &RelativePath,
    staged: &RelativePath,
) -> Result<(), PlatformError> {
    match target {
        ResolvedPreparationTarget::Runtime { runtime_id } => {
            return_short_runtime_candidate(root, destination, staged, runtime_id.as_str())
        }
        ResolvedPreparationTarget::Model { .. } => {
            return_preparation_candidate(root, destination, staged)
        }
    }
}

fn inventory_storage_error(error: dissect3d_platform::preparation_files::BlobError) -> ErrorCode {
    use dissect3d_platform::preparation_files::BlobError;
    match error {
        BlobError::Storage(error) => platform_error(error),
        BlobError::InsufficientSpace => ErrorCode::CapacityExceeded,
        BlobError::DigestMismatch | BlobError::LengthMismatch | BlobError::InvalidSpec => {
            ErrorCode::IntegrityCheckFailed
        }
        _ => ErrorCode::StorageUnavailable,
    }
}

fn discard_candidate(root: &OwnedRoot, candidate: &RelativePath) {
    // Startup can reclaim private staging if cleanup is interrupted.
    let _cleanup =
        dissect3d_platform::preparation_files::discard_preparation_candidate(root, candidate);
}

pub(super) fn update_phase(
    store: &Store,
    operation: OperationId,
    phase: Phase,
) -> Result<(), ErrorCode> {
    store
        .update_preparation_phase(
            operation,
            OperationUpdate {
                phase,
                findings: vec![],
                progress: None,
                error: None,
            },
        )
        .map_err(store_error)
}

pub(super) fn store_error(error: CoreError) -> ErrorCode {
    match error {
        CoreError::Busy => ErrorCode::EngineStopping,
        CoreError::CapacityExceeded(_) => ErrorCode::CapacityExceeded,
        _ => ErrorCode::StoreUnavailable,
    }
}

pub(super) fn platform_error(error: PlatformError) -> ErrorCode {
    match error {
        PlatformError::InvalidPath | PlatformError::InvalidFile | PlatformError::UnsafeRoot => {
            ErrorCode::IntegrityCheckFailed
        }
        PlatformError::StorageFull => ErrorCode::CapacityExceeded,
        _ => ErrorCode::StorageUnavailable,
    }
}

fn acquisition_error(error: AcquisitionError) -> ErrorCode {
    match error {
        AcquisitionError::InvalidSource
        | AcquisitionError::DigestMismatch
        | AcquisitionError::LengthMismatch => ErrorCode::IntegrityCheckFailed,
        AcquisitionError::Unauthorized | AcquisitionError::NotFound => {
            ErrorCode::AcquisitionPrerequisiteMissing
        }
        AcquisitionError::InsufficientSpace => ErrorCode::CapacityExceeded,
        AcquisitionError::Cancelled => ErrorCode::EngineStopping,
        AcquisitionError::Busy => ErrorCode::Busy,
        _ => ErrorCode::StorageUnavailable,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
