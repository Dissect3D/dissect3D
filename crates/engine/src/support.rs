//! Engine-owned immutable support catalog construction.

mod compatibility;
pub(crate) mod declarations;
pub(crate) mod evidence;
pub(crate) use declarations::EvidenceAttachment;
pub(crate) mod intake;
// The explicit execution host's engine-owned discovery facts.
#[cfg(feature = "test-support")]
pub(crate) mod live_facts;
mod observations;
mod pagination;
mod resolver;
pub(crate) mod schema_values;
#[cfg(feature = "test-support")]
pub mod test_support;

use dissect3d_api::{SchemaAttachment, TaskKey};
#[cfg(test)]
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) use observations::ObservationFacts;
pub(crate) use observations::{
    InspectionScope, ObservationSource, PhaseTwoFacts, for_model_binding, for_runtime, observe,
};
pub(crate) use pagination::{InventoryQuery, InventoryResult};

use sha2::{Digest, Sha256};

pub(crate) const PART_SET_OUTPUT_VALIDATOR_ID: &str = "dissect3d.part_set.validator";
pub(crate) const PART_SET_OUTPUT_VALIDATOR_REVISION: &str = "1";

fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

/// Exact package bytes accepted only through engine-owned composition.
#[derive(Clone, Debug)]
pub(crate) struct ControlledPackage {
    pub(crate) index_bytes: Vec<u8>,
    pub(crate) document_bytes: Vec<Vec<u8>>,
}

/// Limits enforced while decoding and publishing one immutable inventory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DiscoveryLimits {
    pub(crate) records_max: usize,
    pub(crate) catalog_bytes_max: usize,
    pub(crate) detail_bytes_max: usize,
    pub(crate) response_bytes_max: usize,
    pub(crate) cursor_bytes_max: usize,
    pub(crate) query_bytes_max: usize,
    pub(crate) page_default: u8,
    pub(crate) page_max: u8,
}

impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            records_max: 1024,
            catalog_bytes_max: 8_388_608,
            detail_bytes_max: 196_608,
            response_bytes_max: 262_144,
            cursor_bytes_max: 1024,
            query_bytes_max: 4096,
            page_default: 20,
            page_max: 100,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Catalog {
    pub(crate) revision: String,
    evidence_attachments: Vec<EvidenceAttachment>,
    pub(crate) models: BTreeMap<String, ModelRecord>,
    pub(crate) runtimes: BTreeMap<String, RuntimeRecord>,
    pub(crate) tasks: BTreeMap<String, TaskBindingRecord>,
    pub(crate) model_aliases: BTreeMap<String, String>,
    pub(crate) runtime_aliases: BTreeMap<String, String>,
    pub(crate) limits: DiscoveryLimits,
}

#[derive(Clone, Debug)]
pub(crate) struct ModelRecord {
    pub(crate) id: String,
    pub(crate) support_ref: String,
    pub(crate) document_sha256: String,
    pub(crate) description: String,
    pub(crate) test_only: bool,
    pub(crate) declaration: dissect3d_api::DeclarationValue,
    pub(crate) adapter_entrypoint: Option<crate::domain::adapter_platform::AdapterEntrypoint>,
    /// Released (immutable pins) or development declaration.
    pub(crate) release_stage: declarations::ReleaseStage,
    /// Acquisition closures of this support's assets.
    pub(crate) asset_closures: Vec<declarations::AssetClosure>,
    pub(crate) schemas: Vec<SchemaAttachment>,
    pub(crate) tasks: Vec<TaskBindingRecord>,
    #[cfg(test)]
    pub(crate) unresolved: bool,
    pub(crate) unresolved_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RuntimeRecord {
    pub(crate) id: String,
    pub(crate) runtime_ref: String,
    pub(crate) document_sha256: String,
    pub(crate) description: String,
    pub(crate) test_only: bool,
    pub(crate) declaration: dissect3d_api::DeclarationValue,
    pub(crate) declared_cpu_fallbacks: Vec<String>,
    /// Released (immutable pins) or development declaration.
    pub(crate) release_stage: declarations::ReleaseStage,
    /// Managed realization descriptor, when declared.
    pub(crate) realization: Option<declarations::RealizationDescriptor>,
    pub(crate) unresolved_paths: Vec<String>,
}

impl RuntimeRecord {
    pub(crate) fn realized_interpreter_matches_declaration(&self) -> bool {
        self.realization.as_ref().is_none_or(|realization| {
            let interpreter = &self.declaration["interpreter"];
            interpreter["version"].as_str() == Some(realization.python_spec.version.as_str())
                && interpreter["sha256"].as_str() == Some(realization.python_spec.sha256.as_str())
        })
    }

    pub(crate) fn has_part_set_fallback_lengths(&self) -> bool {
        self.declared_cpu_fallbacks
            .iter()
            .all(|fallback| (1..=128).contains(&fallback.chars().take(129).count()))
    }
}

#[derive(Clone, Debug)]
struct SchemaRecord {
    pub(crate) sha256: String,
    pub(crate) document: dissect3d_api::DeclarationValue,
    pub(crate) unresolved_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct TaskBindingRecord {
    pub(crate) id: String,
    pub(crate) task: TaskKey,
    pub(crate) support_ref: String,
    pub(crate) description: String,
    pub(crate) binding: dissect3d_api::DeclarationValue,
    pub(crate) task_shape: Option<crate::domain::adapter_platform::TaskShape>,
    pub(crate) output_policy: Option<crate::domain::adapter_platform::PartSetOutputPolicy>,
    pub(crate) schemas: Vec<SchemaAttachment>,
    pub(crate) unresolved_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct InspectionSelection {
    pub(crate) support_ref: String,
    pub(crate) task: TaskKey,
    pub(crate) runtime_ref: String,
    pub(crate) variant: String,
    pub(crate) unresolved_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Selection {
    pub(crate) support_ref: String,
    pub(crate) task: TaskKey,
    pub(crate) runtime_ref: Option<String>,
    pub(crate) variant: Option<String>,
}

/// Exact code provenance bound by one support release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeIdentity {
    pub(crate) upstream_repository: String,
    pub(crate) upstream_revision: String,
    pub(crate) executed_repository: String,
    pub(crate) executed_revision: String,
    pub(crate) patches: Vec<PatchIdentity>,
    pub(crate) build_provenance: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PatchIdentity {
    pub(crate) id: String,
    pub(crate) sha256: String,
}

/// Adapter identity and its declared worker interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdapterIdentity {
    pub(crate) id: String,
    pub(crate) revision: String,
    pub(crate) sha256: String,
    pub(crate) interface_version: String,
    pub(crate) required_worker_features: Vec<String>,
}

/// Exact model asset declaration, including provenance and rights binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssetIdentity {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) source: String,
    pub(crate) revision: String,
    pub(crate) sha256: String,
    pub(crate) byte_length: u64,
    pub(crate) prerequisites: Vec<String>,
    pub(crate) rights_id: String,
}

/// Exact package-local schema identity attached to one task binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SchemaIdentity {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) sha256: String,
}

/// Owned exact identities suitable for later durable selection capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedSelection {
    pub(crate) task_type: task_registry::TaskType,
    pub(crate) support_id: String,
    pub(crate) support_ref: String,
    pub(crate) support_sha256: String,
    pub(crate) code: CodeIdentity,
    pub(crate) adapter: AdapterIdentity,
    pub(crate) assets: Vec<AssetIdentity>,
    pub(crate) task_binding_id: String,
    pub(crate) task: TaskKey,
    pub(crate) schemas: Vec<SchemaIdentity>,
    pub(crate) runtime_id: String,
    pub(crate) runtime_ref: String,
    pub(crate) runtime_sha256: String,
    pub(crate) variant: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatalogError {
    InvalidPackage,
    ConflictingIdentity,
    LimitExceeded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DiscoveryError {
    NotFound,
    AmbiguousSelection {
        candidates: Vec<String>,
        candidates_truncated: bool,
    },
    RequiredFeatureUnsupported,
    InvalidRequest,
    CursorExpired,
    TransferLimit,
}

impl Catalog {
    pub(crate) fn empty() -> Self {
        Self {
            revision: empty_revision(),
            evidence_attachments: Vec::new(),
            models: BTreeMap::new(),
            runtimes: BTreeMap::new(),
            tasks: BTreeMap::new(),
            model_aliases: BTreeMap::new(),
            runtime_aliases: BTreeMap::new(),
            limits: DiscoveryLimits::default(),
        }
    }

    pub(crate) fn evidence_attachments(&self) -> &[EvidenceAttachment] {
        &self.evidence_attachments
    }

    /// Load controlled catalog packages with the full declaration checks.
    pub(crate) fn load_controlled_packages(
        packages: Vec<ControlledPackage>,
        limits: DiscoveryLimits,
    ) -> Result<Self, CatalogError> {
        declarations::build_catalog(packages, limits)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_packages(
        packages: Vec<ControlledPackage>,
        limits: DiscoveryLimits,
    ) -> Result<Self, CatalogError> {
        Self::load_controlled_packages(packages, limits)
    }

    #[cfg(test)]
    pub(crate) fn revision(&self) -> &str {
        &self.revision
    }

    pub(crate) fn model(&self, selector: &str) -> Option<&ModelRecord> {
        if let Some(model) = self.models.values().find(|model| model.id == selector) {
            return Some(model);
        }
        let reference = self
            .model_aliases
            .get(selector)
            .map_or(selector, String::as_str);
        self.models.get(reference)
    }

    pub(crate) fn runtime(&self, selector: &str) -> Option<&RuntimeRecord> {
        if let Some(runtime) = self
            .runtimes
            .values()
            .find(|runtime| runtime.id == selector)
        {
            return Some(runtime);
        }
        let reference = self
            .runtime_aliases
            .get(selector)
            .map_or(selector, String::as_str);
        self.runtimes.get(reference)
    }

    pub(crate) fn resolve_job_request(
        &self,
        request: &dissect3d_api::JobRequest,
    ) -> Result<ResolvedSelection, DiscoveryError> {
        self.resolve(&Selection {
            support_ref: request.support_ref.clone(),
            task: TaskKey::new(&request.task.id, &request.task.version)
                .map_err(|_| DiscoveryError::InvalidRequest)?,
            runtime_ref: request.runtime_ref.clone(),
            variant: request.variant.clone(),
        })
    }

    pub(crate) fn resolve(
        &self,
        selection: &Selection,
    ) -> Result<ResolvedSelection, DiscoveryError> {
        resolver::resolve(self, selection)
    }
}

/// Exercise the real catalog integrity check from the original index regression.
#[cfg(test)]
fn index_revision(index_bytes: &[u8], documents: &[Vec<u8>]) -> Result<String, ()> {
    Catalog::from_packages(
        vec![ControlledPackage {
            index_bytes: index_bytes.to_vec(),
            document_bytes: documents.to_vec(),
        }],
        DiscoveryLimits::default(),
    )
    .map(|catalog| catalog.revision)
    .map_err(|_| ())
}

fn empty_revision() -> String {
    catalog_revision(std::iter::empty())
}

/// Hashes the catalog header and canonical declaration rows for discovery cursors.
/// The declaration loader supplies sorted document rows followed by sorted alias rows.
fn catalog_revision(rows: impl IntoIterator<Item = String>) -> String {
    let mut preimage = String::from("dissect3d-catalog-v1\n");
    for row in rows {
        preimage.push_str(&row);
    }
    digest(preimage.as_bytes())
}

#[cfg(test)]
pub(crate) fn fixture_catalog() -> Catalog {
    tests::fixture_catalog()
}

#[cfg(test)]
#[path = "support_tests.rs"]
mod tests;

/// Managed preparation declarations returned by [`check_controlled_packages`]
/// after catalog validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogCheck {
    pub revision: String,
    pub runtimes: Vec<RuntimeCheck>,
    pub models: Vec<ModelCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeCheck {
    pub runtime_ref: String,
    pub release_stage: &'static str,
    /// `wheel_closure` or `curated_bundle` when a realization is declared.
    pub realization_kind: Option<&'static str>,
    pub verify_probes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelCheck {
    pub support_ref: String,
    pub release_stage: &'static str,
    pub closures: Vec<ClosureCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureCheck {
    pub asset_id: String,
    pub provider_id: String,
    pub token_required: bool,
    pub immutable_revision: Option<String>,
    pub mutable_ref: Option<String>,
    pub files: Vec<String>,
}

/// Why controlled packages were refused; no variant names a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogCheckError {
    InvalidPackage,
    ConflictingIdentity,
    LimitExceeded,
}

/// Validate controlled packages (`(index, documents)` pairs) exactly as the
/// engine loads them, without starting an engine.
pub fn check_controlled_packages(
    packages: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
) -> Result<CatalogCheck, CatalogCheckError> {
    use declarations::{RealizationKind, ReleaseStage};
    let stage = |stage: ReleaseStage| match stage {
        ReleaseStage::Released => "released",
        ReleaseStage::Development => "development",
    };
    let catalog = Catalog::load_controlled_packages(
        packages
            .into_iter()
            .map(|(index_bytes, document_bytes)| ControlledPackage {
                index_bytes,
                document_bytes,
            })
            .collect(),
        DiscoveryLimits::default(),
    )
    .map_err(|error| match error {
        CatalogError::InvalidPackage => CatalogCheckError::InvalidPackage,
        CatalogError::ConflictingIdentity => CatalogCheckError::ConflictingIdentity,
        CatalogError::LimitExceeded => CatalogCheckError::LimitExceeded,
    })?;
    Ok(CatalogCheck {
        revision: catalog.revision.clone(),
        runtimes: catalog
            .runtimes
            .values()
            .map(|runtime| RuntimeCheck {
                runtime_ref: runtime.runtime_ref.clone(),
                release_stage: stage(runtime.release_stage),
                realization_kind: runtime.realization.as_ref().map(|r| match r.kind {
                    RealizationKind::WheelClosure => "wheel_closure",
                    RealizationKind::CuratedBundle => "curated_bundle",
                    RealizationKind::Hybrid => "hybrid",
                }),
                verify_probes: runtime
                    .realization
                    .as_ref()
                    .map_or(0, |r| r.verify_probes.len()),
            })
            .collect(),
        models: catalog
            .models
            .values()
            .map(|model| ModelCheck {
                support_ref: model.support_ref.clone(),
                release_stage: stage(model.release_stage),
                closures: model
                    .asset_closures
                    .iter()
                    .map(|closure| ClosureCheck {
                        asset_id: closure.asset_id.clone(),
                        provider_id: closure.provider_id.clone(),
                        token_required: closure.access_prerequisite
                            == declarations::AccessPrerequisite::TokenRequired,
                        immutable_revision: closure.immutable_revision.clone(),
                        mutable_ref: closure.mutable_ref.clone(),
                        files: closure
                            .files
                            .iter()
                            .map(|file| file.relative_path.as_str().to_owned())
                            .collect(),
                    })
                    .collect(),
            })
            .collect(),
    })
}

pub(crate) mod task_registry;
