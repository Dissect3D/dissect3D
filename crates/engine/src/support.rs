//! Engine-owned immutable support catalog construction.

mod compatibility;
#[cfg(any(test, feature = "test-support"))]
mod declarations;
// The explicit execution host's engine-owned discovery facts (WE-P06/6).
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

#[cfg(any(test, feature = "test-support"))]
pub(crate) use observations::ObservationFacts;
pub(crate) use observations::{
    ObservationSource, PhaseTwoFacts, for_model_binding, for_runtime, observe,
};
pub(crate) use pagination::{InventoryQuery, InventoryResult};

use sha2::{Digest, Sha256};

#[cfg(any(test, feature = "test-support"))]
pub(crate) const PART_SET_OUTPUT_VALIDATOR_ID: &str = "dissect3d.part_set.validator";
#[cfg(any(test, feature = "test-support"))]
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
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub(crate) struct ControlledPackage {
    pub(crate) index_bytes: Vec<u8>,
    pub(crate) document_bytes: Vec<Vec<u8>>,
}

/// Limits enforced while decoding and publishing one immutable inventory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DiscoveryLimits {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) records_max: usize,
    #[cfg(any(test, feature = "test-support"))]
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
            #[cfg(any(test, feature = "test-support"))]
            records_max: 1024,
            #[cfg(any(test, feature = "test-support"))]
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
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(dead_code, reason = "read only by the test-support adapter host")
    )]
    pub(crate) declared_cpu_fallbacks: Vec<String>,
    pub(crate) unresolved_paths: Vec<String>,
}

#[cfg(any(test, feature = "test-support"))]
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
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(dead_code, reason = "read only by the test-support adapter host")
    )]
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

#[cfg(any(test, feature = "test-support"))]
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
            models: BTreeMap::new(),
            runtimes: BTreeMap::new(),
            tasks: BTreeMap::new(),
            model_aliases: BTreeMap::new(),
            runtime_aliases: BTreeMap::new(),
            limits: DiscoveryLimits::default(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_packages(
        packages: Vec<ControlledPackage>,
        limits: DiscoveryLimits,
    ) -> Result<Self, CatalogError> {
        declarations::build_catalog(packages, limits)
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

/// The revision of an empty catalog is the hash of the catalog header.
fn empty_revision() -> String {
    digest(b"dissect3d-catalog-v1\n")
}

#[cfg(test)]
pub(crate) fn fixture_catalog() -> Catalog {
    tests::fixture_catalog()
}

#[cfg(test)]
#[path = "support_tests.rs"]
mod tests;
