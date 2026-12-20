//! Explicit storage-lifecycle deletion records (`results.delete` and
//! `storage.inputs.delete`) and `EngineInfo` capability advertisement.
use serde::{Deserialize, Serialize};

use crate::decode::{object_wire, wire_struct};
use crate::{OperationId, OperationState, TimestampMs};

/// Capability contract version advertised under `EngineInfo.storage_lifecycle`.
pub const STORAGE_LIFECYCLE_CONTRACT: &str = "sl-0.1";
/// Opt-in native bootstrap scope bundle granting result and input deletion.
pub const STORAGE_DELETE_SCOPE: &str = "storage.delete.v1";
/// Grant string required to create `results.delete` operations.
pub const RESULTS_DELETE_GRANT: &str = "results.delete";
/// Grant string required to create `storage.inputs.delete` operations.
pub const INPUTS_DELETE_GRANT: &str = "inputs.delete";
/// Operation kind for explicit published-result deletion.
pub const RESULTS_DELETE_KIND: &str = "results.delete";
/// Operation kind for explicit captured-input deletion.
pub const STORAGE_INPUTS_DELETE_KIND: &str = "storage.inputs.delete";
/// Deferred `storage.retention.update` operation kind (rejected `503` until `FEAT-09b`).
pub const STORAGE_RETENTION_UPDATE_KIND: &str = "storage.retention.update";

/// Additive `EngineInfo.storage_lifecycle` capability block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLifecycleCapability {
    pub contract_version: String,
    pub supported_kinds: Vec<String>,
}

/// Closed target for `results.delete` and `storage.inputs.delete`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageDeleteTarget {
    Result { result_id: String },
    Input { input_id: String },
}

#[derive(Serialize, Deserialize)]
#[serde(
    remote = "StorageDeleteTarget",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum TargetWire {
    Result { result_id: String },
    Input { input_id: String },
}

object_wire!(StorageDeleteTarget, TargetWire);

impl StorageDeleteTarget {
    /// Operation kind that accepts this target.
    pub const fn operation_kind(&self) -> &'static str {
        match self {
            Self::Result { .. } => RESULTS_DELETE_KIND,
            Self::Input { .. } => STORAGE_INPUTS_DELETE_KIND,
        }
    }
}

wire_struct! {
    /// Closed empty options object.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct StorageDeleteOptions as OptionsWire("StorageDeleteOptions", deny_unknown_fields) {}
}

wire_struct! {
    /// Closed `POST /v1/operations` body for explicit storage deletion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StorageDeleteOperationRequest as RequestWire("StorageDeleteOperationRequest", deny_unknown_fields) {
        pub api_version: String,
        pub kind: String,
        pub target: StorageDeleteTarget,
        pub options: StorageDeleteOptions,
        pub required_features: Vec<String>,
    }
}

/// Durable receipt for a newly accepted or exactly replayed deletion operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDeleteOperationReceipt {
    pub api_version: String,
    pub operation_id: OperationId,
    pub kind: String,
    pub target: StorageDeleteTarget,
    pub state: OperationState,
    pub phase: String,
    pub accepted: bool,
    pub replayed: bool,
    pub created_at_ms: TimestampMs,
    pub updated_at_ms: TimestampMs,
}

/// Creator-private view of a durable result or input deletion operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDeleteOperationSnapshot {
    pub api_version: String,
    pub operation_id: OperationId,
    pub kind: String,
    pub target: StorageDeleteTarget,
    pub state: OperationState,
    /// `accepted`, `deleting`, `delete_committed`, `already_deleted`,
    /// `failed` or `interrupted`.
    pub phase: String,
    pub created_at_ms: TimestampMs,
    pub updated_at_ms: TimestampMs,
    /// Safe public error code, never raw internal text.
    pub error: Option<String>,
}

#[cfg(test)]
#[path = "storage_lifecycle_tests.rs"]
mod tests;
