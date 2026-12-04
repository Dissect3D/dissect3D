//! `models.unload` maintenance operation records (FEAT-07a C-03, CR-OP-01).
//!
//! The existing `OperationTarget`, `OperationReceipt` and `OperationSnapshot`
//! stay unchanged for `engine.shutdown`; these records share the same JSON
//! envelope with a closed, internally tagged target.
use serde::{Deserialize, Serialize};

use crate::{OperationId, OperationState, TimestampMs};

/// Operation kind string for explicit model unloading.
pub const MODELS_UNLOAD_KIND: &str = "models.unload";

/// Closed `models.unload` target: one model by selector, or every loaded model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MaintenanceOperationTarget {
    Model {
        selector: String,
    },
    /// An empty struct variant, so unknown fields beside the tag are rejected.
    AllLoaded {},
}

/// Empty, closed options record; unknown options are rejected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelsUnloadOptions {}

/// Closed `POST /v1/operations` body for `kind: "models.unload"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelsUnloadRequest {
    pub api_version: String,
    pub kind: String,
    pub target: MaintenanceOperationTarget,
    pub options: ModelsUnloadOptions,
    pub required_features: Vec<String>,
}

/// Durable receipt for a newly accepted or exactly replayed unload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceOperationReceipt {
    pub api_version: String,
    pub accepted: bool,
    pub operation_id: OperationId,
    pub target: MaintenanceOperationTarget,
    pub state: OperationState,
    pub replayed: bool,
}

/// Creator-only view of a durable unload operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceOperationSnapshot {
    pub api_version: String,
    pub operation_id: OperationId,
    pub kind: String,
    pub target: MaintenanceOperationTarget,
    pub state: OperationState,
    /// `accepted`, `unloading`, `reclaiming`, `unload_committed`,
    /// `already_unloaded`, `failed` or `interrupted`.
    pub phase: String,
    pub created_at_ms: TimestampMs,
    pub updated_at_ms: TimestampMs,
    /// A safe code, never internal error text.
    pub error: Option<String>,
}
