//! Durable `models.unload` records shared by the store and the unload
//! service (FEAT-07a C-03). Depends only on `dissect3d-api`, `sha2` and `std`.

use dissect3d_api::{
    ClientId, MaintenanceOperationTarget, OperationId, OperationState, TimestampMs,
};
use sha2::{Digest, Sha256};

/// A resolved unload target. `Model` keeps the canonical `model_id` the
/// selector resolved to, plus the selector as the client sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnloadTargetRecord {
    Model { model_id: String, selector: String },
    AllLoaded,
}

impl UnloadTargetRecord {
    /// The wire target: the selector as the client sent it.
    pub(crate) fn wire(&self) -> MaintenanceOperationTarget {
        match self {
            Self::Model { selector, .. } => MaintenanceOperationTarget::Model {
                selector: selector.clone(),
            },
            Self::AllLoaded => MaintenanceOperationTarget::AllLoaded {},
        }
    }
}

/// Persisted `models.unload` phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnloadPhase {
    Accepted,
    Unloading,
    Reclaiming,
    UnloadCommitted,
    AlreadyUnloaded,
    Failed,
    Interrupted,
}

impl UnloadPhase {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Unloading => "unloading",
            Self::Reclaiming => "reclaiming",
            Self::UnloadCommitted => "unload_committed",
            Self::AlreadyUnloaded => "already_unloaded",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        [
            Self::Accepted,
            Self::Unloading,
            Self::Reclaiming,
            Self::UnloadCommitted,
            Self::AlreadyUnloaded,
            Self::Failed,
            Self::Interrupted,
        ]
        .into_iter()
        .find(|phase| phase.as_str() == value)
    }
}

/// One durable `models.unload` operation as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MaintenanceOperationRecord {
    pub(crate) operation_id: OperationId,
    pub(crate) client_id: ClientId,
    pub(crate) target: UnloadTargetRecord,
    pub(crate) state: OperationState,
    pub(crate) phase: UnloadPhase,
    pub(crate) error_code: Option<String>,
    pub(crate) created_at_ms: TimestampMs,
    pub(crate) updated_at_ms: TimestampMs,
}

/// Idempotency fingerprint: SHA-256 of `models-unload-v1\n<canonical>\n`,
/// where a model target is canonicalized to its resolved `model_id` (so two
/// aliases of one model replay) and the all-loaded target to `all_loaded`.
pub(crate) fn unload_fingerprint(target: &UnloadTargetRecord) -> [u8; 32] {
    let canonical = match target {
        UnloadTargetRecord::Model { model_id, .. } => model_id.as_str(),
        UnloadTargetRecord::AllLoaded => "all_loaded",
    };
    let mut hasher = Sha256::new();
    hasher.update(b"models-unload-v1\n");
    hasher.update(canonical.as_bytes());
    hasher.update(b"\n");
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(model_id: &str, selector: &str) -> UnloadTargetRecord {
        UnloadTargetRecord::Model {
            model_id: model_id.into(),
            selector: selector.into(),
        }
    }

    #[test]
    fn fingerprint_is_deterministic_and_follows_the_contract_preimage() {
        let target = model("test.mesh-copy", "test.mesh-copy@fixture-r2");
        let expected: [u8; 32] = Sha256::digest(b"models-unload-v1\ntest.mesh-copy\n").into();
        assert_eq!(unload_fingerprint(&target), expected);
        assert_eq!(
            unload_fingerprint(&target),
            unload_fingerprint(&target.clone())
        );
    }

    #[test]
    fn fingerprint_normalizes_aliases_to_the_model_id() {
        assert_eq!(
            unload_fingerprint(&model("test.mesh-copy", "test.mesh-copy@fixture-r2")),
            unload_fingerprint(&model("test.mesh-copy", "test.mesh-copy"))
        );
        assert_ne!(
            unload_fingerprint(&model("test.mesh-copy", "x")),
            unload_fingerprint(&model("test.other", "x"))
        );
    }

    #[test]
    fn fingerprint_distinguishes_model_and_all_loaded_targets() {
        assert_ne!(
            unload_fingerprint(&model("test.mesh-copy", "test.mesh-copy")),
            unload_fingerprint(&UnloadTargetRecord::AllLoaded)
        );
    }

    #[test]
    fn phases_round_trip_their_wire_names() {
        for phase in [
            UnloadPhase::Accepted,
            UnloadPhase::Unloading,
            UnloadPhase::Reclaiming,
            UnloadPhase::UnloadCommitted,
            UnloadPhase::AlreadyUnloaded,
            UnloadPhase::Failed,
            UnloadPhase::Interrupted,
        ] {
            assert_eq!(UnloadPhase::parse(phase.as_str()), Some(phase));
        }
        assert_eq!(UnloadPhase::parse("unknown"), None);
    }
}
