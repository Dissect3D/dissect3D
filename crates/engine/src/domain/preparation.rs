//! Resolved preparation identities and the evidence persisted by Store.

use dissect3d_api::{
    ContentDigest, ObservationReason, PreparationOperationKind, PreparationTarget,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub(crate) enum ResolvedPreparationTarget {
    Model {
        model_id: String,
        runtime_id: String,
        variant: Option<String>,
    },
    Runtime {
        runtime_id: String,
    },
}

impl ResolvedPreparationTarget {
    pub(crate) fn key(&self) -> (&'static str, &str) {
        match self {
            Self::Model { model_id, .. } => ("model", model_id),
            Self::Runtime { runtime_id } => ("runtime", runtime_id),
        }
    }

    pub(crate) fn readiness_configuration(
        &self,
        realization_id: &str,
        catalog_revision: &str,
    ) -> String {
        let (model, runtime, variant) = match self {
            Self::Runtime { runtime_id } => (None, runtime_id.as_str(), None),
            Self::Model {
                model_id,
                runtime_id,
                variant,
            } => (
                Some(model_id.as_str()),
                runtime_id.as_str(),
                variant.as_deref(),
            ),
        };
        let hash = hash_fields(
            b"preparation-readiness-configuration-v1\n",
            &[
                model,
                Some(runtime),
                variant,
                Some(realization_id),
                Some(catalog_revision),
            ],
        );
        hash.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(crate) fn matches(&self, kind: PreparationOperationKind) -> bool {
        match kind {
            PreparationOperationKind::ModelsPrepare | PreparationOperationKind::ModelsVerify => {
                matches!(self, Self::Model { .. })
            }
            PreparationOperationKind::RuntimesPrepare
            | PreparationOperationKind::RuntimesVerify => matches!(self, Self::Runtime { .. }),
        }
    }

    pub(crate) fn wire(&self) -> PreparationTarget {
        match self {
            Self::Model {
                model_id,
                runtime_id,
                variant,
            } => PreparationTarget::Model {
                selector: model_id.clone(),
                runtime_selector: Some(runtime_id.clone()),
                variant: variant.clone(),
            },
            Self::Runtime { runtime_id } => PreparationTarget::Runtime {
                selector: runtime_id.clone(),
            },
        }
    }

    pub(crate) fn fingerprint(
        &self,
        kind: PreparationOperationKind,
        consent: Option<bool>,
    ) -> [u8; 32] {
        match self {
            Self::Model {
                model_id,
                runtime_id,
                variant,
            } => preparation_fingerprint(
                kind,
                Some(model_id),
                runtime_id,
                variant.as_deref(),
                consent,
            ),
            Self::Runtime { runtime_id } => {
                preparation_fingerprint(kind, None, runtime_id, None, consent)
            }
        }
    }
}

fn hash_fields(domain: &[u8], fields: &[Option<&str>]) -> [u8; 32] {
    let mut digest = Sha256::new_with_prefix(domain);
    for field in fields {
        if let Some(field) = field {
            digest.update([1]);
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        } else {
            digest.update([0]);
        }
    }
    digest.finalize().into()
}

/// Canonical idempotency comparison after catalog resolution. Acquisition
/// credentials never enter the preimage or the Store request.
pub(crate) fn preparation_fingerprint(
    kind: PreparationOperationKind,
    model_id: Option<&str>,
    runtime_id: &str,
    variant: Option<&str>,
    evaluation_consent: Option<bool>,
) -> [u8; 32] {
    hash_fields(
        b"preparation-operation-v1\n",
        &[
            Some(kind.as_str()),
            model_id,
            Some(runtime_id),
            variant,
            evaluation_consent.map(|enabled| if enabled { "true" } else { "false" }),
        ],
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedBlobRecord {
    pub(crate) digest: ContentDigest,
    pub(crate) byte_length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRealizationRecord {
    pub(crate) realization_id: String,
    pub(crate) target: ResolvedPreparationTarget,
    pub(crate) digest: ContentDigest,
    pub(crate) blobs: Vec<ContentDigest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadinessStatus {
    NotChecked,
    Ready,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadinessFreshness {
    Fresh,
    Stale,
    Invalidated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadinessInvalidationReason {
    AssetIntegrityFailed,
    RuntimeIntegrityFailed,
    HostEnvironmentChanged,
    ConformanceKitVersionChanged,
    OfflineDependencyMissing,
    /// Read from earlier v2 records only.
    PolicyRevisionChanged,
    /// Read from earlier v2 records only.
    CoverageRevisionChanged,
    /// Read from earlier v2 records only.
    OfflineIsolationUnavailable,
}

impl ReadinessInvalidationReason {
    pub(crate) fn finding(self) -> ObservationReason {
        let code = match self {
            Self::AssetIntegrityFailed => "asset_integrity_failed",
            Self::RuntimeIntegrityFailed => "runtime_integrity_failed",
            Self::HostEnvironmentChanged => "host_environment_changed",
            Self::ConformanceKitVersionChanged => "conformance_kit_version_changed",
            Self::OfflineDependencyMissing => "offline_dependency_missing",
            Self::PolicyRevisionChanged => "policy_revision_changed",
            Self::CoverageRevisionChanged => "coverage_revision_changed",
            Self::OfflineIsolationUnavailable => "offline_isolation_unavailable",
        };
        ObservationReason {
            code: code.into(),
            field: "readiness".into(),
            guidance: "verify_the_selected_realization".into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadinessScope {
    pub(crate) host_os_build: Option<String>,
    pub(crate) accelerator_identity: Option<String>,
    pub(crate) driver_version: Option<String>,
    /// Retired: earlier v2 records carry it, usually as null. Nothing writes
    /// or compares it now; it only keeps those records readable and their
    /// fingerprints reproducible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) offline_policy_revision: Option<String>,
    /// Retired together with `offline_policy_revision`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) offline_coverage_revision: Option<String>,
    pub(crate) conformance_kit_version: Option<String>,
}

impl ReadinessScope {
    pub(crate) fn fingerprint(
        &self,
        realization: &ContentDigest,
    ) -> Result<ContentDigest, &'static str> {
        let fields = [
            Some(realization.as_str()),
            self.host_os_build.as_deref(),
            self.accelerator_identity.as_deref(),
            self.driver_version.as_deref(),
            // Both retired positions stay in the v1 preimage.
            self.offline_policy_revision.as_deref(),
            self.offline_coverage_revision.as_deref(),
            self.conformance_kit_version.as_deref(),
        ];
        let fingerprint = hash_fields(b"preparation-readiness-fingerprint-v1\n", &fields);
        ContentDigest::parse(
            fingerprint
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
        .map_err(|_| "invalid readiness fingerprint")
    }

    pub(crate) fn invalidations_from(&self, previous: &Self) -> Vec<ReadinessInvalidationReason> {
        use ReadinessInvalidationReason as Reason;
        let mut reasons = Vec::new();
        if (
            &self.host_os_build,
            &self.accelerator_identity,
            &self.driver_version,
        ) != (
            &previous.host_os_build,
            &previous.accelerator_identity,
            &previous.driver_version,
        ) {
            reasons.push(Reason::HostEnvironmentChanged);
        }
        if self.conformance_kit_version != previous.conformance_kit_version {
            reasons.push(Reason::ConformanceKitVersionChanged);
        }
        reasons
    }
}

/// Immutable readiness evidence confirmed when the scheduler checked preparation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchReadiness {
    pub(crate) check_id: String,
    pub(crate) scope: ReadinessScope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadinessRecord {
    pub(crate) check_id: String,
    pub(crate) configuration_id: String,
    pub(crate) realization_id: String,
    pub(crate) fingerprint: ContentDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<ReadinessScope>,
    pub(crate) checked_at_ms: i64,
    pub(crate) status: ReadinessStatus,
    pub(crate) freshness: ReadinessFreshness,
    pub(crate) findings: Vec<ObservationReason>,
    pub(crate) invalidation_reasons: Vec<ReadinessInvalidationReason>,
}

impl ReadinessRecord {
    pub(crate) fn ready_and_fresh(&self) -> bool {
        self.status == ReadinessStatus::Ready
            && self.freshness == ReadinessFreshness::Fresh
            && self.invalidation_reasons.is_empty()
    }
}
