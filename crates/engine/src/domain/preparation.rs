//! Resolved preparation identities and the evidence persisted by Store.

use dissect3d_api::{
    AcceleratorKind, ContentDigest, ObservationReason, PreparationOperationKind, PreparationTarget,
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
    pub(crate) fn for_job(job: &dissect3d_api::ResolvedJob) -> Self {
        let selection = &job.selection;
        Self::Model {
            model_id: selection.support_id.clone(),
            runtime_id: selection.runtime_id.clone(),
            variant: Some(selection.variant.clone()),
        }
    }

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
    encode_fields(fields, |bytes| digest.update(bytes));
    digest.finalize().into()
}

fn encode_fields(fields: &[Option<&str>], mut write: impl FnMut(&[u8])) {
    for field in fields {
        if let Some(field) = field {
            write(&[1]);
            write(&(field.len() as u64).to_be_bytes());
            write(field.as_bytes());
        } else {
            write(&[0]);
        }
    }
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

/// Owner-private installation secret. It has no logging or wire representation.
pub(crate) struct InstallationHmacKey([u8; 32]);

impl InstallationHmacKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn bind_device(
        &self,
        kind: AcceleratorKind,
        native_identity: &str,
    ) -> Result<ContentDigest, &'static str> {
        if native_identity.is_empty() || native_identity.chars().any(char::is_control) {
            return Err("invalid physical identity");
        }
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &self.0);
        let mut context = aws_lc_rs::hmac::Context::with_key(&key);
        context.update(b"preparation-physical-device-v1\n");
        context.update(kind.as_str().as_bytes());
        context.update(b"\n");
        context.update(native_identity.as_bytes());
        ContentDigest::parse(
            context
                .sign()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
        .map_err(|_| "invalid physical binding")
    }
}

/// Physical-device scope contains only the keyed identity, never the native ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadinessScopeV2 {
    #[serde(deserialize_with = "readiness_scope_version_two")]
    pub(crate) scope_version: u8,
    pub(crate) os: String,
    pub(crate) os_build: String,
    pub(crate) arch: String,
    pub(crate) active_kit_version: String,
    pub(crate) accelerator_kind: AcceleratorKind,
    pub(crate) selected_ordinal: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) driver_scope: Option<String>,
    pub(crate) keyed_physical_device_hmac: ContentDigest,
}

fn readiness_scope_version_two<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u8, D::Error> {
    let version = u8::deserialize(deserializer)?;
    if version != 2 {
        return Err(serde::de::Error::custom(
            "unsupported readiness scope version",
        ));
    }
    Ok(version)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum StoredReadinessScope {
    V1(ReadinessScope),
    V2(ReadinessScopeV2),
}

impl StoredReadinessScope {
    pub(crate) fn invalidations_from(&self, previous: &Self) -> Vec<ReadinessInvalidationReason> {
        match (self, previous) {
            (Self::V1(current), Self::V1(previous)) => current.invalidations_from(previous),
            (Self::V2(current), Self::V2(previous)) => current.invalidations_from(previous),
            _ => vec![ReadinessInvalidationReason::HostEnvironmentChanged],
        }
    }

    pub(crate) fn ordinal(&self) -> Option<&str> {
        match self {
            Self::V1(scope) => scope.accelerator_identity.as_deref(),
            Self::V2(scope) => Some(&scope.selected_ordinal),
        }
    }

    pub(crate) fn fingerprint(
        &self,
        realization: &ContentDigest,
        key: Option<&InstallationHmacKey>,
    ) -> Result<ContentDigest, &'static str> {
        match self {
            Self::V1(scope) => scope.fingerprint(realization),
            Self::V2(scope) => {
                scope.fingerprint(realization, key.ok_or("missing installation key")?)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn as_legacy(&self) -> Option<&ReadinessScope> {
        match self {
            Self::V1(scope) => Some(scope),
            Self::V2(_) => None,
        }
    }
}

impl ReadinessScopeV2 {
    pub(crate) fn invalidations_from(&self, previous: &Self) -> Vec<ReadinessInvalidationReason> {
        use ReadinessInvalidationReason as Reason;
        let mut reasons = Vec::new();
        if self.os != previous.os
            || self.os_build != previous.os_build
            || self.arch != previous.arch
            || self.accelerator_kind != previous.accelerator_kind
            || self.selected_ordinal != previous.selected_ordinal
            || self.driver_scope != previous.driver_scope
            || self.keyed_physical_device_hmac != previous.keyed_physical_device_hmac
        {
            reasons.push(Reason::HostEnvironmentChanged);
        }
        if self.active_kit_version != previous.active_kit_version {
            reasons.push(Reason::ConformanceKitVersionChanged);
        }
        reasons
    }

    pub(crate) fn fingerprint(
        &self,
        realization: &ContentDigest,
        hmac_key: &InstallationHmacKey,
    ) -> Result<ContentDigest, &'static str> {
        let fields = [
            Some(realization.as_str()),
            Some(self.os.as_str()),
            Some(self.os_build.as_str()),
            Some(self.arch.as_str()),
            Some(self.active_kit_version.as_str()),
            Some(self.accelerator_kind.as_str()),
            Some(self.selected_ordinal.as_str()),
            self.driver_scope.as_deref(),
            Some(self.keyed_physical_device_hmac.as_str()),
        ];
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, hmac_key.as_bytes());
        let mut context = aws_lc_rs::hmac::Context::with_key(&key);
        context.update(b"preparation-readiness-fingerprint-v2\n");
        encode_fields(&fields, |bytes| context.update(bytes));
        ContentDigest::parse(
            context
                .sign()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
        .map_err(|_| "invalid readiness fingerprint")
    }
}

/// Immutable readiness evidence confirmed when the scheduler checked preparation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchReadiness {
    pub(crate) check_id: String,
    pub(crate) scope: StoredReadinessScope,
}

/// The verification selected for one dispatch decision. The captured admission
/// receipt continues to name its original check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchReadinessWitness {
    pub(crate) original_check_id: String,
    pub(crate) selected_check_id: String,
    /// Explicit verification sequence, present for a substitute check.
    pub(crate) selected_sequence: Option<i64>,
    pub(crate) configuration_id: String,
    pub(crate) catalog_revision: String,
    pub(crate) realization_id: String,
    pub(crate) realization_digest: ContentDigest,
    pub(crate) scope_digest: ContentDigest,
    pub(crate) target: ResolvedPreparationTarget,
    pub(crate) scope: StoredReadinessScope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadinessRecord {
    pub(crate) check_id: String,
    pub(crate) configuration_id: String,
    pub(crate) realization_id: String,
    pub(crate) fingerprint: ContentDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<StoredReadinessScope>,
    pub(crate) checked_at_ms: i64,
    pub(crate) status: ReadinessStatus,
    pub(crate) freshness: ReadinessFreshness,
    pub(crate) findings: Vec<ObservationReason>,
    pub(crate) invalidation_reasons: Vec<ReadinessInvalidationReason>,
}

impl ReadinessRecord {
    pub(crate) fn equivalent_dispatch_check(
        &self,
        latest: &Self,
        admission: &dissect3d_api::PreparedReadiness,
        scope: &ReadinessScopeV2,
    ) -> bool {
        let driver_known = match scope.accelerator_kind {
            AcceleratorKind::Cuda => scope.driver_scope.as_ref().is_some_and(|s| !s.is_empty()),
            AcceleratorKind::Mps => scope.driver_scope.is_none(),
        };
        scope.scope_version == 2
            && driver_known
            && [
                &scope.os,
                &scope.os_build,
                &scope.arch,
                &scope.active_kit_version,
                &scope.selected_ordinal,
            ]
            .into_iter()
            .all(|field| !field.is_empty())
            && self.ready_and_fresh()
            && latest.ready_and_fresh()
            && self.check_id == admission.check_id
            && latest.check_id != self.check_id
            && self.configuration_id == latest.configuration_id
            && self.realization_id == admission.runtime_realization
            && latest.realization_id == self.realization_id
            && self.fingerprint == admission.fingerprint
            && latest.fingerprint == self.fingerprint
            && matches!(&self.scope, Some(StoredReadinessScope::V2(original)) if original == scope)
            && latest.scope == self.scope
    }

    pub(crate) fn requires_physical_reverification(&self) -> bool {
        !matches!(self.scope, Some(StoredReadinessScope::V2(_)))
    }

    pub(crate) fn ready_and_fresh(&self) -> bool {
        self.status == ReadinessStatus::Ready
            && self.freshness == ReadinessFreshness::Fresh
            && self.invalidation_reasons.is_empty()
    }
}
