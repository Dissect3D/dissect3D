use super::{ExecutionRecord, execution_id, require};
use crate::{ContentDigest, InstallationId, InstanceId, JobId, ValidationError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use crate::capabilities::{ATTEMPT_OBSERVATION_CONTRACT, ATTEMPT_OBSERVATION_VERSION};

pub const ATTEMPT_OBSERVATION_MAX_BYTES: usize = 65_536;
pub const ATTEMPT_OBSERVATION_RETENTION: usize = 256;

/// Retain the optional block until a caller negotiates its version.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct AttemptObservationsAdvertisement(serde_json::Value);

impl AttemptObservationsAdvertisement {
    pub fn current() -> Self {
        Self(serde_json::json!({
            "contract_version": ATTEMPT_OBSERVATION_CONTRACT,
            "retention_limit": ATTEMPT_OBSERVATION_RETENTION,
        }))
    }

    #[cfg(feature = "client")]
    pub(crate) fn is_supported(&self) -> bool {
        let Some(block) = self.0.as_object() else {
            return false;
        };
        if block
            .get("contract_version")
            .and_then(serde_json::Value::as_str)
            != Some(ATTEMPT_OBSERVATION_CONTRACT)
        {
            return false;
        }
        block.len() == 2
            && block
                .get("retention_limit")
                .and_then(serde_json::Value::as_u64)
                == Some(ATTEMPT_OBSERVATION_RETENTION as u64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationUnavailable {
    NotLaunched,
    InProgress,
    NotRetained,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptObservation {
    pub observation_version: String,
    pub available: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub unavailable_reason: Option<ObservationUnavailable>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub observation: Option<LaunchObservation>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchObservation {
    pub installation_id: InstallationId,
    pub instance_id: InstanceId,
    pub job_id: JobId,
    pub attempt_id: String,
    pub launch_id: ContentDigest,
    pub candidate_identity: ObservationCandidate,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub host_scope: Option<ObservationHostScope>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub offline_guard: Option<ObservationOfflineGuard>,
    pub cancel_acknowledged: bool,
    pub native_cleanup: ObservationNativeCleanup,
    pub complete: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationCandidate {
    pub catalog_revision: ContentDigest,
    pub support_ref: String,
    pub support_doc_sha256: ContentDigest,
    pub runtime_ref: String,
    pub runtime_doc_sha256: ContentDigest,
    pub variant: String,
    pub task_id: String,
    pub task_version: String,
    pub adapter: ObservationAdapter,
    pub asset_digests: Vec<ContentDigest>,
    pub runtime_component_digests: Vec<ContentDigest>,
    pub worker_build_sha256: ContentDigest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationAdapter {
    pub id: String,
    pub revision: String,
    pub sha256: ContentDigest,
    pub interface_version: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    tag = "accelerator_kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ObservationHostScope {
    NvidiaCuda {
        os: String,
        os_build: String,
        arch: String,
        driver_version: String,
        pci_vendor_id: String,
        pci_device_id: String,
        pci_subsystem_id: String,
    },
    AppleMps {
        os: String,
        os_build: String,
        arch: String,
        soc_model: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationOfflineGuard {
    pub guard_scope: ObservationGuardScope,
    pub environment: ObservationOfflineEnvironment,
    pub intercepted_python_connections: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationGuardScope {
    InProcessPythonSocketConnect,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct ObservationOfflineEnvironment {
    pub hf_hub_offline: bool,
    pub transformers_offline: bool,
    pub dissect3d_offline_mode: bool,
    pub dissect3d_network_denied: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationNativeCleanup {
    pub confirmed: bool,
    pub evidence_kind: ObservationCleanupKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationCleanupKind {
    LiveTermination,
    Fault,
    Pending,
}

impl ExecutionRecord for AttemptObservation {
    fn validate(&self) -> Result<(), ValidationError> {
        require(self.observation_version == ATTEMPT_OBSERVATION_VERSION)?;
        match (self.available, self.unavailable_reason, &self.observation) {
            (false, Some(_), None) => Ok(()),
            (true, None, Some(launch)) => launch.validate(),
            _ => Err(ValidationError),
        }
    }
}

impl LaunchObservation {
    fn validate(&self) -> Result<(), ValidationError> {
        require(
            execution_id(&self.attempt_id, "att_")
                && self.native_cleanup.confirmed
                    == (self.native_cleanup.evidence_kind
                        == ObservationCleanupKind::LiveTermination)
                && self
                    .host_scope
                    .as_ref()
                    .is_none_or(ObservationHostScope::valid),
        )?;
        self.candidate_identity.validate()
    }
}

impl ObservationHostScope {
    fn valid(&self) -> bool {
        let pci = |value: &str, width: usize| {
            value.strip_prefix("0x").is_some_and(|hex| {
                hex.len() == width && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        };
        match self {
            Self::NvidiaCuda {
                os,
                os_build,
                arch,
                driver_version,
                pci_vendor_id,
                pci_device_id,
                pci_subsystem_id,
            } => {
                os == "windows"
                    && arch == "x86_64"
                    && length(os_build, 128)
                    && length(driver_version, 128)
                    && driver_version.split('.').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    && pci(pci_vendor_id, 4)
                    && pci(pci_device_id, 4)
                    && pci(pci_subsystem_id, 8)
            }
            Self::AppleMps {
                os,
                os_build,
                arch,
                soc_model,
            } => {
                os == "macos"
                    && arch == "aarch64"
                    && length(os_build, 128)
                    && length(soc_model, 128)
            }
        }
    }
}

impl ObservationCandidate {
    fn validate(&self) -> Result<(), ValidationError> {
        let release_ref = |value: &str| {
            value.len() <= 257
                && value
                    .split_once('@')
                    .is_some_and(|(name, version)| name_chars(name) && name_chars(version))
        };
        let version_part = |part: &str| {
            part == "0"
                || (part.len() <= 5
                    && !part.starts_with('0')
                    && !part.is_empty()
                    && part.bytes().all(|byte| byte.is_ascii_digit()))
        };
        let unique = |digests: &[ContentDigest]| {
            digests.len() <= 1024
                && digests
                    .iter()
                    .map(ContentDigest::as_str)
                    .collect::<BTreeSet<_>>()
                    .len()
                    == digests.len()
        };
        require(
            release_ref(&self.support_ref)
                && release_ref(&self.runtime_ref)
                && bounded_name(&self.variant)
                && bounded_name(&self.task_id)
                && self
                    .task_version
                    .split_once('.')
                    .is_some_and(|(major, minor)| version_part(major) && version_part(minor))
                && bounded_name(&self.adapter.id)
                && bounded_name(&self.adapter.interface_version)
                && length(&self.adapter.revision, 128)
                && unique(&self.asset_digests)
                && unique(&self.runtime_component_digests),
        )
    }
}

fn length(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.chars().count() <= maximum
}

fn name_chars(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn bounded_name(value: &str) -> bool {
    value.len() <= 128 && !matches!(value, "." | "..") && name_chars(value)
}
