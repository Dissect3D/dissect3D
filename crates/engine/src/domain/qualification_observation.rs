//! Safe, attempt-bound evidence. The Store owns visibility and retention.

use super::conformance::OfflineGuard;
use dissect3d_api::{ContentDigest, InstallationId, InstanceId, JobId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(
    tag = "accelerator_kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum HardwareClass {
    NvidiaCuda {
        os: String,
        os_build: String,
        arch: String,
        pci_vendor_id: String,
        pci_device_id: String,
        pci_subsystem_id: String,
        driver_version: String,
    },
    AppleMps {
        os: String,
        os_build: String,
        arch: String,
        soc_model: String,
    },
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct AdapterIdentity {
    pub(crate) id: String,
    pub(crate) revision: String,
    pub(crate) sha256: String,
    pub(crate) interface_version: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CandidateIdentity {
    pub(crate) catalog_revision: String,
    pub(crate) support_ref: String,
    pub(crate) support_doc_sha256: String,
    pub(crate) runtime_ref: String,
    pub(crate) runtime_doc_sha256: String,
    pub(crate) variant: String,
    pub(crate) task_id: String,
    pub(crate) task_version: String,
    pub(crate) adapter: AdapterIdentity,
    pub(crate) asset_digests: Vec<String>,
    pub(crate) runtime_component_digests: Vec<String>,
    pub(crate) worker_build_sha256: String,
}

#[derive(Clone, Debug)]
pub(crate) struct QualificationTarget {
    pub(crate) candidate: CandidateIdentity,
    pub(crate) host_scope: Option<HardwareClass>,
}

pub(crate) struct CollectedObservation {
    pub(crate) target: QualificationTarget,
    pub(crate) offline_guard: Option<GuardObservation>,
    pub(crate) cancel_acknowledged: bool,
    pub(crate) native_cleanup: NativeCleanupObservation,
    pub(crate) complete: bool,
    pub(crate) reclamation_window: std::time::Duration,
}

#[derive(Debug, Serialize)]
pub(crate) struct LaunchObservation {
    pub(crate) installation_id: InstallationId,
    pub(crate) instance_id: InstanceId,
    pub(crate) job_id: JobId,
    pub(crate) attempt_id: String,
    pub(crate) launch_id: ContentDigest,
    pub(crate) candidate_identity: CandidateIdentity,
    pub(crate) host_scope: Option<HardwareClass>,
    pub(crate) offline_guard: Option<GuardObservation>,
    pub(crate) cancel_acknowledged: bool,
    pub(crate) native_cleanup: NativeCleanupObservation,
    pub(crate) complete: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct GuardObservation {
    guard_scope: &'static str,
    environment: GuardEnvironment,
    intercepted_python_connections: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct GuardEnvironment {
    hf_hub_offline: bool,
    transformers_offline: bool,
    dissect3d_offline_mode: bool,
    dissect3d_network_denied: bool,
}

impl From<OfflineGuard> for GuardObservation {
    fn from(guard: OfflineGuard) -> Self {
        Self {
            guard_scope: "in_process_python_socket_connect",
            environment: GuardEnvironment {
                hf_hub_offline: guard.hf_hub_offline,
                transformers_offline: guard.transformers_offline,
                dissect3d_offline_mode: guard.offline_mode,
                dissect3d_network_denied: guard.network_denied,
            },
            intercepted_python_connections: guard.intercepted,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct NativeCleanupObservation {
    confirmed: bool,
    evidence_kind: &'static str,
}

impl NativeCleanupObservation {
    pub(crate) const LIVE: Self = Self {
        confirmed: true,
        evidence_kind: "live_termination",
    };
    pub(crate) const FAULT: Self = Self {
        confirmed: false,
        evidence_kind: "fault",
    };
    pub(crate) const PENDING: Self = Self {
        confirmed: false,
        evidence_kind: "pending",
    };
}
