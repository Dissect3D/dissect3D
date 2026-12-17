//! Accelerator inventory, probe protocol and resource-management capability
//! records.
//!
//! Unknown or inapplicable memory values are `null` on the wire, never
//! estimated. Discrete-VRAM and unified-memory fields stay distinct so an
//! accelerator-specific memory model cannot leak into the other.
use serde::{Deserialize, Serialize};

use crate::{ClientId, InstallationId, TimestampMs, ValidationError};

/// Native bootstrap authorization contract for `models.unload`.
pub const RESOURCE_MANAGEMENT_CONTRACT: &str = "resource-management-v1";
/// The dedicated grant checked by `POST /v1/operations` for `models.unload`.
pub const RESOURCE_MANAGEMENT_GRANT: &str = "models.unload";
/// `GET /v1/info` `resource_management.contract_version`.
pub const RESOURCE_MANAGEMENT_CAPABILITY_VERSION: &str = "rm-0.1";

/// Most devices one probe report may describe.
const MAX_PROBE_DEVICES: usize = 64;
/// Longest accepted device text field, in bytes.
const MAX_PROBE_TEXT_BYTES: usize = 256;
/// Bound on a probe-reported physical device identity; the engine applies the
/// exact format.
const MAX_PHYSICAL_DEVICE_ID_BYTES: usize = 64;

/// The only probe protocol version this engine reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeVersion {
    #[serde(rename = "1.0")]
    V1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    NoSupportedAccelerator,
    ProbeFailed,
}

/// A public startup state before the engine has a completed inventory.
/// The private probe-child protocol continues to use [`ProbeStatus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceProbeStatus {
    Pending,
}

/// Where an inventory observation came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProvenance {
    NativeProbe,
    TestSupportFixture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorKind {
    Cuda,
    Mps,
}

impl AcceleratorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cuda => "cuda",
            Self::Mps => "mps",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryModel {
    DiscreteVram,
    UnifiedMemory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceHealth {
    Healthy,
    Unhealthy,
    ProbeFailed,
}

/// Memory as reported by the probe child.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeMemoryObservation {
    pub total_bytes: Option<u64>,
    pub driver_free_bytes: Option<u64>,
    pub total_unified_bytes: Option<u64>,
    pub recommended_working_set_bytes: Option<u64>,
    pub current_allocated_bytes: Option<u64>,
}

/// One device as reported by the probe child.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeDeviceDescriptor {
    pub device_id: String,
    pub accelerator_kind: AcceleratorKind,
    pub name: String,
    pub driver_or_os_version: String,
    pub memory_model: MemoryModel,
    pub memory: ProbeMemoryObservation,
    /// Private stable whole-GPU identity read from the same device handle as
    /// `memory`. Only CUDA devices carry one; it is never served to clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_device_id: Option<String>,
}

/// The single strict JSON object a probe child writes to stdout
/// (`probe_version: "1.0"`). Decode it with [`crate::decode_json`], then
/// [`ProbeReport::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeReport {
    pub probe_version: ProbeVersion,
    pub status: ProbeStatus,
    #[serde(default)]
    pub error_code: Option<String>,
    pub devices: Vec<ProbeDeviceDescriptor>,
}

impl ProbeReport {
    /// Rejects a report whose status, devices and memory fields disagree:
    /// devices only on `ok`, an error code only on `probe_failed`, unique
    /// `<kind>:<index>` identifiers, the memory model of each kind, null
    /// inapplicable memory fields, and bounded printable text.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let consistent = match self.status {
            ProbeStatus::Ok => self.error_code.is_none(),
            ProbeStatus::NoSupportedAccelerator => {
                self.error_code.is_none() && self.devices.is_empty()
            }
            ProbeStatus::ProbeFailed => self.devices.is_empty(),
        };
        if !consistent || self.devices.len() > MAX_PROBE_DEVICES {
            return Err(ValidationError);
        }
        let mut seen = std::collections::BTreeSet::new();
        for device in &self.devices {
            if !device.is_consistent() || !seen.insert(device.device_id.as_str()) {
                return Err(ValidationError);
            }
        }
        Ok(())
    }
}

impl ProbeDeviceDescriptor {
    fn is_consistent(&self) -> bool {
        let index = self
            .device_id
            .strip_prefix(self.accelerator_kind.as_str())
            .and_then(|rest| rest.strip_prefix(':'));
        let id_valid = index.is_some_and(|index| {
            !index.is_empty() && index.len() <= 3 && index.bytes().all(|b| b.is_ascii_digit())
        });
        let memory = &self.memory;
        let model_valid = match (self.accelerator_kind, self.memory_model) {
            (AcceleratorKind::Cuda, MemoryModel::DiscreteVram) => {
                memory.total_unified_bytes.is_none()
                    && memory.recommended_working_set_bytes.is_none()
                    && memory.current_allocated_bytes.is_none()
            }
            (AcceleratorKind::Mps, MemoryModel::UnifiedMemory) => {
                memory.total_bytes.is_none() && memory.driver_free_bytes.is_none()
            }
            _ => false,
        };
        let identity_valid = self.physical_device_id.as_deref().is_none_or(|identity| {
            self.accelerator_kind == AcceleratorKind::Cuda
                && !identity.is_empty()
                && identity.len() <= MAX_PHYSICAL_DEVICE_ID_BYTES
                && identity.bytes().all(|byte| byte.is_ascii_graphic())
        });
        id_valid
            && model_valid
            && identity_valid
            && text_valid(&self.name)
            && text_valid(&self.driver_or_os_version)
    }
}

fn text_valid(value: &str) -> bool {
    value.len() <= MAX_PROBE_TEXT_BYTES && !value.chars().any(char::is_control)
}

/// Device memory as served on `GET /v1/info`. `effective_free_bytes` is
/// `min(driver_free_bytes, total_bytes - tracked_allocated_bytes)` on
/// discrete VRAM when both inputs are known, else `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMemoryInventory {
    pub total_bytes: Option<u64>,
    pub driver_free_bytes: Option<u64>,
    pub tracked_allocated_bytes: u64,
    pub effective_free_bytes: Option<u64>,
    pub total_unified_bytes: Option<u64>,
    pub recommended_working_set_bytes: Option<u64>,
    pub current_allocated_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInventoryEntry {
    pub device_id: String,
    pub accelerator_kind: AcceleratorKind,
    pub name: String,
    pub driver_or_os_version: String,
    pub memory_model: MemoryModel,
    pub health: DeviceHealth,
    /// A safe code, never a path or driver message.
    pub unhealthy_reason: Option<String>,
    pub observed_at_ms: TimestampMs,
    pub memory: DeviceMemoryInventory,
}

/// The additive `resources` block of `GET /v1/info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceInventory {
    pub probe_status: ProbeStatus,
    /// A safe code, never raw probe stderr or a path.
    pub probe_error_code: Option<String>,
    pub observed_at_ms: TimestampMs,
    pub provenance: ProbeProvenance,
    pub devices: Vec<DeviceInventoryEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceManagementLimits {
    pub probe_timeout_ms: u64,
    pub reclamation_timeout_ms: u64,
    pub max_active_gpu_attempts_per_device: u32,
}

/// The additive `resource_management` block of `GET /v1/info`, present only
/// when resource-management operations are active on the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceManagementCapability {
    pub contract_version: String,
    pub operations: Vec<String>,
    pub limits: ResourceManagementLimits,
}

/// Native bootstrap receipt for a `resource-management-v1` authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceManagementAuthorizationReceipt {
    pub bootstrap_version: String,
    pub contract_version: String,
    pub installation_id: InstallationId,
    pub client_id: ClientId,
    pub authorization_id: String,
    pub grant_policy: String,
    pub granted_operations: Vec<String>,
    pub replayed: bool,
}

impl ResourceManagementAuthorizationReceipt {
    /// Accepts only the exact `resource-management-v1` grant set.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let valid_id = self.authorization_id.strip_prefix("aut_").is_some_and(|v| {
            v.len() == 32
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !valid_id
            || self.bootstrap_version != "1.0"
            || self.contract_version != RESOURCE_MANAGEMENT_CONTRACT
            || self.grant_policy != RESOURCE_MANAGEMENT_CONTRACT
            || self.granted_operations != [RESOURCE_MANAGEMENT_GRANT]
        {
            return Err(ValidationError);
        }
        Ok(())
    }
}
