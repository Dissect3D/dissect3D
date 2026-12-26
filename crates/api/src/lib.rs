//! Versioned shared records and strict JSON decoding for local engine clients.
//!
//! This crate contains transport-neutral contracts only. It does not own
//! service state or translate private platform/SQLite failures into wire data.
#![forbid(unsafe_code)]

pub mod capabilities;
pub use capabilities::{
    API_VERSION, DISCOVERY_CAPABILITY_VERSION, MANIFEST_VERSION, RESULT_CONTRACT,
    SUBMISSION_CAPABILITY_VERSION,
};

#[cfg(feature = "client")]
mod client;
mod decode;
mod discovery;
mod error;
mod execution;
pub use execution::observation::*;
pub use execution::*;
mod operations;
pub use operations::{
    MODELS_UNLOAD_KIND, MaintenanceOperationReceipt, MaintenanceOperationSnapshot,
    MaintenanceOperationTarget, ModelsUnloadOptions, ModelsUnloadRequest,
};
mod owner_recovery;
pub use owner_recovery::JobRecoveryRequest;
mod preparation;
pub use preparation::*;
mod redacted;
pub use redacted::{RedactedString, SerdeRedactedString};
mod resources;
pub use resources::{
    AcceleratorKind, DeviceHealth, DeviceInventoryEntry, DeviceMemoryInventory, MemoryModel,
    ProbeDeviceDescriptor, ProbeMemoryObservation, ProbeProvenance, ProbeReport, ProbeStatus,
    ProbeVersion, RESOURCE_MANAGEMENT_CAPABILITY_VERSION, RESOURCE_MANAGEMENT_CONTRACT,
    RESOURCE_MANAGEMENT_GRANT, ResourceInventory, ResourceManagementAuthorizationReceipt,
    ResourceManagementCapability, ResourceManagementLimits, ResourceProbeStatus,
};
mod results;
pub use results::*;
mod storage_lifecycle;
pub use storage_lifecycle::{
    INPUTS_DELETE_GRANT, RESULTS_DELETE_GRANT, RESULTS_DELETE_KIND, STORAGE_DELETE_SCOPE,
    STORAGE_INPUTS_DELETE_KIND, STORAGE_LIFECYCLE_CONTRACT, STORAGE_RETENTION_UPDATE_KIND,
    StorageDeleteOperationReceipt, StorageDeleteOperationRequest, StorageDeleteOperationSnapshot,
    StorageDeleteOptions, StorageDeleteTarget, StorageLifecycleCapability,
};
mod submission;
mod types;

#[cfg(feature = "client")]
pub use client::{
    ArtifactStream, Client, ClientError, ClientLimits, ConnectionMaterial,
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS, SubmissionClientError,
    VerifiedAnyManifest, VerifiedManifest,
};
pub use decode::{DecodeError, decode_json};
mod declaration_json;
pub use declaration_json::{DeclarationNumber, DeclarationValue};
pub use discovery::{
    DiscoveryCapability, DiscoveryObservation, EligibilityObservation, EvidenceObservation,
    ExecutionAuthorizationObservation, InstallationObservation, InventoryDetail, InventoryPage,
    LoadedObservation, ModelDetail, ModelListQuery, ModelLookup, ModelSummary, ObservationReason,
    ObservationScope, PageQuery, ReadinessObservation, RuntimeDetail, RuntimeLookup,
    RuntimeSummary, SchemaAttachment, TaskBindingDetail, TaskDetail, TaskKey, TaskListQuery,
    TaskLookup, TaskSummary,
};
pub use error::{ApiError, ApiErrorBody, ErrorCode};
pub use submission::{
    AcceptanceReceipt, AdapterSnapshot, AssetSnapshot, CodeSnapshot, ContentDigest, DecimalToken,
    InputId, InputIdentity, InputReceipt, InputRef, JobId, JobPage, JobRequest, JobSnapshot,
    JobState, JobSummary, JobsQuery, PatchSnapshot, PreparedReadiness, ResolvedJob, SchemaSnapshot,
    SelectionSnapshot, StorageStatus, SubmissionDecodeError, SubmissionId, SubmissionValue,
    SubmittedTask, ValidationEvidence, decode_job_request, decode_submission_json,
    encode_job_request,
};
pub use types::SubmissionCapability;
pub use types::{
    ADAPTER_PLATFORM_CONTRACT_VERSION, AdapterPlatformCapability, SUPPORTED_TASK_SHAPES,
};
pub use types::{
    AuthRevokeRequest, AuthStatus, BootstrapAddress, ClientId, CorrelationId, DiscoveryRecord,
    EngineInfo, EnginePhase, EnrollmentId, EnrollmentReceipt, IdempotencyKey, InstallationId,
    InstanceId, MAX_DISCOVERY_BYTES, MAX_TRUST_ANCHOR_DER_BYTES, OperationId, OperationReceipt,
    OperationSnapshot, OperationState, OperationTarget, PlatformInfo, ProcessReference,
    RevocationReceipt, SecretToken, ShutdownOptions, ShutdownRequest, TimestampMs, TokenDigest,
    UpdateCheckState, UpdateStatus, ValidationError,
};
