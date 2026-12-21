//! Public protocol identities. Equal version strings have independent owners.

pub const API_VERSION: &str = "1.0";
pub const MANIFEST_VERSION: &str = "1.0";

pub const DISCOVERY_CAPABILITY_VERSION: &str = "1.0";
pub const SUBMISSION_CAPABILITY_VERSION: &str = "1.0";

pub const JOB_CONTRACT: &str = "we-0.1";
pub const EXECUTION_FEATURE: &str = "job_execution.we-0.1";
pub const ATTEMPT_OBSERVATION_CONTRACT: &str = "ao-1.0";
pub const ATTEMPT_OBSERVATION_VERSION: &str = "1.0";

pub const RESULT_CONTRACT: &str = "rp-0.1";
pub const PART_SET_MANIFEST_FEATURE: &str = "result_publication.part-set-1.0";
pub const RESULT_FEATURE: &str = "result_publication.rp-0.1";

pub const PREPARATION_CONTRACT_VERSION: &str = "prep-1.0";
pub const ADAPTER_PLATFORM_CONTRACT_VERSION: &str = "ap-1.0";

/// `GET /v1/info` `resource_management.contract_version`.
pub const RESOURCE_MANAGEMENT_CAPABILITY_VERSION: &str = "rm-0.1";

/// Capability contract version advertised under `EngineInfo.storage_lifecycle`.
pub const STORAGE_LIFECYCLE_CONTRACT: &str = "sl-0.1";
