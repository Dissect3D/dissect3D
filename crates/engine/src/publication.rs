//! Independent bounded validation of immutable captured candidate content.
//! `capture` is the only producer of its inputs and `storage` durably prepares
//! validated content privately before the Store can commit it.
use crate::store::execution::DispatchRecord;
use crate::submission::obj::{MAX_BYTES, ObjError, parse_obj_until};
use dissect3d_api::*;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const VALIDATION_BUDGET: Duration = Duration::from_millis(5_000);
/// The output validator this engine runs for controlled mesh-copy. The
/// manifest records it, and a resolution naming another validator is refused.
pub(crate) const OUTPUT_VALIDATOR_ID: &str = TEST_OUTPUT_VALIDATOR_ID;
pub(crate) const OUTPUT_VALIDATOR_REVISION: &str = TEST_OUTPUT_VALIDATOR_REVISION;
const OUTPUT_POLICY: &str = TEST_OUTPUT_POLICY;
use dissect3d_api::MANIFEST_VERSION;
static OUTPUT_SLOT: AtomicBool = AtomicBool::new(false);
struct ValidationSlot;
impl ValidationSlot {
    fn acquire() -> Result<Self, PublicationError> {
        OUTPUT_SLOT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| PublicationError::Busy)?;
        Ok(Self)
    }
}
impl Drop for ValidationSlot {
    fn drop(&mut self) {
        OUTPUT_SLOT.store(false, Ordering::Release);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationError {
    Busy,
    Deadline,
    InvalidCandidate,
    InvalidGeometry,
    InputIntegrity,
    CopyFidelity,
    InvalidManifest,
    Limit,
    /// A native read/write/listing/barrier failure, or metadata that could
    /// not be read or written: not evidence about the candidate.
    Storage,
    /// A finite publication storage limit, by its stable limit name.
    Capacity(&'static str),
    /// The attempt is not the job's running attempt, or the identity is no
    /// longer preparable (cancel or another end committed first).
    Stale,
}

// Constructors stay in this module and its `capture` child: neither a worker
// nor another caller can supply a captured or validated witness.
pub(crate) struct CandidateFileRef {
    filename: String,
    bytes: Arc<[u8]>,
}
pub(crate) struct ClosedCandidate {
    job_id: JobId,
    attempt_id: String,
    session_id: String,
    files: Vec<CandidateFileRef>,
}
pub(crate) struct VerifiedInputSet {
    identities: Vec<InputIdentity>,
    bytes: Arc<[u8]>,
}
pub(crate) struct ValidatedCandidate {
    job_id: JobId,
    attempt_id: String,
    filename: String,
    bytes: Arc<[u8]>,
    resolved: ResolvedJob,
    input: InputIdentity,
}

/// One bounded artifact and its typed manifest builder. Streaming results
/// retain their own file handles through preparation.
pub(crate) trait BufferedOutput {
    fn schema(&self) -> &'static str;
    fn artifact(&self) -> (&JobId, &str, &str, &Arc<[u8]>);
    fn build(
        &self,
        result: &str,
        publication: &str,
        artifact: &str,
        timestamp: u64,
    ) -> Result<ManifestBytes, PublicationError>;
}

impl BufferedOutput for ValidatedCandidate {
    fn schema(&self) -> &'static str {
        RESULT_CONTRACT
    }
    fn artifact(&self) -> (&JobId, &str, &str, &Arc<[u8]>) {
        (&self.job_id, &self.attempt_id, &self.filename, &self.bytes)
    }
    fn build(
        &self,
        result: &str,
        publication: &str,
        artifact: &str,
        timestamp: u64,
    ) -> Result<ManifestBytes, PublicationError> {
        self.manifest(result, publication, artifact, timestamp)
    }
}

#[cfg(feature = "test-support")]
pub(crate) mod surface_probe;

pub(crate) enum ValidatedPublication {
    Buffered(Box<dyn BufferedOutput>),
    PartSet10(Box<part_set::ValidatedPartSet>),
}
/// The canonical manifest, serialized once. Later reads serve these exact
/// bytes; nothing re-serializes a stored manifest.
pub(crate) struct ManifestBytes {
    pub(crate) version: &'static str,
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: [u8; 32],
}
fn budget(deadline: Instant) -> Result<(), PublicationError> {
    if Instant::now() >= deadline {
        Err(PublicationError::Deadline)
    } else {
        Ok(())
    }
}
fn digest(bytes: &[u8], deadline: Instant) -> Result<[u8; 32], PublicationError> {
    let mut hash = Sha256::new();
    for turn in bytes.chunks(65_536) {
        budget(deadline)?;
        hash.update(turn);
    }
    budget(deadline)?;
    Ok(hash.finalize().into())
}

fn stream_digest(
    mut reader: impl Read,
    length: u64,
    deadline: Option<Instant>,
) -> Result<[u8; 32], PublicationError> {
    let mut hash = Sha256::new();
    let mut remaining = length;
    let mut buffer = [0u8; 65_536];
    loop {
        if let Some(deadline) = deadline {
            budget(deadline)?;
        }
        let cap = buffer.len().min(remaining.saturating_add(1) as usize);
        let count = reader
            .read(&mut buffer[..cap])
            .map_err(|_| PublicationError::Storage)?;
        if count == 0 {
            if remaining != 0 {
                return Err(PublicationError::InvalidCandidate);
            }
            break;
        }
        remaining = remaining
            .checked_sub(count as u64)
            .ok_or(PublicationError::InvalidCandidate)?;
        hash.update(&buffer[..count]);
    }
    if let Some(deadline) = deadline {
        budget(deadline)?;
    }
    Ok(hash.finalize().into())
}
fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest_hex(bytes: &[u8], deadline: Instant) -> Result<String, PublicationError> {
    digest(bytes, deadline).map(hex)
}

pub(crate) fn validate_candidate(
    dispatch: &DispatchRecord,
    candidate: &ClosedCandidate,
    inputs: &VerifiedInputSet,
) -> Result<ValidatedCandidate, PublicationError> {
    validate_candidate_until(
        dispatch,
        candidate,
        inputs,
        Instant::now() + VALIDATION_BUDGET,
    )
}
fn validate_candidate_until(
    dispatch: &DispatchRecord,
    candidate: &ClosedCandidate,
    inputs: &VerifiedInputSet,
    deadline: Instant,
) -> Result<ValidatedCandidate, PublicationError> {
    let _slot = ValidationSlot::acquire()?;
    budget(deadline)?;
    if dispatch.timing.expired() {
        return Err(PublicationError::Deadline);
    }
    if candidate.job_id != dispatch.job_id
        || candidate.attempt_id != dispatch.attempt_id
        || candidate.session_id != dispatch.session_id
        || candidate.files.len() != 1
        || inputs.identities.len() != 1
    {
        return Err(PublicationError::InvalidCandidate);
    }
    let file = &candidate.files[0];
    let input = &inputs.identities[0];
    validate_result_filename(&file.filename).map_err(|_| PublicationError::InvalidCandidate)?;
    if file.bytes.is_empty()
        || file.bytes.len() > MAX_BYTES
        || inputs.bytes.is_empty()
        || inputs.bytes.len() > MAX_BYTES
        || dispatch.resolved_json.len() > MANIFEST_BYTES_MAX
    {
        return Err(PublicationError::Limit);
    }
    let resolved: ResolvedJob =
        decode_submission_json(dispatch.resolved_json.as_bytes(), MANIFEST_BYTES_MAX)
            .map_err(|_| PublicationError::InvalidCandidate)?;
    resolved
        .validate()
        .map_err(|_| PublicationError::InvalidCandidate)?;
    if resolved.selection.task.id != "dissect3d.test.mesh-copy"
        || resolved.selection.task.version != "1.0"
        || resolved.inputs.len() != 1
        || resolved.inputs.get("mesh") != Some(&inputs.identities)
        || !resolved.validation.iter().any(|v| {
            v.validator_id == OUTPUT_VALIDATOR_ID && v.revision == OUTPUT_VALIDATOR_REVISION
        })
        || resolved.validation.iter().any(|v| {
            v.validator_id == OUTPUT_VALIDATOR_ID && v.revision != OUTPUT_VALIDATOR_REVISION
        })
    {
        return Err(PublicationError::InvalidCandidate);
    }
    if input.media_type != "application/octet-stream"
        || input.byte_length != inputs.bytes.len() as u64
        || input.sha256.as_str() != hex(digest(&inputs.bytes, deadline)?)
    {
        return Err(PublicationError::InputIntegrity);
    }
    parse_obj_until(file.bytes.as_ref(), deadline).map_err(|e| {
        if e == ObjError::Deadline {
            PublicationError::Deadline
        } else {
            PublicationError::InvalidGeometry
        }
    })?;
    if file.bytes.as_ref() != inputs.bytes.as_ref()
        || input.sha256.as_str() != hex(digest(&file.bytes, deadline)?)
    {
        return Err(PublicationError::CopyFidelity);
    }
    budget(deadline)?;
    if dispatch.timing.expired() {
        return Err(PublicationError::Deadline);
    }
    Ok(ValidatedCandidate {
        job_id: dispatch.job_id.clone(),
        attempt_id: dispatch.attempt_id.clone(),
        filename: file.filename.clone(),
        bytes: file.bytes.clone(),
        resolved,
        input: input.clone(),
    })
}
impl ValidatedCandidate {
    pub(crate) fn manifest(
        &self,
        result_id: &str,
        publication_id: &str,
        artifact_id: &str,
        published_at_ms: u64,
    ) -> Result<ManifestBytes, PublicationError> {
        let m = ResultManifest {
            manifest_version: MANIFEST_VERSION.into(),
            required_features: vec![RESULT_FEATURE.into()],
            result_id: result_id.into(),
            job_id: self.job_id.clone(),
            attempt_id: self.attempt_id.clone(),
            publication_id: publication_id.into(),
            published_at_ms,
            files: vec![ResultFile {
                artifact_id: artifact_id.into(),
                filename: self.filename.clone(),
                role: "mesh".into(),
                format: "obj".into(),
                media_type: "application/octet-stream".into(),
                byte_length: self.bytes.len() as u64,
                sha256: self.input.sha256.clone(),
                mandatory: true,
                availability: "available".into(),
                fidelity: "byte_preserving_copy".into(),
            }],
            components: vec![ResultComponent {
                component_id: "mesh".into(),
                artifact_ids: vec![artifact_id.into()],
                parent_id: None,
                status: "valid".into(),
                local_transform: copy_identity_transform(),
            }],
            assembly: ResultAssembly {
                matrix_storage: "column_major".into(),
                vectors: "column".into(),
                composition: "parent_world_times_local".into(),
            },
            coordinates: ResultCoordinates {
                axes: "unknown".into(),
                handedness: "unknown".into(),
                units: "unknown".into(),
                scale_assumption: "unknown".into(),
            },
            materials: ResultMaterials {status: "none".into(), artifact_ids: vec![]},
            provenance: ResultProvenance {
                resolved: self.resolved.clone(),
                input_identities: vec![self.input.clone()],
                effective_seed: None,
                transformations: vec![],
                reproducibility_limits: vec!["Controlled byte-preserving copy only; no inference or determinism guarantee for future adapters.".into()],
            },
            validation: ResultValidation {
                validator_id: OUTPUT_VALIDATOR_ID.into(),
                validator_revision: OUTPUT_VALIDATOR_REVISION.into(),
                policy: OUTPUT_POLICY.into(),
                geometry_valid: true,
                copy_fidelity: true,
                partial: false,
                missing_components: vec![],
                findings: vec![],
            },
        };
        m.validate()
            .map_err(|_| PublicationError::InvalidManifest)?;
        let bytes = serde_json::to_vec(&m).map_err(|_| PublicationError::InvalidManifest)?;
        if bytes.len() > MANIFEST_BYTES_MAX {
            return Err(PublicationError::Limit);
        }
        let sha256 = Sha256::digest(&bytes).into();
        Ok(ManifestBytes {
            version: MANIFEST_VERSION,
            bytes,
            sha256,
        })
    }
}
pub(crate) mod capture;
mod part_set;
pub(crate) mod policy;
pub(crate) mod service;
pub(crate) mod storage;
pub(crate) mod validator;

/// The `result_publication` capability advertised by `/v1/info`.
pub(crate) fn capability() -> dissect3d_api::ResultPublicationCapability {
    use crate::domain::publication_policy::{
        ARTIFACT_BYTES_PER_ATTEMPT_MAX, ARTIFACT_FILES_PER_ATTEMPT_MAX, PRIVATE_BYTES_MAX,
        PUBLISHED_BYTES_MAX, RESULT_RECORDS_MAX, STORAGE_FREE_RESERVE_BYTES,
    };
    let limits = [
        ("manifest_bytes_max", MANIFEST_BYTES_MAX as u64),
        (
            "artifact_bytes_per_attempt_max",
            ARTIFACT_BYTES_PER_ATTEMPT_MAX,
        ),
        (
            "artifact_files_per_attempt_max",
            ARTIFACT_FILES_PER_ATTEMPT_MAX as u64,
        ),
        ("result_private_bytes_max", PRIVATE_BYTES_MAX),
        ("result_published_bytes_max", PUBLISHED_BYTES_MAX),
        ("result_records_max", RESULT_RECORDS_MAX),
        ("storage_free_reserve_bytes", STORAGE_FREE_RESERVE_BYTES),
        ("result_page_default", 20),
        ("result_page_max", 100),
        ("artifact_stream_chunk_bytes", 65_536),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    dissect3d_api::ResultPublicationCapability {
        contract_version: dissect3d_api::RESULT_CONTRACT.to_owned(),
        operations: [
            "results.list",
            "results.show",
            "artifacts.read",
            "storage.show",
        ]
        .map(str::to_owned)
        .to_vec(),
        limits,
        required_features: vec![RESULT_FEATURE.to_owned()],
    }
}

#[cfg(test)]
#[path = "publication_tests.rs"]
mod tests;

#[cfg(all(test, feature = "test-support"))]
pub(crate) fn lock_validation_tests() -> std::sync::MutexGuard<'static, ()> {
    tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}
