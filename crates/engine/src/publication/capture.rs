//! Engine-controlled capture of a closed candidate.
//!
//! The only producers of `ClosedCandidate` and `VerifiedInputSet`. Capture
//! needs the supervisor's `CleanupEvidence` for this attempt's session, so it
//! cannot run while any member of the worker tree may still write. Worker
//! reports are claims: names are checked as portable single components and
//! must match the retained staging folder's listing exactly; lengths and
//! digests are recomputed from the bytes read through verified handles and
//! must equal the report. Nothing here reopens a checked path, reads a worker
//! path, or mutates the captured input snapshot.
use super::{
    CandidateFileRef, ClosedCandidate, PublicationError, VerifiedInputSet, budget, digest_hex, hex,
    stream_digest,
};
use crate::domain::input_policy::PART_SET_ATTEMPT_INPUTS_MAX;
use crate::domain::publication_policy::{ARTIFACT_BYTES_PER_ATTEMPT_MAX, PublicationLimitsMode};
use crate::store::cleanup::CleanupEvidence;
use crate::store::execution::DispatchRecord;
use crate::worker_protocol::CandidateReport;
use dissect3d_api::{InputIdentity, validate_result_filename};
use dissect3d_platform::{AttemptRoot, PlatformError, PrivateInputReader, RelativePath};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
};

/// A captured role and the fresh immutable reader reserved for publication.
pub(crate) struct VerifiedAttemptInput {
    pub(crate) role: String,
    pub(crate) identity: InputIdentity,
    pub(crate) reader: PrivateInputReader,
}

/// Bound on the worker's output description, which is captured to close the
/// folder but never trusted for mesh-copy semantics.
pub(super) const DESCRIPTION_BYTES_MAX: u64 = 65_536;
/// Capture shares validation's per-candidate time bound.
const CAPTURE_BUDGET: Duration = Duration::from_millis(5_000);

fn refused(error: PlatformError) -> PublicationError {
    match error {
        PlatformError::Io | PlatformError::Busy | PlatformError::UnsupportedRoot => {
            PublicationError::Storage
        }
        _ => PublicationError::InvalidCandidate,
    }
}

fn portable(name: &str) -> Result<RelativePath, PublicationError> {
    validate_result_filename(name).map_err(|_| PublicationError::InvalidCandidate)?;
    RelativePath::parse(name).map_err(|_| PublicationError::InvalidCandidate)
}

/// Capture the candidate `report` names from `staging`, after `cleanup`
/// confirmed the attempt's whole worker tree terminated.
pub(super) fn capture_candidate(
    dispatch: &DispatchRecord,
    report: &CandidateReport,
    cleanup: &CleanupEvidence,
    staging: &AttemptRoot,
) -> Result<ClosedCandidate, PublicationError> {
    let deadline = Instant::now() + CAPTURE_BUDGET;
    let (closed, files, description) = close_candidate(
        dispatch,
        report,
        cleanup,
        staging,
        PublicationLimitsMode::Rp01,
    )?;
    let mut captured = Vec::with_capacity(files.len());
    for (name, claim) in files.iter().zip(&report.files) {
        budget(deadline)?;
        let artifact = closed
            .capture_candidate(name, ARTIFACT_BYTES_PER_ATTEMPT_MAX)
            .map_err(refused)?;
        let bytes: Arc<[u8]> = Arc::from(artifact.into_bytes());
        if bytes.len() as u64 != claim.byte_length || digest_hex(&bytes, deadline)? != claim.sha256
        {
            return Err(PublicationError::InvalidCandidate);
        }
        captured.push(CandidateFileRef {
            filename: name.as_str().to_owned(),
            bytes,
        });
    }
    closed
        .capture_candidate(&description, DESCRIPTION_BYTES_MAX)
        .map_err(refused)?;
    budget(deadline)?;
    Ok(ClosedCandidate {
        job_id: dispatch.job_id.clone(),
        attempt_id: dispatch.attempt_id.clone(),
        session_id: dispatch.session_id.clone(),
        files: captured,
    })
}

fn close_candidate<'a>(
    dispatch: &DispatchRecord,
    report: &CandidateReport,
    cleanup: &CleanupEvidence,
    staging: &'a AttemptRoot,
    mode: PublicationLimitsMode,
) -> Result<
    (
        dissect3d_platform::ClosedEntries<'a>,
        Vec<RelativePath>,
        RelativePath,
    ),
    PublicationError,
> {
    // The witness must be for this attempt's session, not any finished tree.
    if crate::store::launch_identity::session_nonce(&dispatch.session_id)
        != Some(cleanup.identity().session_nonce)
    {
        return Err(PublicationError::InvalidCandidate);
    }
    let limits = mode.limits();
    if !(1..=limits.artifact_files).contains(&report.files.len()) {
        return Err(PublicationError::InvalidCandidate);
    }
    let size = report.files.iter().try_fold(0u64, |total, file| {
        (1..=limits.file_bytes)
            .contains(&file.byte_length)
            .then(|| total.checked_add(file.byte_length))
            .flatten()
            .filter(|sum| *sum <= limits.artifact_bytes)
    });
    if size.is_none() {
        return Err(PublicationError::InvalidCandidate);
    }
    let files = report
        .files
        .iter()
        .map(|file| portable(&file.relative_name))
        .collect::<Result<Vec<_>, _>>()?;
    let description = portable(&report.description_handle)?;
    let mut expected = files.clone();
    expected.push(description.clone());
    // Duplicates and case aliases among reported names are refused by
    // close_entries; anything else in the folder refuses the candidate too.
    Ok((
        staging.close_entries(&expected).map_err(refused)?,
        files,
        description,
    ))
}

/// A retained, hashed worker file. Publication uses this same handle to
/// parse geometry and copy the artifact into engine-owned durable storage.
pub(super) struct CapturedArtifact {
    pub(super) file: File,
    pub(super) length: u64,
    pub(super) sha256: [u8; 32],
}

pub(super) struct ClosedPartSetCandidate {
    pub(super) description: Vec<u8>,
    pub(super) files: BTreeMap<String, CapturedArtifact>,
}

pub(super) fn capture_part_set_candidate(
    dispatch: &DispatchRecord,
    report: &CandidateReport,
    cleanup: &CleanupEvidence,
    staging: &AttemptRoot,
    deadline: Instant,
) -> Result<ClosedPartSetCandidate, PublicationError> {
    budget(deadline)?;
    let mode = PublicationLimitsMode::PartSet10;
    let (closed, names, description) = close_candidate(dispatch, report, cleanup, staging, mode)?;
    let description = closed
        .capture_candidate(&description, DESCRIPTION_BYTES_MAX)
        .map_err(refused)?
        .into_bytes();
    let mut files = BTreeMap::new();
    for (name, claim) in names.iter().zip(&report.files) {
        budget(deadline)?;
        let (mut file, length) = closed
            .open_candidate(name, mode.limits().file_bytes)
            .map_err(refused)?;
        if length != claim.byte_length {
            return Err(PublicationError::InvalidCandidate);
        }
        let sha256 = stream_digest(&mut file, length, Some(deadline))?;
        if hex(sha256) != claim.sha256 {
            return Err(PublicationError::InvalidCandidate);
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|_| PublicationError::Storage)?;
        files.insert(
            name.as_str().to_owned(),
            CapturedArtifact {
                file,
                length,
                sha256,
            },
        );
    }
    Ok(ClosedPartSetCandidate { description, files })
}

pub(super) struct VerifiedPartSetInputs(Vec<VerifiedAttemptInput>);

impl VerifiedPartSetInputs {
    pub(super) fn entries(&self) -> &[VerifiedAttemptInput] {
        &self.0
    }
}

pub(super) fn verified_part_set_inputs(
    inputs: Vec<VerifiedAttemptInput>,
    deadline: Instant,
) -> Result<VerifiedPartSetInputs, PublicationError> {
    if !(1..=PART_SET_ATTEMPT_INPUTS_MAX).contains(&inputs.len()) {
        return Err(PublicationError::InputIntegrity);
    }
    for input in &inputs {
        verify_attempt_input(&input.reader, &input.identity, Some(deadline))?;
    }
    Ok(VerifiedPartSetInputs(inputs))
}

/// Verify the open snapshot and rewind it before transferring its handle.
pub(crate) fn verify_attempt_input(
    reader: &PrivateInputReader,
    identity: &InputIdentity,
    deadline: Option<Instant>,
) -> Result<(), PublicationError> {
    let length = identity.byte_length;
    if !(1..=crate::domain::input_policy::MAX_INPUT_BYTES).contains(&length) {
        return Err(PublicationError::InputIntegrity);
    }
    let mut file = reader.snapshot_file();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| PublicationError::Storage)?;
    let sha256 = stream_digest(&mut file, length, deadline).map_err(|error| match error {
        PublicationError::InvalidCandidate => PublicationError::InputIntegrity,
        other => other,
    })?;
    if hex(sha256) != identity.sha256.as_str() {
        return Err(PublicationError::InputIntegrity);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| PublicationError::Storage)?;
    Ok(())
}

/// Read one captured input snapshot through `reader`, which the caller must
/// open freshly with `OwnedRoot::open_immutable_input` (a reader handed to a
/// worker shares its file offset on Unix). Length and digest must equal the
/// stored identity.
pub(super) fn verified_input(
    identity: InputIdentity,
    reader: PrivateInputReader,
) -> Result<VerifiedInputSet, PublicationError> {
    let deadline = Instant::now() + CAPTURE_BUDGET;
    let mut bytes = Vec::new();
    reader
        .take(ARTIFACT_BYTES_PER_ATTEMPT_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PublicationError::Storage)?;
    if bytes.len() as u64 > ARTIFACT_BYTES_PER_ATTEMPT_MAX
        || bytes.len() as u64 != identity.byte_length
        || digest_hex(&bytes, deadline)? != identity.sha256.as_str()
    {
        return Err(PublicationError::InputIntegrity);
    }
    Ok(VerifiedInputSet {
        identities: vec![identity],
        bytes: Arc::from(bytes),
    })
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;
