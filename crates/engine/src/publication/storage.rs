//! Durable private preparation, reclamation and reconciliation of result files.
//!
//! Order for one validated candidate: allocate result, publication and
//! artifact identities; build the canonical manifest; record identities, exact
//! file rows and the charge in one Store transaction; then write each file
//! through the platform's durable protocol and re-read it through a fresh
//! no-follow handle to recompute its length and digest. Only after every file
//! passes does the Store mark the allocation `prepared` and a sealed
//! `PreparedPublication` exist. Prepared files sit under engine-generated
//! names in `results/objects`, never in a worker's staging folder, and stay
//! private until the Store commits a `results` row.
//!
//! A failure after the reservation leaves the charge and any written name in
//! place and, once this call's native work has returned, records the
//! allocation `failed`. Reclamation removes content only once the Store
//! records the job as terminal without a result and no preparer can still be
//! writing (`prepared`/`failed`, or `preparing` from an earlier session), so
//! a timeout or a lost caller cannot free space or delete content. Durable
//! deletion always precedes charge release.
//!
//! Where the root fails its durable mutation check (an unsupported filesystem
//! or sync root, or a root renamed/replaced since open) every operation
//! refuses before charging or writing anything. Windows shares the namespace
//! durability barriers used for input capture. Physical power-loss durability
//! remains unverified on every target.
use super::{
    ManifestBytes, PublicationError, ValidatedCandidate, ValidatedPublication, budget, digest,
    part_set::ValidatedPartSet, stream_digest,
};
use crate::CoreError;
use crate::domain::publication_policy::{
    ARTIFACT_BYTES_PER_ATTEMPT_MAX, MANIFEST_BYTES_PER_ATTEMPT_MAX, PublicationLimitsMode,
};
use crate::store::results::{
    FileRole, PublicationReservation, ReclaimBatch, ReclaimKey, ReservedFile, generated_name,
};
use crate::store::results_commit::CommittedFile;
use crate::store::results_reads::{RawResultRow, StoredResultFile};
use dissect3d_api::{JobId, ParsedResultManifest, PartSetManifest};
use dissect3d_platform::{DurableArtifact, OwnedInputScan, OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const STAGING_DIR: &str = "results/staging";
const OBJECTS_DIR: &str = "results/objects";
const QUARANTINE_DIR: &str = "results/quarantine";
/// The reserved local name of the canonical manifest.
const MANIFEST_FILENAME: &str = "manifest.json";
pub(crate) const ARTIFACT_STREAM_CHUNK_BYTES: usize = 65_536;

/// The Store operations publication storage relies on. `Store` is the
/// production ledger; tests drive the same SQL through a seeded connection.
pub(crate) trait ResultLedger {
    fn reserve(&self, request: PublicationReservation) -> Result<(), CoreError>;
    fn mark_prepared(&self, result_id: &str) -> Result<(), CoreError>;
    fn abandon(&self, result_id: &str) -> Result<(), CoreError>;
    fn claim_reclaim(&self) -> Result<ReclaimBatch, CoreError>;
    fn claim_reclaim_after(&self, after: Option<ReclaimKey>) -> Result<ReclaimBatch, CoreError> {
        if after.is_some() {
            return Err(CoreError::Conflict);
        }
        self.claim_reclaim()
    }
    fn confirm_reclaimed(&self, objects: Vec<String>) -> Result<u64, CoreError>;
    fn known_objects(&self, names: Vec<String>) -> Result<Vec<String>, CoreError>;
}

/// Shared ledgers (an `Arc<Store>` moved onto a blocking thread).
impl<L: ResultLedger + ?Sized> ResultLedger for Arc<L> {
    fn reserve(&self, request: PublicationReservation) -> Result<(), CoreError> {
        (**self).reserve(request)
    }
    fn mark_prepared(&self, result_id: &str) -> Result<(), CoreError> {
        (**self).mark_prepared(result_id)
    }
    fn abandon(&self, result_id: &str) -> Result<(), CoreError> {
        (**self).abandon(result_id)
    }
    fn claim_reclaim(&self) -> Result<ReclaimBatch, CoreError> {
        (**self).claim_reclaim()
    }
    fn claim_reclaim_after(&self, after: Option<ReclaimKey>) -> Result<ReclaimBatch, CoreError> {
        (**self).claim_reclaim_after(after)
    }
    fn confirm_reclaimed(&self, objects: Vec<String>) -> Result<u64, CoreError> {
        (**self).confirm_reclaimed(objects)
    }
    fn known_objects(&self, names: Vec<String>) -> Result<Vec<String>, CoreError> {
        (**self).known_objects(names)
    }
}

impl ResultLedger for crate::Store {
    fn reserve(&self, request: PublicationReservation) -> Result<(), CoreError> {
        self.reserve_publication(request)
    }
    fn mark_prepared(&self, result_id: &str) -> Result<(), CoreError> {
        self.mark_publication_prepared(result_id.to_owned())
    }
    fn abandon(&self, result_id: &str) -> Result<(), CoreError> {
        self.abandon_publication(result_id.to_owned())
    }
    fn claim_reclaim(&self) -> Result<ReclaimBatch, CoreError> {
        self.claim_publication_reclaim()
    }
    fn claim_reclaim_after(&self, after: Option<ReclaimKey>) -> Result<ReclaimBatch, CoreError> {
        self.claim_publication_reclaim_after(after)
    }
    fn confirm_reclaimed(&self, objects: Vec<String>) -> Result<u64, CoreError> {
        self.confirm_publication_reclaimed(objects)
    }
    fn known_objects(&self, names: Vec<String>) -> Result<Vec<String>, CoreError> {
        self.known_result_objects(names)
    }
}

fn from_store(error: CoreError) -> PublicationError {
    match error {
        CoreError::CapacityExceeded(limit) => PublicationError::Capacity(limit),
        CoreError::Conflict => PublicationError::Stale,
        CoreError::Busy => PublicationError::Busy,
        _ => PublicationError::Storage,
    }
}

fn storage(_: PlatformError) -> PublicationError {
    PublicationError::Storage
}

fn under(directory: &str, name: &str) -> Result<RelativePath, PublicationError> {
    RelativePath::parse(format!("{directory}/{name}")).map_err(storage)
}

/// One durably prepared private file, bound to its recorded identity.
pub(crate) struct PreparedFile {
    object_name: String,
    role: FileRole,
    filename: String,
    media_type: String,
    byte_length: u64,
    sha256: [u8; 32],
    durable: DurableArtifact,
}

impl PreparedFile {
    pub(crate) fn object_name(&self) -> &str {
        &self.object_name
    }
    pub(crate) fn role(&self) -> FileRole {
        self.role
    }
    pub(crate) fn filename(&self) -> &str {
        &self.filename
    }
    pub(crate) fn media_type(&self) -> &str {
        &self.media_type
    }
    pub(crate) fn byte_length(&self) -> u64 {
        self.byte_length
    }
    pub(crate) fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
    pub(crate) fn durable(&self) -> &DurableArtifact {
        &self.durable
    }
}

/// Every file of one publication is durable and the Store records the
/// allocation `prepared`. Only this module constructs the value after
/// verifying the prepared file bytes. The publication service uses it with the
/// supervisor's cleanup witness to authorize the Store commit.
pub(crate) struct PreparedPublication {
    result_id: String,
    publication_id: String,
    job_id: JobId,
    attempt_id: String,
    published_at_ms: u64,
    manifest_version: &'static str,
    files: Vec<PreparedFile>,
}

impl PreparedPublication {
    pub(crate) fn result_id(&self) -> &str {
        &self.result_id
    }
    pub(crate) fn publication_id(&self) -> &str {
        &self.publication_id
    }
    pub(crate) fn job_id(&self) -> &JobId {
        &self.job_id
    }
    pub(crate) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
    /// The time recorded inside the manifest bytes.
    pub(crate) fn published_at_ms(&self) -> u64 {
        self.published_at_ms
    }
    pub(crate) fn manifest_version(&self) -> &'static str {
        self.manifest_version
    }
    pub(crate) fn files(&self) -> &[PreparedFile] {
        &self.files
    }

    /// The authoritative commit request for these durable witnesses, bound
    /// to the attempt that produced them and its native cleanup witness.
    /// This is the only production constructor of a `PublicationCommit`.
    pub(crate) fn into_commit(
        self,
        dispatch: &crate::store::execution::DispatchRecord,
        cleanup: crate::store::cleanup::CleanupEvidence,
    ) -> Result<crate::store::results_commit::PublicationCommit, PublicationError> {
        if dispatch.job_id != self.job_id || dispatch.attempt_id != self.attempt_id {
            return Err(PublicationError::Stale);
        }
        Ok(crate::store::results_commit::PublicationCommit {
            attempt: crate::store::cleanup::AttemptRef::from(dispatch),
            cleanup,
            result_id: self.result_id,
            publication_id: self.publication_id,
            manifest_version: self.manifest_version.to_owned(),
            published_at_ms: self.published_at_ms,
            files: self
                .files
                .into_iter()
                .map(|file| crate::store::results_commit::CommittedFile {
                    object_name: file.object_name,
                    role: file.role,
                    byte_length: file.byte_length,
                    sha256: file.sha256,
                })
                .collect(),
        })
    }
}

fn new_id(prefix: &str) -> Result<String, PublicationError> {
    crate::store::random_id(prefix).map_err(|_| PublicationError::Storage)
}

/// Points inside preparation where tests inject native faults.
/// Production passes a hook that does nothing.
pub(super) enum PrepareStep<'a> {
    /// Before one file's durable write.
    Write(FileRole),
    /// After one file's durable write, holding the bytes read back from it.
    ReadBack(FileRole, &'a mut Vec<u8>),
}

type PrepareHook<'h> = dyn FnMut(PrepareStep<'_>) -> Result<(), PlatformError> + 'h;

/// Durably prepare one validated candidate and its canonical manifest.
pub(super) fn prepare_publication(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    candidate: &ValidatedCandidate,
    deadline: Instant,
) -> Result<PreparedPublication, PublicationError> {
    prepare_publication_with(ledger, root, candidate, deadline, &mut |_| Ok(()))
}

/// Prepare on a blocking thread. The caller may stop waiting (it is aborted,
/// or its deadline passes) without cancelling anything: the blocking task
/// owns the ledger, root and candidate, and its allocation stays `preparing`
/// (never reclaimed while this session is active) until the native work
/// returns and records `prepared` or `failed` itself. Giving up therefore
/// frees no space and makes no content unreferenced (reference: the input
/// upload budget's ownership of non-cancellable native work).
pub(super) async fn prepare_publication_blocking<L>(
    ledger: L,
    root: Arc<OwnedRoot>,
    candidate: ValidatedCandidate,
    deadline: Instant,
) -> Result<PreparedPublication, PublicationError>
where
    L: ResultLedger + Send + 'static,
{
    prepare_blocking_with(ledger, root, candidate, deadline, |_| Ok(())).await
}

async fn prepare_blocking_with<L, H>(
    ledger: L,
    root: Arc<OwnedRoot>,
    candidate: ValidatedCandidate,
    deadline: Instant,
    mut hook: H,
) -> Result<PreparedPublication, PublicationError>
where
    L: ResultLedger + Send + 'static,
    H: FnMut(PrepareStep<'_>) -> Result<(), PlatformError> + Send + 'static,
{
    budget(deadline)?;
    let task = tokio::task::spawn_blocking(move || {
        prepare_publication_with(&ledger, &root, &candidate, deadline, &mut hook)
    });
    let prepared = tokio::time::timeout_at(deadline.into(), task)
        .await
        .map_err(|_| PublicationError::Deadline)?
        .map_err(|_| PublicationError::Storage)??;
    // Tokio may poll a finished task before its timer. A completion seen
    // after expiry is not a usable witness; its files stay prepared and
    // charged until reclamation.
    budget(deadline)?;
    Ok(prepared)
}

fn prepare_publication_with(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    candidate: &dyn super::BufferedOutput,
    deadline: Instant,
    hook: &mut PrepareHook<'_>,
) -> Result<PreparedPublication, PublicationError> {
    budget(deadline)?;
    root.check_durable_mutation_support().map_err(storage)?;
    // Identities exist before any file; the worker chooses none of them.
    let result_id = new_id("res_")?;
    let publication_id = new_id("pub_")?;
    let artifact_id = new_id("art_")?;
    let published_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PublicationError::Storage)?
        .as_millis() as u64;
    let ManifestBytes {
        version,
        bytes: manifest,
        sha256: manifest_sha256,
    } = candidate.build(&result_id, &publication_id, &artifact_id, published_at_ms)?;
    let (job_id, attempt_id, filename, bytes) = candidate.artifact();
    let artifact = bytes.clone();
    let files = [
        (
            ReservedFile {
                object_name: artifact_id,
                role: FileRole::Artifact,
                filename: filename.to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: artifact.len() as u64,
                sha256: digest(&artifact, deadline)?,
            },
            artifact,
        ),
        (
            ReservedFile {
                object_name: publication_id.clone(),
                role: FileRole::Manifest,
                filename: MANIFEST_FILENAME.to_owned(),
                media_type: "application/json".to_owned(),
                byte_length: manifest.len() as u64,
                sha256: manifest_sha256,
            },
            Arc::from(manifest),
        ),
    ];
    let reservation = PublicationReservation {
        result_id,
        publication_id,
        job_id: job_id.as_str().to_owned(),
        attempt_id: attempt_id.to_owned(),
        limits_mode: PublicationLimitsMode::Rp01,
        files: files.iter().map(|(file, _)| file.clone()).collect(),
        available_space_bytes: root.available_space_bytes().map_err(storage)?,
    };
    prepare_reserved(
        ledger,
        reservation,
        version,
        published_at_ms,
        deadline,
        |index, file| prepare_file(root, file, &files[index].1, deadline, hook),
    )
}

pub(super) fn prepare_validated_publication(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    candidate: &ValidatedPublication,
    deadline: Instant,
) -> Result<PreparedPublication, PublicationError> {
    match candidate {
        ValidatedPublication::Buffered(candidate) => {
            prepare_publication_with(ledger, root, candidate.as_ref(), deadline, &mut |_| Ok(()))
        }
        ValidatedPublication::PartSet10(candidate) => {
            prepare_part_set(ledger, root, candidate, deadline)
        }
    }
}

fn prepare_part_set(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    candidate: &ValidatedPartSet,
    deadline: Instant,
) -> Result<PreparedPublication, PublicationError> {
    budget(deadline)?;
    root.check_durable_mutation_support().map_err(storage)?;
    let result_id = new_id("res_")?;
    let publication_id = new_id("pub_")?;
    let ids = candidate
        .artifacts
        .iter()
        .map(|_| new_id("art_"))
        .collect::<Result<Vec<_>, _>>()?;
    let published_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PublicationError::Storage)?
        .as_millis() as u64;
    let ManifestBytes {
        version,
        bytes: manifest,
        sha256,
    } = candidate.build_manifest(&result_id, &publication_id, &ids, published_at_ms)?;
    let mut files = candidate
        .manifest
        .files
        .iter()
        .zip(&candidate.artifacts)
        .zip(ids)
        .map(|((file, artifact), object_name)| ReservedFile {
            object_name,
            role: FileRole::Artifact,
            filename: file.filename.clone(),
            media_type: file.media_type.clone(),
            byte_length: artifact.length,
            sha256: artifact.sha256,
        })
        .collect::<Vec<_>>();
    files.push(ReservedFile {
        object_name: publication_id.clone(),
        role: FileRole::Manifest,
        filename: MANIFEST_FILENAME.to_owned(),
        media_type: "application/json".to_owned(),
        byte_length: manifest.len() as u64,
        sha256,
    });
    let reservation = PublicationReservation {
        result_id,
        publication_id,
        job_id: candidate.manifest.job_id.as_str().to_owned(),
        attempt_id: candidate.manifest.attempt_id.clone(),
        limits_mode: PublicationLimitsMode::PartSet10,
        files,
        available_space_bytes: root.available_space_bytes().map_err(storage)?,
    };
    prepare_reserved(
        ledger,
        reservation,
        version,
        published_at_ms,
        deadline,
        |index, file| {
            if let Some(artifact) = candidate.artifacts.get(index) {
                let mut source = &artifact.file;
                source
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| PublicationError::Storage)?;
                prepare_streaming_file(root, file, source, deadline)
            } else {
                prepare_streaming_file(root, file, manifest.as_slice(), deadline)
            }
        },
    )
}

fn prepare_reserved(
    ledger: &impl ResultLedger,
    reservation: PublicationReservation,
    version: &'static str,
    published_at_ms: u64,
    deadline: Instant,
    mut create: impl FnMut(usize, &ReservedFile) -> Result<DurableArtifact, PublicationError>,
) -> Result<PreparedPublication, PublicationError> {
    let job_id = JobId::parse(&reservation.job_id).map_err(|_| PublicationError::Storage)?;
    budget(deadline)?;
    ledger.reserve(reservation.clone()).map_err(from_store)?;
    let written = (|| {
        let mut prepared = Vec::with_capacity(reservation.files.len());
        for (index, file) in reservation.files.into_iter().enumerate() {
            budget(deadline)?;
            let durable = create(index, &file)?;
            prepared.push(PreparedFile {
                object_name: file.object_name,
                role: file.role,
                filename: file.filename,
                media_type: file.media_type,
                byte_length: file.byte_length,
                sha256: file.sha256,
                durable,
            });
        }
        budget(deadline)?;
        ledger
            .mark_prepared(&reservation.result_id)
            .map_err(from_store)?;
        Ok(prepared)
    })();
    let files = match written {
        Ok(files) => files,
        Err(error) => {
            // Native writes are over before handing anything to reclamation.
            let _ = ledger.abandon(&reservation.result_id);
            return Err(error);
        }
    };
    Ok(PreparedPublication {
        result_id: reservation.result_id,
        publication_id: reservation.publication_id,
        attempt_id: reservation.attempt_id,
        job_id,
        published_at_ms,
        manifest_version: version,
        files,
    })
}

fn prepare_streaming_file(
    root: &OwnedRoot,
    file: &ReservedFile,
    mut source: impl Read,
    deadline: Instant,
) -> Result<DurableArtifact, PublicationError> {
    struct Within<'a, R>(&'a mut R, Instant);
    impl<R: Read> Read for Within<'_, R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if Instant::now() >= self.1 {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            self.0.read(buffer)
        }
    }
    let object = under(OBJECTS_DIR, &file.object_name)?;
    let prepared = root.prepare_artifact_streaming(
        &under(STAGING_DIR, &file.object_name)?,
        &object,
        Within(&mut source, deadline),
        file.byte_length,
    );
    budget(deadline)?;
    let durable = prepared.map_err(storage)?;
    let stored = root.open_immutable_input(&object).map_err(storage)?;
    if durable.length() != file.byte_length
        || stream_digest(stored, file.byte_length, Some(deadline)).map_err(|error| match error {
            PublicationError::Deadline => error,
            _ => PublicationError::Storage,
        })? != file.sha256
    {
        return Err(PublicationError::Storage);
    }
    Ok(durable)
}

fn prepare_file(
    root: &OwnedRoot,
    file: &ReservedFile,
    bytes: &[u8],
    deadline: Instant,
    hook: &mut PrepareHook<'_>,
) -> Result<DurableArtifact, PublicationError> {
    hook(PrepareStep::Write(file.role)).map_err(storage)?;
    let object = under(OBJECTS_DIR, &file.object_name)?;
    let durable = root
        .prepare_artifact(&under(STAGING_DIR, &file.object_name)?, &object, bytes)
        .map_err(storage)?;
    // Recompute length and digest from what is durably stored, through a
    // fresh no-follow private handle, before any witness is offered.
    let mut stored = Vec::with_capacity(bytes.len());
    root.open_immutable_input(&object)
        .map_err(storage)?
        .take(file.byte_length.saturating_add(1))
        .read_to_end(&mut stored)
        .map_err(|_| PublicationError::Storage)?;
    hook(PrepareStep::ReadBack(file.role, &mut stored)).map_err(storage)?;
    if durable.length() != file.byte_length
        || stored.len() as u64 != file.byte_length
        || digest(&stored, deadline)? != file.sha256
    {
        return Err(PublicationError::Storage);
    }
    Ok(durable)
}

/// What one reclamation turn achieved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReclaimReport {
    pub(crate) deleted: usize,
    pub(crate) released_bytes: u64,
    /// There are later files in this sweep.
    pub(crate) more: bool,
}

#[derive(Default)]
pub(crate) struct ReclaimCursor {
    after: Option<ReclaimKey>,
    failed: bool,
}

#[cfg(test)]
pub(crate) fn reclaim_turn(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
) -> Result<ReclaimReport, PublicationError> {
    reclaim_turn_until(ledger, root, &mut ReclaimCursor::default(), || false)
}

/// Visit one bounded batch of reclaimable files and confirm those durably
/// removed. A blocked file keeps its Store reference and cannot hold up later
/// files. The cursor is local to the single maintenance owner, and restart
/// starts a fresh sweep over the durable Store rows.
pub(crate) fn reclaim_turn_until(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    cursor: &mut ReclaimCursor,
    stop: impl Fn() -> bool,
) -> Result<ReclaimReport, PublicationError> {
    if stop() {
        return Ok(ReclaimReport::default());
    }
    if let Err(error) = root.check_durable_mutation_support() {
        crate::diagnostics::record_publication_reclaim_failure(root, "storage_unavailable");
        return Err(storage(error));
    }
    if stop() {
        return Ok(ReclaimReport::default());
    }
    let batch = match ledger.claim_reclaim_after(cursor.after.clone()) {
        Ok(batch) => batch,
        Err(error) => {
            cursor.failed = true;
            if !stop() {
                crate::diagnostics::record_publication_reclaim_failure(root, "storage_unavailable");
            }
            return Err(from_store(error));
        }
    };
    let mut removed = Vec::with_capacity(batch.objects.len());
    let mut failure = None;
    let mut stopped = false;
    for name in &batch.objects {
        match remove_everywhere(root, name, &stop) {
            Ok(true) => removed.push(name.clone()),
            Ok(false) => {
                stopped = true;
                break;
            }
            Err(error) => {
                if failure.replace(error).is_none() {
                    crate::diagnostics::record_publication_reclaim_failure(
                        root,
                        "reclamation_blocked",
                    );
                }
            }
        }
    }
    let deleted = removed.len();
    let released = if removed.is_empty() {
        Ok(0)
    } else {
        ledger.confirm_reclaimed(removed).map_err(from_store)
    };
    // The Store accepts confirmations during drain. A failure still leaves
    // removed content charged and must remain visible across restart.
    if released.is_err() {
        crate::diagnostics::record_publication_reclaim_failure(root, "storage_unavailable");
    }
    if !stopped {
        cursor.failed |= failure.is_some() || released.is_err();
        cursor.after = batch.next;
        // A clean tail batch says nothing about earlier blocked files. Keep
        // the on-disk diagnostic through a whole successful sweep, including
        // across restart and even when other charges have been released.
        if cursor.after.is_none() && !stop() {
            if !cursor.failed {
                crate::diagnostics::clear_publication_reclaim_failure(root);
            }
            cursor.failed = false;
        }
    }
    let released = released?;
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(ReclaimReport {
        deleted,
        released_bytes: batch.released_bytes.saturating_add(released),
        more: cursor.after.is_some(),
    })
}

/// Why one committed file cannot be served accurately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactFault {
    /// The committed file is gone: `artifact_unavailable`.
    Unavailable,
    /// The file is present but is not exactly its committed bytes, or cannot
    /// be read safely: `storage_integrity_fault`.
    Integrity,
    /// Verification ran out of time. This says nothing about stored integrity.
    VerificationUnavailable,
}

/// Read one committed file through a fresh confined, no-follow private
/// handle and check it against its committed length and digest. A fault is
/// reported as found: nothing is re-hashed into the record, rebuilt,
/// rewritten or run as another attempt. A reference that is not a generated
/// object name is never opened.
pub(crate) fn read_committed_until(
    root: &OwnedRoot,
    file: &CommittedFile,
    deadline: Instant,
) -> Result<Vec<u8>, ArtifactFault> {
    check_read_deadline(deadline)?;
    let mut reader = open_committed(root, file, PublicationLimitsMode::Rp01)?;
    let mut bytes = vec![0; file.byte_length as usize];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| ArtifactFault::Integrity)?;
    if reader
        .read(&mut [0])
        .map_err(|_| ArtifactFault::Integrity)?
        != 0
        || digest(&bytes, deadline).map_err(verification_fault)? != file.sha256
    {
        return Err(ArtifactFault::Integrity);
    }
    Ok(bytes)
}

fn open_committed(
    root: &OwnedRoot,
    file: &CommittedFile,
    mode: PublicationLimitsMode,
) -> Result<std::fs::File, ArtifactFault> {
    let (prefix, max) = match file.role {
        FileRole::Manifest => ("pub_", MANIFEST_BYTES_PER_ATTEMPT_MAX),
        FileRole::Artifact => ("art_", mode.limits().file_bytes),
    };
    if !generated_name(&file.object_name, prefix) || !(1..=max).contains(&file.byte_length) {
        return Err(ArtifactFault::Integrity);
    }
    let object = under(OBJECTS_DIR, &file.object_name).map_err(|_| ArtifactFault::Integrity)?;
    let reader = match root.open_immutable_input(&object) {
        Ok(reader) => reader,
        Err(PlatformError::NotFound) => return Err(ArtifactFault::Unavailable),
        Err(_) => return Err(ArtifactFault::Integrity),
    };
    reader
        .snapshot_file()
        .try_clone()
        .map_err(|_| ArtifactFault::Integrity)
}

fn verification_fault(error: PublicationError) -> ArtifactFault {
    match error {
        PublicationError::Deadline => ArtifactFault::VerificationUnavailable,
        _ => ArtifactFault::Integrity,
    }
}

fn check_read_deadline(deadline: Instant) -> Result<(), ArtifactFault> {
    budget(deadline).map_err(verification_fault)
}

fn check_committed(
    root: &OwnedRoot,
    file: &CommittedFile,
    mode: PublicationLimitsMode,
    deadline: Instant,
) -> Result<(), ArtifactFault> {
    check_read_deadline(deadline)?;
    let reader = open_committed(root, file, mode)?;
    match stream_digest(reader, file.byte_length, Some(deadline)) {
        Ok(digest) if digest == file.sha256 => Ok(()),
        Ok(_) => Err(ArtifactFault::Integrity),
        Err(error) => Err(verification_fault(error)),
    }
}

fn extended_profile(
    root: &OwnedRoot,
    result_id: &str,
    manifest_file: &CommittedFile,
    deadline: Instant,
) -> Result<Box<PartSetManifest>, ArtifactFault> {
    let bytes = read_committed_until(root, manifest_file, deadline)?;
    match dissect3d_api::decode_any_result_manifest(&bytes) {
        Ok(ParsedResultManifest::PartSet10(manifest))
            if manifest.result_id == result_id
                && manifest.publication_id == manifest_file.object_name =>
        {
            Ok(manifest)
        }
        _ => Err(ArtifactFault::Integrity),
    }
}

fn require_matching_descriptor(
    manifest: &PartSetManifest,
    stored: &StoredResultFile,
) -> Result<(), ArtifactFault> {
    let file = &stored.file;
    let digest = super::hex(file.sha256);
    manifest
        .files
        .iter()
        .any(|d| {
            d.artifact_id == file.object_name
                && d.byte_length == file.byte_length
                && d.sha256.as_str() == digest
                && d.filename == stored.filename
                && d.media_type == stored.media_type
        })
        .then_some(())
        .ok_or(ArtifactFault::Integrity)
}

pub(crate) enum VerifiedArtifact {
    Buffered(Vec<u8>),
    Chunked {
        reader: std::fs::File,
        chunk_digests: Vec<[u8; 32]>,
    },
}

pub(crate) fn open_verified_artifact_until(
    root: &OwnedRoot,
    stored: &StoredResultFile,
    deadline: Instant,
) -> Result<VerifiedArtifact, ArtifactFault> {
    check_read_deadline(deadline)?;
    let file = &stored.file;
    if file.byte_length <= ARTIFACT_BYTES_PER_ATTEMPT_MAX {
        return read_committed_until(root, file, deadline).map(VerifiedArtifact::Buffered);
    }
    let (result_id, manifest_file) = stored
        .extended_artifact_profile
        .as_ref()
        .ok_or(ArtifactFault::Integrity)?;
    let manifest = extended_profile(root, result_id, manifest_file, deadline)?;
    require_matching_descriptor(&manifest, stored)?;
    let mut reader = open_committed(root, file, PublicationLimitsMode::PartSet10)?;

    // Hash each boundary from the same bytes used for the committed SHA-256.
    // The accepted 256 MiB cap permits at most 4096 32-byte witnesses.
    let mut buffer = [0; ARTIFACT_STREAM_CHUNK_BYTES];
    let mut hash = Sha256::new();
    let mut chunk_digests = Vec::with_capacity(
        file.byte_length
            .div_ceil(ARTIFACT_STREAM_CHUNK_BYTES as u64) as usize,
    );
    let mut remaining = file.byte_length;
    while remaining != 0 {
        check_read_deadline(deadline)?;
        let length = remaining.min(ARTIFACT_STREAM_CHUNK_BYTES as u64) as usize;
        let chunk = &mut buffer[..length];
        reader
            .read_exact(chunk)
            .map_err(|_| ArtifactFault::Integrity)?;
        hash.update(&*chunk);
        chunk_digests.push(Sha256::digest(chunk).into());
        remaining -= length as u64;
    }
    if reader
        .read(&mut buffer[..1])
        .map_err(|_| ArtifactFault::Integrity)?
        != 0
        || <[u8; 32]>::from(hash.finalize()) != file.sha256
    {
        return Err(ArtifactFault::Integrity);
    }
    check_read_deadline(deadline)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| ArtifactFault::Integrity)?;
    Ok(VerifiedArtifact::Chunked {
        reader,
        chunk_digests,
    })
}

/// Verify all committed files of one result for `GET /v1/results` availability
/// reporting. Integrity faults take precedence over missing files. This
/// check only inspects existing files.
pub(crate) fn check_result_availability_until(
    root: &OwnedRoot,
    row: &RawResultRow,
    deadline: Instant,
) -> Result<dissect3d_api::ResultAvailability, ArtifactFault> {
    use dissect3d_api::ResultAvailability;
    check_read_deadline(deadline)?;
    let files = &row.files;
    if files.is_empty() {
        return Ok(ResultAvailability::IntegrityFault);
    }
    let mut missing = false;
    let mut profile = None;
    for stored in files {
        let file = &stored.file;
        let checked = if file.role == FileRole::Artifact
            && file.byte_length > ARTIFACT_BYTES_PER_ATTEMPT_MAX
        {
            let profile = profile.get_or_insert_with(|| {
                let manifest_file = files
                    .iter()
                    .map(|stored| &stored.file)
                    .find(|f| f.role == FileRole::Manifest && f.object_name == row.publication_id)
                    .ok_or(ArtifactFault::Integrity)?;
                extended_profile(root, &row.result_id, manifest_file, deadline)
            });
            profile
                .as_ref()
                .map_err(|fault| *fault)
                .and_then(|manifest| {
                    require_matching_descriptor(manifest, stored)?;
                    check_committed(root, file, PublicationLimitsMode::PartSet10, deadline)
                })
        } else {
            check_committed(root, file, PublicationLimitsMode::Rp01, deadline)
        };
        match checked {
            Ok(_) => {}
            Err(ArtifactFault::Unavailable) => missing = true,
            Err(ArtifactFault::Integrity) => return Ok(ResultAvailability::IntegrityFault),
            Err(ArtifactFault::VerificationUnavailable) => {
                return Err(ArtifactFault::VerificationUnavailable);
            }
        }
    }
    check_read_deadline(deadline)?;
    Ok(if missing {
        ResultAvailability::Unavailable
    } else {
        ResultAvailability::Available
    })
}

fn remove_everywhere(
    root: &OwnedRoot,
    name: &str,
    stop: &impl Fn() -> bool,
) -> Result<bool, PublicationError> {
    if !generated_name(name, "art_") && !generated_name(name, "pub_") {
        return Err(PublicationError::Storage);
    }
    for directory in [OBJECTS_DIR, STAGING_DIR] {
        if stop() {
            return Ok(false);
        }
        match root.remove_durable(&under(directory, name)?) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(storage(error)),
        }
    }
    Ok(true)
}

/// Position of a bounded sweep over the result directories.
#[derive(Default)]
pub(crate) struct AuditCursor {
    directory: usize,
    scan: Option<OwnedInputScan>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuditReport {
    pub(crate) checked: usize,
    pub(crate) quarantined: usize,
    /// The sweep has visited every entry; start a new cursor to sweep again.
    pub(crate) exhausted: bool,
}

/// Check up to 64 entries of the private result directories against the
/// Store's references. A referenced name stays; an unreferenced or foreign
/// entry (including links, folders and undecodable names) is moved to
/// `results/quarantine` without being opened or deleted. A failed lookup is
/// unknown, not absence: the turn stops and keeps everything.
#[cfg(test)]
pub(crate) fn audit_turn(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    cursor: &mut AuditCursor,
) -> Result<AuditReport, PublicationError> {
    audit_turn_until(ledger, root, cursor, || false)
}

pub(crate) fn audit_turn_until(
    ledger: &impl ResultLedger,
    root: &OwnedRoot,
    cursor: &mut AuditCursor,
    stop: impl Fn() -> bool,
) -> Result<AuditReport, PublicationError> {
    if stop() {
        return Ok(AuditReport::default());
    }
    root.check_durable_mutation_support().map_err(storage)?;
    let directories = [OBJECTS_DIR, STAGING_DIR];
    while let Some(directory) = directories.get(cursor.directory) {
        if stop() {
            return Ok(AuditReport::default());
        }
        let relative = RelativePath::parse(*directory).map_err(storage)?;
        if cursor.scan.is_none() {
            match root.scan_owned_inputs(&relative) {
                Ok(scan) => cursor.scan = Some(scan),
                Err(PlatformError::NotFound) => {
                    cursor.directory += 1;
                    continue;
                }
                Err(error) => return Err(storage(error)),
            }
        }
        let Some(scan) = cursor.scan.as_mut() else {
            return Err(PublicationError::Storage);
        };
        if stop() {
            return Ok(AuditReport::default());
        }
        let batch = scan
            .next_batch(crate::domain::publication_policy::RECLAIM_ENTRIES_PER_TURN)
            .map_err(storage)?;
        let names = batch
            .entries
            .iter()
            .filter_map(|entry| entry.as_str().rsplit('/').next())
            .map(|name| {
                // A case-insensitive namespace can expose a referenced file
                // under a different spelling. Keep it for integrity checks.
                (name, name.to_ascii_lowercase())
            })
            .collect::<Vec<_>>();
        let generated = names
            .iter()
            .map(|(_, lookup)| lookup)
            .filter(|name| generated_name(name, "art_") || generated_name(name, "pub_"))
            .cloned()
            .collect::<Vec<_>>();
        if stop() {
            return Ok(AuditReport::default());
        }
        let known = ledger.known_objects(generated).map_err(from_store)?;
        let checked = names.len() + batch.rejected_names.len();
        let mut quarantined = 0;
        let candidates = names
            .iter()
            .map(|(name, lookup)| (std::ffi::OsStr::new(name), Some((name, lookup))))
            .chain(
                batch
                    .rejected_names
                    .iter()
                    .map(|name| (name.as_os_str(), None)),
            );
        for (entry, comparison) in candidates {
            if stop() {
                return Ok(AuditReport {
                    checked,
                    quarantined,
                    exhausted: false,
                });
            }
            if let Some((name, lookup)) = comparison
                && known.contains(lookup)
                && (*name == lookup.as_str()
                    || !matches!(
                        root.same_private_file(
                            &under(directory, lookup)?,
                            &under(directory, name)?
                        ),
                        Ok(false)
                    ))
            {
                continue;
            }
            if stop() {
                return Ok(AuditReport {
                    checked,
                    quarantined,
                    exhausted: false,
                });
            }
            quarantine(root, &relative, entry)?;
            quarantined += 1;
        }
        if batch.exhausted {
            cursor.scan = None;
            cursor.directory += 1;
        }
        return Ok(AuditReport {
            checked,
            quarantined,
            exhausted: cursor.directory >= directories.len(),
        });
    }
    Ok(AuditReport {
        exhausted: true,
        ..AuditReport::default()
    })
}

fn quarantine(
    root: &OwnedRoot,
    directory: &RelativePath,
    name: &std::ffi::OsStr,
) -> Result<(), PublicationError> {
    let destination = under(QUARANTINE_DIR, &new_id("q_")?)?;
    match root.quarantine_owned_entry(directory, name, &destination) {
        // Reclamation may have removed it between listing and here.
        Ok(()) | Err(PlatformError::NotFound) => Ok(()),
        Err(error) => Err(storage(error)),
    }
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "storage_reclaim_regressions.rs"]
mod reclaim_regressions;
