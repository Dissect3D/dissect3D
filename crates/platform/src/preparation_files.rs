//! Content-addressed blob staging for runtime and model preparation.
//!
//! A blob is written to `blobs/sha256/<hex>.partial` beside its final name,
//! hashed while it streams, flushed, explicitly closed, and only then
//! published under `blobs/sha256/<hex>` without replacing an existing name.
//! A digest or length mismatch, a write failure, or low space removes the
//! partial file; nothing is published. A published blob is never rewritten.

use crate::input_files::{PrivateInputWriter, PublicationStep};
use crate::{OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

mod directories;
#[cfg(windows)]
pub(crate) use directories::installation_depth;
pub use directories::{
    StagingSweep, StagingSweepTurn, discard_preparation_candidate, installation_exists,
    publish_immutable_dir, return_preparation_candidate, return_short_runtime_candidate,
    runtime_short_id, sweep_staging_dir_bounded,
};
pub(crate) use directories::{is_installation_file, open_installation_file};

/// Native path for launching the interpreter in a checked preparation tree.
pub fn preparation_probe_executable(
    root: &OwnedRoot,
    relative: &RelativePath,
) -> Result<PathBuf, PlatformError> {
    let path = root.path_for_native_vfs(relative);
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::MAX_PATH;

        // The legacy runtime layout can put the interpreter beyond MAX_PATH.
        if path.as_os_str().encode_wide().count() >= MAX_PATH as usize {
            return crate::windows::verbatim(&path);
        }
    }
    Ok(path)
}

/// The content-addressed directory beneath the engine data root.
pub const BLOB_DIRECTORY: &str = "blobs/sha256";
/// Free space kept beyond a blob's declared length before staging starts.
pub const FREE_SPACE_MARGIN_BYTES: u64 = 1 << 30;
const CHUNK_BYTES: usize = 65_536;

/// Why a blob could not be staged or reused. No variant carries a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobError {
    /// The expected digest is not 64 lowercase hex characters, or the
    /// expected length is zero.
    InvalidSpec,
    /// Free space is below the declared length plus the margin, or the
    /// filesystem reported it full while writing.
    InsufficientSpace,
    /// More or fewer bytes arrived than were declared.
    LengthMismatch,
    /// The bytes do not hash to the declared digest.
    DigestMismatch,
    /// A partial file for this digest already exists: another stager owns
    /// it, or an interrupted one left it. Only the owner of the engine's
    /// single in-flight slot for the digest may discard it.
    PartialExists,
    /// Another failure; the partial file was removed where possible.
    Storage(PlatformError),
}

impl From<PlatformError> for BlobError {
    fn from(error: PlatformError) -> Self {
        match error {
            PlatformError::StorageFull => Self::InsufficientSpace,
            error => Self::Storage(error),
        }
    }
}

/// A published blob whose bytes were hashed and found to match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBlobFile {
    relative: RelativePath,
    sha256: String,
    length: u64,
}

impl VerifiedBlobFile {
    pub fn relative_path(&self) -> &RelativePath {
        &self.relative
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn length(&self) -> u64 {
        self.length
    }
}

/// One in-progress blob. Dropping it leaves the partial file for the
/// engine's bounded staging sweep; call [`BlobStager::abandon`] to remove it.
pub struct BlobStager {
    root: OwnedRoot,
    writer: PrivateInputWriter,
    partial: RelativePath,
    published: RelativePath,
    sha256: String,
    expected_length: u64,
    written: u64,
    hasher: Sha256,
}

fn blob_paths(sha256: &str) -> Result<(RelativePath, RelativePath), BlobError> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BlobError::InvalidSpec);
    }
    Ok((
        RelativePath::parse(format!("{BLOB_DIRECTORY}/{sha256}.partial"))?,
        RelativePath::parse(format!("{BLOB_DIRECTORY}/{sha256}"))?,
    ))
}

fn is_full(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

impl OwnedRoot {
    /// Return the published blob when it exists and its bytes still hash to
    /// `sha256` with `length` bytes (on-disk deduplication). A missing blob
    /// is `Ok(None)`; a present blob with other bytes is `DigestMismatch` or
    /// `LengthMismatch` and is never returned as verified.
    pub fn verified_blob(
        &self,
        sha256: &str,
        length: u64,
    ) -> Result<Option<VerifiedBlobFile>, BlobError> {
        let (_, published) = blob_paths(sha256)?;
        if length == 0 {
            return Err(BlobError::InvalidSpec);
        }
        let mut file = match self.open_read_only(&published) {
            Ok(file) => file,
            Err(PlatformError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if file.metadata().map_err(|_| PlatformError::Io)?.len() != length {
            return Err(BlobError::LengthMismatch);
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; CHUNK_BYTES];
        let mut total = 0_u64;
        loop {
            let read = file.read(&mut buffer).map_err(|_| PlatformError::Io)?;
            if read == 0 {
                break;
            }
            total += read as u64;
            if total > length {
                return Err(BlobError::LengthMismatch);
            }
            hasher.update(&buffer[..read]);
        }
        if total != length {
            return Err(BlobError::LengthMismatch);
        }
        if hex(&hasher.finalize()) != sha256 {
            return Err(BlobError::DigestMismatch);
        }
        self.sync_recovered_file(&published, &file)?;
        Ok(Some(VerifiedBlobFile {
            relative: published,
            sha256: sha256.to_owned(),
            length,
        }))
    }

    /// Start staging one blob. Refuses before creating anything when free
    /// space is below `length` plus [`FREE_SPACE_MARGIN_BYTES`], and when a
    /// partial file for the digest already exists.
    pub fn begin_blob(&self, sha256: &str, length: u64) -> Result<BlobStager, BlobError> {
        self.begin_blob_with_margin(sha256, length, FREE_SPACE_MARGIN_BYTES)
    }

    pub(crate) fn begin_blob_with_margin(
        &self,
        sha256: &str,
        length: u64,
        margin: u64,
    ) -> Result<BlobStager, BlobError> {
        let (partial, published) = blob_paths(sha256)?;
        if length == 0 {
            return Err(BlobError::InvalidSpec);
        }
        let needed = length
            .checked_add(margin)
            .ok_or(BlobError::InsufficientSpace)?;
        if self.available_space_bytes()? < needed {
            return Err(BlobError::InsufficientSpace);
        }
        let root = OwnedRoot::open(self.path(), crate::RootPurpose::EngineData)?;
        let writer = match root.begin_bounded_input(&partial, length) {
            Ok(writer) => writer,
            // Exclusive creation found an existing name.
            Err(PlatformError::UnsafeRoot) if self.file_metadata(&partial).is_ok() => {
                return Err(BlobError::PartialExists);
            }
            Err(error) => return Err(error.into()),
        };
        Ok(BlobStager {
            root,
            writer,
            partial,
            published,
            sha256: sha256.to_owned(),
            expected_length: length,
            written: 0,
            hasher: Sha256::new(),
        })
    }
}

impl OwnedRoot {
    /// Remove an interrupted attempt's partial file for `sha256`. The caller
    /// must hold the engine's in-flight slot for the digest.
    pub fn discard_partial_blob(&self, sha256: &str) -> Result<(), BlobError> {
        let (partial, published) = blob_paths(sha256)?;
        #[cfg(unix)]
        self.retire_publication_alias(&partial, &published)?;
        #[cfg(not(unix))]
        let _ = published;
        remove_partial(self, &partial)
    }
}

impl BlobStager {
    /// Append streamed bytes. More bytes than declared is `LengthMismatch`;
    /// a full filesystem is `InsufficientSpace`. Either removes the partial.
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), BlobError> {
        self.write_chunk_with(bytes, std::io::Write::write_all)
    }

    pub(crate) fn write_chunk_with(
        &mut self,
        bytes: &[u8],
        mut write: impl FnMut(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    ) -> Result<(), BlobError> {
        for chunk in bytes.chunks(CHUNK_BYTES) {
            let next = self.written.saturating_add(chunk.len() as u64);
            if next > self.expected_length {
                return Err(self.fail(BlobError::LengthMismatch));
            }
            let mut full = false;
            let result = self.writer.write_chunk_using(chunk, |file, bytes| {
                write(file, bytes).inspect_err(|error| full = is_full(error))
            });
            if let Err(error) = result {
                let error = if full {
                    BlobError::InsufficientSpace
                } else {
                    BlobError::Storage(error)
                };
                return Err(self.fail(error));
            }
            self.hasher.update(chunk);
            self.written = next;
        }
        Ok(())
    }

    /// Verify the length and digest, flush and close the file, then publish
    /// it without replacing an existing name. When the same digest was
    /// published meanwhile, the partial is removed and the published blob
    /// is verified instead.
    pub fn finish(self) -> Result<VerifiedBlobFile, BlobError> {
        self.finish_with_checkpoint(|_| Ok(()))
    }

    fn finish_with_checkpoint(
        self,
        checkpoint: impl FnMut(PublicationStep) -> Result<(), PlatformError>,
    ) -> Result<VerifiedBlobFile, BlobError> {
        if self.written != self.expected_length {
            return Err(self.fail(BlobError::LengthMismatch));
        }
        let digest = hex(&self.hasher.clone().finalize());
        if digest != self.sha256 {
            return Err(self.fail(BlobError::DigestMismatch));
        }
        let Self {
            root,
            writer,
            partial,
            published,
            sha256,
            expected_length,
            ..
        } = self;
        match root.verified_blob(&sha256, expected_length) {
            Ok(None) => {}
            Ok(Some(existing)) => {
                drop(writer);
                remove_partial(&root, &partial)?;
                return Ok(existing);
            }
            // A published blob with other bytes is never replaced here.
            Err(error) => {
                drop(writer);
                remove_partial(&root, &partial)?;
                return Err(error);
            }
        }
        match writer.finish_closed(&published, checkpoint) {
            Ok(file) => Ok(VerifiedBlobFile {
                relative: file.relative_path().clone(),
                sha256,
                length: file.length(),
            }),
            Err(PlatformError::Busy) => {
                // A concurrent publication of the same digest wins; ours is
                // removed. Any other failure removes the partial too.
                remove_partial(&root, &partial)?;
                root.verified_blob(&sha256, expected_length)?
                    .ok_or(BlobError::Storage(PlatformError::Busy))
            }
            Err(error) => {
                // A visible name is not a durability witness. Retire any
                // staging alias but return the failed barrier to this caller.
                let _ = root.discard_partial_blob(&sha256);
                Err(error.into())
            }
        }
    }

    /// Stop staging and remove the partial file durably.
    pub fn abandon(self) -> Result<(), BlobError> {
        let Self {
            root,
            writer,
            partial,
            ..
        } = self;
        drop(writer);
        remove_partial(&root, &partial)
    }

    fn fail(&self, error: BlobError) -> BlobError {
        // The handle stays open until the stager drops; unlinking by name is
        // still safe on Unix, and Windows opens with delete sharing.
        // The caller still learns the original failure if removal fails;
        // the engine's bounded staging sweep retries it.
        let _ = remove_partial(&self.root, &self.partial);
        error
    }
}

fn remove_partial(root: &OwnedRoot, partial: &RelativePath) -> Result<(), BlobError> {
    match root.remove_durable(partial) {
        Ok(()) | Err(PlatformError::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
#[path = "preparation_files_tests.rs"]
mod tests;

/// A regular file expected in a realization tree after its probes exit.
pub struct StagedPreparationFile {
    path: RelativePath,
    sha256: String,
    length: u64,
    executable: bool,
}

impl StagedPreparationFile {
    pub fn new(path: RelativePath, sha256: String, length: u64, executable: bool) -> Self {
        Self {
            path,
            sha256,
            length,
            executable,
        }
    }

    pub fn path(&self) -> &RelativePath {
        &self.path
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    pub fn executable(&self) -> bool {
        self.executable
    }
}

/// Stream one bounded archive member into the operation's private staging
/// tree and close its handle before publishing its name.
pub fn stage_preparation_entry(
    root: &OwnedRoot,
    destination: &RelativePath,
    source: impl Read,
    length: u64,
    executable: bool,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<StagedPreparationFile, PlatformError> {
    stage_entry(
        root,
        destination,
        source,
        length,
        executable,
        cancelled,
        false,
    )
}

/// Replace only a private runtime member during application of an overlay.
pub fn stage_preparation_entry_replace(
    root: &OwnedRoot,
    destination: &RelativePath,
    source: impl Read,
    length: u64,
    executable: bool,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<StagedPreparationFile, PlatformError> {
    stage_entry(
        root,
        destination,
        source,
        length,
        executable,
        cancelled,
        true,
    )
}

fn stage_entry(
    root: &OwnedRoot,
    destination: &RelativePath,
    mut source: impl Read,
    length: u64,
    executable: bool,
    cancelled: &std::sync::atomic::AtomicBool,
    replace: bool,
) -> Result<StagedPreparationFile, PlatformError> {
    use std::sync::atomic::Ordering;
    let mut parts = destination.components();
    if parts.next() != Some("staging") || parts.next() != Some("prep") {
        return Err(PlatformError::InvalidPath);
    }
    let operation = parts.next().ok_or(PlatformError::InvalidPath)?;
    match (parts.next(), parts.next(), replace) {
        (Some("runtime"), Some(_), _) | (Some("hybrid-manifest.json"), None, false) => {}
        _ => return Err(PlatformError::InvalidPath),
    }
    let partial = RelativePath::parse(format!("staging/prep/{operation}/.component.partial"))?;
    let mut writer = root.begin_bounded_input(&partial, length)?;
    let result = (|| {
        let mut hasher = Sha256::new();
        let mut read = 0_u64;
        let mut buffer = vec![0; CHUNK_BYTES];
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(PlatformError::Busy);
            }
            let count = source
                .read(&mut buffer)
                .map_err(|_| PlatformError::InvalidFile)?;
            if count == 0 {
                break;
            }
            read = read
                .checked_add(count as u64)
                .ok_or(PlatformError::InvalidFile)?;
            if read > length {
                return Err(PlatformError::InvalidFile);
            }
            let mut full = false;
            writer
                .write_chunk_using(&buffer[..count], |file, bytes| {
                    std::io::Write::write_all(file, bytes)
                        .inspect_err(|error| full = is_full(error))
                })
                .map_err(|error| {
                    if full {
                        PlatformError::StorageFull
                    } else {
                        error
                    }
                })?;
            hasher.update(&buffer[..count]);
        }
        if read != length {
            return Err(PlatformError::InvalidFile);
        }
        if replace {
            match root.remove_durable(destination) {
                Ok(()) | Err(PlatformError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        writer.finish_closed_entry(destination, |_| Ok(()))?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let file = root.open_read_only(destination)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|_| PlatformError::Io)?;
            file.sync_all()
                .map_err(crate::input_files::map_barrier_error)?;
        }
        Ok(StagedPreparationFile::new(
            destination.clone(),
            hex(&hasher.finalize()),
            length,
            executable,
        ))
    })();
    if result.is_err() {
        match root.remove_durable(&partial) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    result
}

/// Materialize one verified blob inside a private preparation tree. Verify
/// the bytes again during the copy before giving the destination its name.
pub fn stage_preparation_blob(
    root: &OwnedRoot,
    blob: &VerifiedBlobFile,
    destination: &RelativePath,
    executable: bool,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<StagedPreparationFile, PlatformError> {
    let mut parts = destination.components();
    if parts.next() != Some("staging") || parts.next() != Some("prep") {
        return Err(PlatformError::InvalidPath);
    }
    let operation = parts.next().ok_or(PlatformError::InvalidPath)?;
    if !matches!(parts.next(), Some("assets" | "runtime")) || parts.next().is_none() {
        return Err(PlatformError::InvalidPath);
    }
    // Copies in the operation are serial. This scratch name sits outside
    // both namespaces that can contain declaration-controlled paths.
    let partial = RelativePath::parse(format!("staging/prep/{operation}/.component.partial"))?;
    let mut writer = root.begin_bounded_input(&partial, blob.length())?;
    let result = (|| {
        let expected = StagedPreparationFile::new(
            destination.clone(),
            blob.sha256().to_owned(),
            blob.length(),
            executable,
        );
        verify_preparation_file(root, blob.relative_path(), &expected, cancelled, |bytes| {
            writer.write_chunk(bytes)
        })?;
        writer.finish(destination)?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let file = root.open_read_only(destination)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|_| PlatformError::Io)?;
            file.sync_all()
                .map_err(crate::input_files::map_barrier_error)?;
        }
        #[cfg(not(unix))]
        let _ = executable;
        Ok(expected)
    })();
    if result.is_err() {
        match root.remove_durable(&partial) {
            Ok(()) | Err(PlatformError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    result
}

fn verify_preparation_file(
    root: &OwnedRoot,
    source: &RelativePath,
    expected: &StagedPreparationFile,
    cancelled: &std::sync::atomic::AtomicBool,
    mut consume: impl FnMut(&[u8]) -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    use std::sync::atomic::Ordering;
    let mut reader = root.open_read_only(source)?;
    let mut hasher = Sha256::new();
    let mut length = 0_u64;
    let mut chunk = vec![0; CHUNK_BYTES];
    loop {
        if cancelled.load(Ordering::Acquire) {
            return Err(PlatformError::Busy);
        }
        let count = reader.read(&mut chunk).map_err(|_| PlatformError::Io)?;
        if count == 0 {
            break;
        }
        length = length
            .checked_add(count as u64)
            .ok_or(PlatformError::InvalidFile)?;
        if length > expected.length {
            return Err(PlatformError::InvalidFile);
        }
        hasher.update(&chunk[..count]);
        consume(&chunk[..count])?;
    }
    if length != expected.length || hex(&hasher.finalize()) != expected.sha256 {
        return Err(PlatformError::InvalidFile);
    }
    Ok(())
}

/// Check the complete staged file set after probe cleanup and before sealing.
pub fn verify_preparation_tree(
    root: &OwnedRoot,
    staging: &RelativePath,
    expected: &[StagedPreparationFile],
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), PlatformError> {
    use std::sync::atomic::Ordering;
    let mut files = std::collections::HashMap::with_capacity(expected.len());
    let mut directories = std::collections::HashSet::new();
    let prefix = format!("{}/", staging.as_str());
    for file in expected {
        let name = file.path.as_str();
        if !name.starts_with(&prefix) || files.insert(name, file).is_some() {
            return Err(PlatformError::InvalidFile);
        }
        let mut path = name;
        while let Some((parent, _)) = path.rsplit_once('/') {
            if parent == staging.as_str() || !directories.insert(parent) {
                break;
            }
            path = parent;
        }
    }
    let mut pending = vec![staging.clone()];
    while let Some(path) = pending.pop() {
        let mut scan = root.scan_owned_inputs(&path)?;
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(PlatformError::Busy);
            }
            let batch = scan.next_batch(64)?;
            if batch.rejected_entries != 0 {
                return Err(PlatformError::InvalidFile);
            }
            for entry in batch.entries {
                if directories::entry_is_directory(root, &entry)? {
                    if !directories.remove(entry.as_str()) {
                        return Err(PlatformError::InvalidFile);
                    }
                    pending.push(entry);
                } else {
                    let file = files
                        .remove(entry.as_str())
                        .ok_or(PlatformError::InvalidFile)?;
                    check_preparation_executable(root, &entry, file.executable)?;
                    verify_preparation_file(root, &entry, file, cancelled, |_| Ok(()))?;
                }
            }
            if batch.exhausted {
                break;
            }
        }
    }
    if files.is_empty() && directories.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::InvalidFile)
    }
}

#[cfg(unix)]
fn check_preparation_executable(
    root: &OwnedRoot,
    path: &RelativePath,
    executable: bool,
) -> Result<(), PlatformError> {
    use std::os::unix::fs::PermissionsExt;
    let file = root.open_read_only(path)?;
    let mode = file
        .metadata()
        .map_err(|_| PlatformError::Io)?
        .permissions()
        .mode();
    if (mode & 0o100 != 0) != executable {
        return Err(PlatformError::InvalidFile);
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_preparation_executable(
    _root: &OwnedRoot,
    _path: &RelativePath,
    _executable: bool,
) -> Result<(), PlatformError> {
    // Windows executability is a native image property, not a Unix mode bit.
    Ok(())
}

/// Recheck a file through the sealed-installation reader.
pub fn verify_installed_preparation_file(
    root: &OwnedRoot,
    file: &StagedPreparationFile,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), PlatformError> {
    if !directories::is_installation_file(&file.path) {
        return Err(PlatformError::InvalidPath);
    }
    check_preparation_executable(root, &file.path, file.executable)?;
    verify_preparation_file(root, &file.path, file, cancelled, |_| Ok(()))
}

/// Verify the complete installation namespace against declared file paths.
/// Individual file checks still own typed length, digest and mode evidence.
pub fn verify_installed_preparation_membership<'a>(
    root: &OwnedRoot,
    installation: &RelativePath,
    expected: impl IntoIterator<Item = &'a StagedPreparationFile>,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), PlatformError> {
    let mut dirs = std::collections::HashMap::<&str, std::collections::HashSet<&str>>::new();
    dirs.insert(installation.as_str(), Default::default());
    let prefix = format!("{}/", installation.as_str());
    for entry in expected {
        let mut path = entry.path.as_str();
        if !path.starts_with(&prefix) {
            return Err(PlatformError::InvalidPath);
        }
        while let Some((parent, child)) = path.rsplit_once('/') {
            if !dirs.entry(parent).or_default().insert(child) || parent == installation.as_str() {
                break;
            }
            path = parent;
        }
    }
    for (dir, expected) in dirs {
        directories::read_installation_directory(
            root,
            &RelativePath::parse(dir)?,
            &expected,
            cancelled,
        )?;
    }
    Ok(())
}
