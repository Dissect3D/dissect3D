//! Read-only Store format check before opening SQLite.
//!
//! Runs before SQLite sees an existing store. SQLite's read-only open still
//! can create sidecars for a WAL database. `immutable=1` disables locking and
//! change detection and assumes the underlying files cannot change.
//! This module instead reads the files themselves through `OwnedRoot`
//! (no-follow, owner-checked, read-only handles) and only opens a private copy with SQLite:
//!
//! 1. The 100-byte main database header: magic, page size and, unless a
//!    committed WAL frame supersedes it, the ownership markers.
//! 2. A non-empty `-wal`: its 32-byte header, then each 24-byte frame header
//!    and page in order, stopping at the first frame whose salts or cumulative
//!    checksum do not match (a torn or stale tail, which SQLite also ignores).
//!    The page-1 image of the last committed transaction (a frame with a
//!    nonzero database size) is the effective header.
//!
//! The effective header must carry the expected `application_id` and
//! `user_version` and WAL journal bytes. Anything else, or malformed bytes,
//! is `StoreIncompatible`; an unsafe file (link, reparse point, foreign owner
//! or mode) is the platform's own refusal. Missing and empty databases are
//! fresh only when no sidecar holds bytes. Reads are bounded: the header,
//! one fixed frame buffer and at most [`MAX_PREFLIGHT_WAL_BYTES`] of WAL.
//! Compatible headers additionally require a streaming copy and deep validation.
use super::*;
use std::fs::File;
use std::io::Read;

/// The largest WAL the preflight reads; a longer one is refused unread.
pub(super) const MAX_PREFLIGHT_WAL_BYTES: u64 = 268_435_456;
const HEADER_BYTES: usize = 100;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_HEADER_BYTES: usize = 32;
const WAL_FRAME_HEADER_BYTES: usize = 24;
const WAL_MAGIC_LITTLE_ENDIAN: u32 = 0x377f_0682;
const WAL_MAGIC_BIG_ENDIAN: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;
const WAL_SUFFIX: &str = "-wal";
const SHM_SUFFIX: &str = "-shm";
const JOURNAL_SUFFIX: &str = "-journal";

/// What the files found before SQLite opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreflightStatus {
    /// No database file: the caller may create an empty one.
    FreshMissing,
    /// A zero-byte database file that SQLite will initialize.
    FreshEmpty,
    /// The effective header carries the expected markers in WAL mode.
    Compatible,
    /// The committed image matches a supported source with a complete upgrade path.
    Migratable { from: i64 },
}

/// Decide, without writing anything, whether SQLite may open the store.
#[cfg(test)]
pub(super) fn verify_store_format(
    root: &OwnedRoot,
    expected_app_id: i64,
    expected_version: i64,
) -> Result<PreflightStatus, CoreError> {
    let status = verify_store_format_within(
        root,
        expected_app_id,
        expected_version,
        MAX_PREFLIGHT_WAL_BYTES,
    )?;
    if status == PreflightStatus::Compatible {
        validate_snapshot(root, &image::BASELINE)?;
    }
    Ok(status)
}

/// Classify the committed image without letting SQLite open the original files.
pub(super) fn inspect(
    root: &OwnedRoot,
    plan: &migrations::Plan,
) -> Result<PreflightStatus, CoreError> {
    plan.validate()?;
    read_status(root, APPLICATION_ID, MAX_PREFLIGHT_WAL_BYTES, |version| {
        let expected = plan.descriptor(version)?;
        validate_snapshot(root, expected)?;
        Ok(if version == plan.target().version {
            PreflightStatus::Compatible
        } else {
            PreflightStatus::Migratable { from: version }
        })
    })
}

/// Opening the original with SQLite can create sidecars even in read-only mode.
/// Under the authority lease, copy only main and WAL and let SQLite reconstruct
/// the committed view in a private directory outside the engine root.
fn validate_snapshot(
    root: &OwnedRoot,
    expected: &image::SchemaDescriptor,
) -> Result<(), CoreError> {
    use dissect3d_platform::RootPurpose;

    let unavailable = |_: std::io::Error| CoreError::StoreUnavailable;
    let temp = std::env::temp_dir();
    if temp
        .canonicalize()
        .map_err(unavailable)?
        .starts_with(root.path().canonicalize().map_err(unavailable)?)
    {
        return Err(CoreError::StoreUnavailable);
    }
    let parent = tempfile::Builder::new()
        .prefix("dissect3d-check-")
        .tempdir_in(temp)
        .map_err(unavailable)?;
    let result = (|| {
        let scratch =
            OwnedRoot::create_private(&parent.path().join("image"), RootPurpose::EngineData)
                .map_err(CoreError::Platform)?;

        for name in [DATABASE_NAME, "metadata.sqlite3-wal"] {
            let Some((source, length)) = open_existing(root, name)? else {
                if name == DATABASE_NAME {
                    return Err(CoreError::StoreIncompatible);
                }
                continue;
            };
            if name != DATABASE_NAME && length > MAX_PREFLIGHT_WAL_BYTES {
                return Err(CoreError::StoreIncompatible);
            }
            let relative = RelativePath::parse(name).map_err(CoreError::Platform)?;
            let mut target =
                File::create_new(scratch.path_for_native_vfs(&relative)).map_err(unavailable)?;
            if std::io::copy(&mut source.take(length), &mut target).map_err(unavailable)? != length
            {
                return Err(CoreError::StoreIncompatible);
            }
        }

        let path = scratch
            .path_for_native_vfs(&RelativePath::parse(DATABASE_NAME).map_err(CoreError::Platform)?);
        let db = open_internal_database(&path).map_err(|_| CoreError::StoreIncompatible)?;
        db.set_limit(
            limits::Limit::SQLITE_LIMIT_LENGTH,
            CorePolicy::default().maximum_value_bytes as i32,
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
        sql(db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
        ))
        .map_err(|_| CoreError::StoreIncompatible)?;
        let tx = db
            .unchecked_transaction()
            .map_err(|_| CoreError::StoreIncompatible)?;
        image::validate_image(&tx, expected)?;
        super::stored_policy::validate(&tx).map_err(|_| CoreError::StoreIncompatible)?;
        read_installation_key(&tx)?;
        Ok(())
    })();

    parent.close().map_err(unavailable)?;
    result
}

#[cfg(test)]
fn verify_store_format_within(
    root: &OwnedRoot,
    expected_app_id: i64,
    expected_version: i64,
    max_wal_bytes: u64,
) -> Result<PreflightStatus, CoreError> {
    read_status(root, expected_app_id, max_wal_bytes, |version| {
        if version == expected_version {
            Ok(PreflightStatus::Compatible)
        } else {
            Err(CoreError::StoreIncompatible)
        }
    })
}

fn read_status(
    root: &OwnedRoot,
    expected_app_id: i64,
    max_wal_bytes: u64,
    classify: impl FnOnce(i64) -> Result<PreflightStatus, CoreError>,
) -> Result<PreflightStatus, CoreError> {
    let main = open_existing(root, DATABASE_NAME)?;
    let wal = open_existing(root, &format!("{DATABASE_NAME}{WAL_SUFFIX}"))?;
    let shm = open_existing(root, &format!("{DATABASE_NAME}{SHM_SUFFIX}"))?;
    let journal = open_existing(root, &format!("{DATABASE_NAME}{JOURNAL_SUFFIX}"))?;
    // A hot rollback journal means SQLite would roll it back into the store.
    if non_empty(&journal) {
        return Err(CoreError::StoreIncompatible);
    }
    let (main, length) = match main {
        None if !non_empty(&wal) && !non_empty(&shm) => return Ok(PreflightStatus::FreshMissing),
        Some((_, 0)) if !non_empty(&wal) && !non_empty(&shm) => {
            return Ok(PreflightStatus::FreshEmpty);
        }
        Some((file, length)) if length > 0 => (file, length),
        _ => return Err(CoreError::StoreIncompatible),
    };
    let header = read_main_header(main)?;
    let page_size = main_page_size(&header).ok_or(CoreError::StoreIncompatible)?;
    let page_bytes = page_size as u64;
    // SQLite consults the main header before opening the WAL. A stale WAL
    // beside a rollback-mode database cannot supply its effective identity.
    if header[18..20] != [2, 2] || length < page_bytes || !length.is_multiple_of(page_bytes) {
        return Err(CoreError::StoreIncompatible);
    }
    let committed = match wal {
        Some((file, length)) if length > 0 => {
            committed_page1(file, length, page_size, max_wal_bytes)?
        }
        _ => None,
    };
    // A committed page-one frame can change the logical size before a
    // checkpoint grows the main file. Otherwise, an authoritative page count
    // from the main header must fit in the actual file.
    if committed.is_none()
        && header[24..28] == header[92..96]
        && u64::from(be_u32(&header[28..32])) > length / page_bytes
    {
        return Err(CoreError::StoreIncompatible);
    }
    let effective = committed.as_ref().unwrap_or(&header);
    if effective[..16] == SQLITE_MAGIC[..]
        && main_page_size(effective) == Some(page_size)
        && header_i32(effective, 68) == expected_app_id
        && effective[18..20] == [2, 2]
    {
        classify(header_i32(effective, 60))
    } else {
        Err(CoreError::StoreIncompatible)
    }
}

/// A validated read-only handle and its length, or `None` if absent.
fn open_existing(root: &OwnedRoot, name: &str) -> Result<Option<(File, u64)>, CoreError> {
    let path = RelativePath::parse(name).map_err(CoreError::Platform)?;
    match root.open_read_only(&path) {
        Ok(file) => {
            let length = file
                .metadata()
                .map_err(|_| CoreError::Platform(PlatformError::Io))?
                .len();
            Ok(Some((file, length)))
        }
        Err(PlatformError::NotFound) => Ok(None),
        Err(error) => Err(CoreError::Platform(error)),
    }
}

fn non_empty(file: &Option<(File, u64)>) -> bool {
    file.as_ref().is_some_and(|(_, length)| *length > 0)
}

fn read_main_header(file: File) -> Result<[u8; HEADER_BYTES], CoreError> {
    let mut header = [0_u8; HEADER_BYTES];
    match read_full(&mut file.take(HEADER_BYTES as u64), &mut header)? {
        HEADER_BYTES if header[..16] == SQLITE_MAGIC[..] => Ok(header),
        _ => Err(CoreError::StoreIncompatible),
    }
}

/// The page size at header offset 16 (`1` encodes 65,536).
fn main_page_size(header: &[u8; HEADER_BYTES]) -> Option<usize> {
    match u16::from_be_bytes([header[16], header[17]]) {
        1 => Some(65_536),
        size if (512..=32_768).contains(&size) && size.is_power_of_two() => Some(usize::from(size)),
        _ => None,
    }
}

/// The page-1 header of the last committed WAL transaction, if one wrote it.
fn committed_page1(
    file: File,
    length: u64,
    page_size: usize,
    max_wal_bytes: u64,
) -> Result<Option<[u8; HEADER_BYTES]>, CoreError> {
    if length > max_wal_bytes {
        return Err(CoreError::StoreIncompatible);
    }
    // Metadata may be stale: cap the stream itself one byte past the bound.
    let mut stream = file.take(max_wal_bytes.saturating_add(1));
    let mut header = [0_u8; WAL_HEADER_BYTES];
    if read_full(&mut stream, &mut header)? != WAL_HEADER_BYTES {
        return Err(CoreError::StoreIncompatible);
    }
    let big_endian = match be_u32(&header[0..4]) {
        WAL_MAGIC_LITTLE_ENDIAN => false,
        WAL_MAGIC_BIG_ENDIAN => true,
        _ => return Err(CoreError::StoreIncompatible),
    };
    let mut checksum = wal_checksum(big_endian, &header[..24], (0, 0));
    if be_u32(&header[4..8]) != WAL_FORMAT_VERSION
        || usize::try_from(be_u32(&header[8..12])).ok() != Some(page_size)
        || checksum != (be_u32(&header[24..28]), be_u32(&header[28..32]))
    {
        return Err(CoreError::StoreIncompatible);
    }
    let salts = &header[16..24];
    let mut read = WAL_HEADER_BYTES as u64;
    let mut frame_header = [0_u8; WAL_FRAME_HEADER_BYTES];
    let mut page = vec![0_u8; page_size];
    let mut pending_page1: Option<[u8; HEADER_BYTES]> = None;
    let mut committed_page1: Option<[u8; HEADER_BYTES]> = None;
    loop {
        // A short frame header or page is a torn tail: stop before it.
        if read_full(&mut stream, &mut frame_header)? != WAL_FRAME_HEADER_BYTES
            || read_full(&mut stream, &mut page)? != page_size
        {
            break;
        }
        read += (WAL_FRAME_HEADER_BYTES + page_size) as u64;
        if read > max_wal_bytes {
            return Err(CoreError::StoreIncompatible);
        }
        let page_number = be_u32(&frame_header[0..4]);
        if page_number == 0 || frame_header[8..16] != *salts {
            break;
        }
        let next = wal_checksum(
            big_endian,
            &page,
            wal_checksum(big_endian, &frame_header[..8], checksum),
        );
        if next != (be_u32(&frame_header[16..20]), be_u32(&frame_header[20..24])) {
            break;
        }
        checksum = next;
        if page_number == 1 {
            let mut image = [0_u8; HEADER_BYTES];
            image.copy_from_slice(&page[..HEADER_BYTES]);
            pending_page1 = Some(image);
        }
        if be_u32(&frame_header[4..8]) > 0
            && let Some(image) = pending_page1.take()
        {
            committed_page1 = Some(image);
        }
    }
    // A scan that reached the stream cap read a WAL that grew past the bound
    // after its length was checked: fail closed rather than treat the cut
    // frame as a torn tail.
    if stream.limit() == 0 {
        return Err(CoreError::StoreIncompatible);
    }
    Ok(committed_page1)
}

/// SQLite's WAL checksum: 32-bit word pairs in the WAL's declared byte order.
fn wal_checksum(big_endian: bool, bytes: &[u8], seed: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = seed;
    for pair in bytes.as_chunks::<8>().0 {
        let word = |offset: usize| {
            let raw = [
                pair[offset],
                pair[offset + 1],
                pair[offset + 2],
                pair[offset + 3],
            ];
            if big_endian {
                u32::from_be_bytes(raw)
            } else {
                u32::from_le_bytes(raw)
            }
        };
        s0 = s0.wrapping_add(word(0)).wrapping_add(s1);
        s1 = s1.wrapping_add(word(4)).wrapping_add(s0);
    }
    (s0, s1)
}

/// Fill `buffer` unless the stream ends first; returns the bytes read.
fn read_full(stream: &mut impl Read, buffer: &mut [u8]) -> Result<usize, CoreError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(CoreError::Platform(PlatformError::Io)),
        }
    }
    Ok(filled)
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn header_i32(header: &[u8; HEADER_BYTES], offset: usize) -> i64 {
    i64::from(i32::from_be_bytes([
        header[offset],
        header[offset + 1],
        header[offset + 2],
        header[offset + 3],
    ]))
}

#[cfg(test)]
#[path = "preflight_tests.rs"]
mod tests;
