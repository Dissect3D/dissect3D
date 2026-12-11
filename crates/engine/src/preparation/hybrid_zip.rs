//! Bound the single-disk ZIP directory before the library indexes it.

use super::INTEGRITY;
use dissect3d_api::ErrorCode;
use std::io::{Read, Seek, SeekFrom};

const END: &[u8; 4] = b"PK\x05\x06";
const END64: &[u8; 4] = b"PK\x06\x06";
const LOCATOR64: &[u8; 4] = b"PK\x06\x07";
const MAX_DIRECTORY_BYTES: u64 = 32 << 20;

pub(super) fn open<R: Read + Seek>(
    mut source: R,
    remaining: usize,
) -> Result<zip::ZipArchive<R>, ErrorCode> {
    let size = source.seek(SeekFrom::End(0)).map_err(|_| INTEGRITY)?;
    let tail_len = size.min(22 + u64::from(u16::MAX));
    let tail = at(&mut source, size - tail_len, tail_len as usize)?;
    // A unique end candidate prevents the indexer from falling back to an
    // unbounded alternate directory when it rejects this one.
    let mut ends = tail.windows(4).enumerate().filter(|(_, word)| word == END);
    let (index, _) = ends.next().ok_or(INTEGRITY)?;
    let end = tail.get(index..index + 22).ok_or(INTEGRITY)?;
    if ends.next().is_some()
        || tail.len() - index != 22 + usize::from(word(end, 20)?)
        || word(end, 4)? != 0
        || word(end, 6)? != 0
        || word(end, 8)? != word(end, 10)?
    {
        return Err(INTEGRITY);
    }
    let end_position = size - tail_len + index as u64;
    let count32 = word(end, 10)?;
    let size32 = double(end, 12)?;
    let start32 = double(end, 16)?;
    let (count, directory_size, directory_start, directory_end) =
        if let Some(at_locator) = end_position.checked_sub(20) {
            let locator = at(&mut source, at_locator, 20)?;
            if locator.starts_with(LOCATOR64) {
                let record_at = quad(&locator, 8)?;
                let record = at(&mut source, record_at, 56)?;
                if !record.starts_with(END64)
                    || double(&locator, 4)? != 0
                    || double(&locator, 16)? != 1
                    || quad(&record, 4)? != 44
                    || record_at.checked_add(56) != Some(at_locator)
                    || double(&record, 16)? != 0
                    || double(&record, 20)? != 0
                    || quad(&record, 24)? != quad(&record, 32)?
                {
                    return Err(INTEGRITY);
                }
                let (count, length, start) =
                    (quad(&record, 32)?, quad(&record, 40)?, quad(&record, 48)?);
                if (count32 != u16::MAX && count != u64::from(count32))
                    || (size32 != u32::MAX && length != u64::from(size32))
                    || (start32 != u32::MAX && start != u64::from(start32))
                {
                    return Err(INTEGRITY);
                }
                (count, length, start, record_at)
            } else {
                (
                    u64::from(count32),
                    u64::from(size32),
                    u64::from(start32),
                    end_position,
                )
            }
        } else {
            (
                u64::from(count32),
                u64::from(size32),
                u64::from(start32),
                end_position,
            )
        };
    if count > remaining as u64 || directory_size > MAX_DIRECTORY_BYTES {
        return Err(ErrorCode::CapacityExceeded);
    }
    if count > directory_size / 46
        || directory_start.checked_add(directory_size) != Some(directory_end)
    {
        return Err(INTEGRITY);
    }
    // Require the ZIP input itself to be the archive, and keep the library's
    // local/central header, duplicate and overlapping-entry checks.
    let config = zip::read::Config {
        archive_offset: zip::read::ArchiveOffset::Known(0),
    };
    let mut archive = zip::ZipArchive::with_config(config, source).map_err(|_| INTEGRITY)?;
    if archive.len() as u64 != count || archive.central_directory_start() != directory_start {
        return Err(INTEGRITY);
    }
    archive
        .validate_header_consistency()
        .map_err(|_| INTEGRITY)?;
    Ok(archive)
}

fn at(source: &mut (impl Read + Seek), position: u64, length: usize) -> Result<Vec<u8>, ErrorCode> {
    source
        .seek(SeekFrom::Start(position))
        .map_err(|_| INTEGRITY)?;
    let mut bytes = vec![0; length];
    source.read_exact(&mut bytes).map_err(|_| INTEGRITY)?;
    Ok(bytes)
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], ErrorCode> {
    bytes
        .get(offset..offset + N)
        .ok_or(INTEGRITY)?
        .try_into()
        .map_err(|_| INTEGRITY)
}

fn word(bytes: &[u8], offset: usize) -> Result<u16, ErrorCode> {
    field(bytes, offset).map(u16::from_le_bytes)
}

fn double(bytes: &[u8], offset: usize) -> Result<u32, ErrorCode> {
    field(bytes, offset).map(u32::from_le_bytes)
}

fn quad(bytes: &[u8], offset: usize) -> Result<u64, ErrorCode> {
    field(bytes, offset).map(u64::from_le_bytes)
}
