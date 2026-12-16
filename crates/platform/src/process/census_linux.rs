use super::*;
use std::io::Read;

fn read(pid: u32, file: &str, limit: usize) -> Result<Option<Vec<u8>>, PlatformError> {
    let mut bytes = Vec::new();
    match std::fs::File::open(format!("/proc/{pid}/{file}"))
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
    {
        Ok(_) if bytes.len() <= limit => Ok(Some(bytes)),
        Ok(_) => Err(PlatformError::InvalidFile),
        Err(error) => match super::super::proc_stat_error(&error) {
            PlatformError::NotFound => Ok(None),
            other => Err(other),
        },
    }
}

fn parent(pid: u32) -> Result<Option<u32>, PlatformError> {
    let Some(bytes) = read(pid, "stat", 4096)? else {
        return Ok(None);
    };
    let end = bytes
        .iter()
        .rposition(|&byte| byte == b')')
        .ok_or(PlatformError::InvalidFile)?;
    let field = bytes[end + 1..]
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(1)
        .ok_or(PlatformError::InvalidFile)?;
    std::str::from_utf8(field)
        .ok()
        .and_then(|field| field.parse().ok())
        .map(Some)
        .ok_or(PlatformError::InvalidFile)
}

pub(super) fn parents(deadline: Instant) -> Result<Parents, PlatformError> {
    let mut rows = Parents::new();
    for (index, entry) in std::fs::read_dir("/proc")
        .map_err(|_| PlatformError::Io)?
        .enumerate()
    {
        bounded(deadline)?;
        if index >= MAX_PROCESSES {
            return Err(PlatformError::InvalidFile);
        }
        let entry = entry.map_err(|_| PlatformError::Io)?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse() else {
            continue;
        };
        if let Some(parent) = parent(pid)? {
            rows.insert(pid, parent);
        }
    }
    Ok(rows)
}

pub(super) fn confirm_child(
    pid: u32,
    expected: &ProcessIdentity,
) -> Result<Option<ProcessIdentity>, PlatformError> {
    let Some(before) = identity(pid)? else {
        return Ok(None);
    };
    let Some(parent) = parent(pid)? else {
        return Ok(None);
    };
    Ok(confirm(pid, expected, parent)?.filter(|after| *after == before))
}

pub(super) fn arguments(
    identity: &ProcessIdentity,
) -> Result<Option<(Vec<OsString>, usize)>, PlatformError> {
    let Some(raw) = read(identity.pid, "cmdline", MAX_ARG_BYTES)? else {
        return Ok(None);
    };
    if !process_matches(identity)? {
        return Ok(None);
    }
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.last() != Some(&0) {
        return Err(PlatformError::InvalidFile);
    }
    Ok(Some((nul_args(&raw), raw.len())))
}

pub(super) fn image_matches(
    identity: &ProcessIdentity,
    expected: &Path,
) -> Result<bool, PlatformError> {
    use std::os::unix::fs::MetadataExt;
    let executable = std::fs::metadata(format!("/proc/{}/exe", identity.pid));
    let expected = std::fs::metadata(expected).map_err(|_| PlatformError::Io)?;
    let observed = match executable {
        Ok(metadata) => metadata,
        Err(error) => match super::super::proc_stat_error(&error) {
            PlatformError::NotFound => return Ok(false),
            error => return Err(error),
        },
    };
    Ok(process_matches(identity)?
        && observed.dev() == expected.dev()
        && observed.ino() == expected.ino())
}
