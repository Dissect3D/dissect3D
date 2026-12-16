use super::*;

fn parent(pid: u32) -> Result<Option<u32>, PlatformError> {
    // SAFETY: proc_pidinfo writes at most the supplied record size.
    let mut record: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let count = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut record as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if count == size && record.pbi_pid == pid {
        return Ok(Some(record.pbi_ppid));
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    if matches!(errno, Some(libc::ESRCH | libc::EPERM | libc::EACCES)) {
        return Ok(None);
    }
    Err(PlatformError::Io)
}

pub(super) fn parents(deadline: Instant) -> Result<Parents, PlatformError> {
    let mut pids = vec![0_i32; MAX_PROCESSES];
    // SAFETY: pids is writable for the supplied number of bytes.
    let count =
        unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * 4) as i32) };
    if count <= 0 || count as usize >= pids.len() {
        return Err(PlatformError::Io);
    }
    let mut rows = Parents::new();
    for &pid in &pids[..count as usize] {
        bounded(deadline)?;
        if pid > 0
            && let Some(parent) = parent(pid as u32)?
        {
            rows.insert(pid as u32, parent);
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
    let mut raw = vec![0; MAX_ARG_BYTES];
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, identity.pid as i32];
    let mut size = raw.len();
    // SAFETY: the read-only sysctl writes at most size bytes into raw.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            raw.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if !process_matches(identity)? {
        return Ok(None);
    }
    if status != 0 || !(5..=raw.len()).contains(&size) {
        return Err(PlatformError::Io);
    }
    let argc = i32::from_ne_bytes(
        raw[..4]
            .try_into()
            .map_err(|_| PlatformError::InvalidFile)?,
    );
    let bytes = &raw[4..size];
    let prefix_end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(PlatformError::InvalidFile)?;
    let rest = &bytes[prefix_end + 1..]; // Executable path prefix is separate from argv.
    let Some(begin) = rest.iter().position(|&byte| byte != 0) else {
        return Err(PlatformError::InvalidFile);
    };
    let rest = &rest[begin..];
    let argc = usize::try_from(argc).map_err(|_| PlatformError::InvalidFile)?;
    if argc == 0 || argc > 4096 {
        return Err(PlatformError::InvalidFile);
    }
    let end = rest
        .iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == 0)
        .nth(argc - 1)
        .map(|(end, _)| end + 1)
        .ok_or(PlatformError::InvalidFile)?;
    Ok(Some((nul_args(&rest[..end]), size)))
}

pub(super) fn image_matches(
    identity: &ProcessIdentity,
    expected: &Path,
) -> Result<bool, PlatformError> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes the image path into the bounded byte buffer.
    let length = unsafe {
        libc::proc_pidpath(
            identity.pid as i32,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
        )
    };
    if !process_matches(identity)? {
        return Ok(false);
    }
    if length <= 0 || length as usize > bytes.len() {
        return Err(PlatformError::Io);
    }
    let path = Path::new(OsStr::from_bytes(
        bytes[..length as usize]
            .strip_suffix(&[0])
            .unwrap_or(&bytes[..length as usize]),
    ));
    Ok(path.canonicalize().map_err(|_| PlatformError::Io)?
        == expected.canonicalize().map_err(|_| PlatformError::Io)?)
}
