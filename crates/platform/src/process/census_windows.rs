use super::*;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE, LocalFree, UNICODE_STRING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

pub(super) fn parents(deadline: Instant) -> Result<Parents, PlatformError> {
    // SAFETY: zero selects the current process for the system-wide process snapshot.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(PlatformError::Io);
    }
    // SAFETY: the successful snapshot call returned an owned handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut row = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut rows = Parents::new();
    // SAFETY: row is initialized with the required size and snapshot is live.
    let mut status = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut row) };
    while status != 0 {
        bounded(deadline)?;
        if rows.len() >= MAX_PROCESSES {
            return Err(PlatformError::InvalidFile);
        }
        rows.insert(row.th32ProcessID, row.th32ParentProcessID);
        // SAFETY: same initialized record and live handle used for enumeration.
        status = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut row) };
    }
    // SAFETY: thread-local error from the last failed enumeration.
    if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
        return Err(PlatformError::Io);
    }
    Ok(rows)
}

pub(super) fn confirm_child(
    pid: u32,
    parent: &ProcessIdentity,
) -> Result<Option<ProcessIdentity>, PlatformError> {
    // Windows reports the creating PID for the lifetime of the process.
    // Re-read it with a fresh snapshot to rule out reuse since enumeration.
    let Some(before) = identity(pid)? else {
        return Ok(None);
    };
    let current = parents(Instant::now() + SAMPLE_TIMEOUT)?;
    let Some(&current_parent) = current.get(&pid) else {
        return Ok(None);
    };
    Ok(confirm(pid, parent, current_parent)?.filter(|after| *after == before))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: windows_sys::Win32::Foundation::HANDLE,
        information_class: u32,
        information: *mut std::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

pub(super) fn arguments(
    identity: &ProcessIdentity,
) -> Result<Option<(Vec<OsString>, usize)>, PlatformError> {
    // SAFETY: limited query access, no inheritable handle.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, identity.pid) };
    if process.is_null() {
        return match crate::windows::process_query_error() {
            PlatformError::NotFound => Ok(None),
            error => Err(error),
        };
    }
    // SAFETY: OpenProcess returned an owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    let mut buffer = vec![0_u64; MAX_ARG_BYTES / 8];
    let mut returned = 0;
    // SAFETY: the allocation is aligned for UNICODE_STRING and writable for the full length.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            PROCESS_COMMAND_LINE_INFORMATION,
            buffer.as_mut_ptr().cast(),
            MAX_ARG_BYTES as u32,
            &mut returned,
        )
    };
    if !process_matches(identity)? {
        return Ok(None);
    }
    if status as u32 == 0xc000_010a {
        // The native handle can still be unsignaled while the process tears
        // down and no longer exposes argv. The watcher establishes its exit.
        return Ok(None);
    }
    if status != 0
        || !(std::mem::size_of::<UNICODE_STRING>()..=MAX_ARG_BYTES).contains(&(returned as usize))
    {
        return Err(PlatformError::Io);
    }
    // SAFETY: successful query returned a UNICODE_STRING at the start of the aligned buffer.
    let line = unsafe { &*buffer.as_ptr().cast::<UNICODE_STRING>() };
    let offset = (line.Buffer as usize)
        .checked_sub(buffer.as_ptr() as usize)
        .ok_or(PlatformError::InvalidFile)?;
    let length = usize::from(line.Length);
    if offset % 2 != 0
        || length % 2 != 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > returned as usize)
    {
        return Err(PlatformError::InvalidFile);
    }
    if length == 0 {
        return Ok(None);
    }
    // SAFETY: offset/length were checked against the returned allocation and UTF-16 alignment.
    let mut command = unsafe { std::slice::from_raw_parts(line.Buffer, length / 2) }.to_vec();
    if command.contains(&0) {
        return Err(PlatformError::InvalidFile);
    }
    command.push(0);
    let mut count = 0;
    // SAFETY: command contains a zero-terminated UTF-16 string.
    let args = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    if args.is_null() {
        return Err(PlatformError::Io);
    }
    let argv = (|| {
        if !(1..=4096).contains(&count) {
            return Err(PlatformError::InvalidFile);
        }
        // SAFETY: Windows returned count pointers to zero-terminated strings.
        let pointers = unsafe { std::slice::from_raw_parts(args, count as usize) };
        let mut result = Vec::with_capacity(pointers.len());
        let mut remaining = command.len() + pointers.len();
        for &arg in pointers {
            // SAFETY: each pointer names a Windows-owned zero-terminated UTF-16 string.
            let length = (0..remaining)
                .find(|&index| unsafe { *arg.add(index) } == 0)
                .ok_or(PlatformError::InvalidFile)?;
            // SAFETY: the terminator was found at length.
            let value = unsafe { std::slice::from_raw_parts(arg, length) };
            result.push(OsString::from_wide(value));
            remaining -= length + 1;
        }
        Ok(result)
    })();
    // SAFETY: this is the single allocation returned by CommandLineToArgvW.
    unsafe { LocalFree(args.cast()) };
    Ok(Some((argv?, returned as usize)))
}

pub(super) fn image_matches(
    identity: &ProcessIdentity,
    expected: &Path,
) -> Result<bool, PlatformError> {
    // SAFETY: limited read-only query access to a verified PID.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, identity.pid) };
    if process.is_null() {
        return match crate::windows::process_query_error() {
            PlatformError::NotFound => Ok(false),
            error => Err(error),
        };
    }
    // SAFETY: OpenProcess returned an owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut path = vec![0; 32_768];
    let mut length = path.len() as u32;
    // SAFETY: the mutable buffer and length meet QueryFullProcessImageNameW's contract.
    let result = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length)
    };
    if !process_matches(identity)? {
        return Ok(false);
    }
    if result == 0 || length == 0 || length as usize >= path.len() {
        return Err(PlatformError::Io);
    }
    let observed = PathBuf::from(OsString::from_wide(&path[..length as usize]));
    Ok(observed.canonicalize().map_err(|_| PlatformError::Io)?
        == expected.canonicalize().map_err(|_| PlatformError::Io)?)
}
