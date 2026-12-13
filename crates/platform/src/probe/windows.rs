//! Windows probe launch: a private kill-on-close Job Object assigned
//! atomically at `CreateProcessW` (`PROC_THREAD_ATTRIBUTE_JOB_LIST` with a
//! suspended, windowless start), with separate stdout and stderr pipes and
//! optional private stdin.
#[cfg(test)]
use super::shutdown_regressions::{FailureAt, inject_failure};
use super::{
    CANCELLATION_POLL, Cancellation, Capture, Cleanup, ProbeCommand, ProbeError, ProbeExitStatus,
    ProbeOutput, ProbeRunError,
};
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::{JobObjects::*, Pipes::CreatePipe, Threading::*};

/// One anonymous pipe, with both ends initially non-inheritable.
fn pipe() -> Result<(OwnedHandle, OwnedHandle), ProbeError> {
    let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: CreatePipe writes two new handles on success; null attributes
    // make them non-inheritable.
    if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 65_536) } == 0 {
        return Err(ProbeError::IoFailed(io::Error::last_os_error()));
    }
    // SAFETY: a successful CreatePipe transfers both unique handles to us.
    let (read, write) = unsafe {
        (
            OwnedHandle::from_raw_handle(read.cast()),
            OwnedHandle::from_raw_handle(write.cast()),
        )
    };
    Ok((read, write))
}

fn start_input(pipe: OwnedHandle, bytes: Vec<u8>) -> Result<Receiver<io::Result<()>>, ProbeError> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("d3d-probe-stdin".into())
        .spawn(move || {
            // Only the contained job owns the read end, so terminating the
            // job releases a blocked write. Close our end before reporting.
            let result = File::from(pipe).write_all(&bytes);
            let _ = send.send(result);
        })
        .map_err(ProbeError::IoFailed)?;
    Ok(receive)
}

/// A private, unnamed, non-inheritable job that kills every member when its
/// last handle (this one) closes, including on any early return.
fn private_job() -> Result<OwnedHandle, ProbeError> {
    let failed = || ProbeError::ContainmentFailed("probe job object could not be created");
    let descriptor = crate::windows::private_descriptor().map_err(|_| failed())?;
    let security = crate::windows::private_security_attributes(&descriptor);
    // SAFETY: `security` references the live `descriptor` above and a null
    // name creates an unnamed job object.
    let raw = unsafe { CreateJobObjectW(&security, std::ptr::null()) };
    if raw.is_null() {
        return Err(failed());
    }
    // SAFETY: CreateJobObjectW succeeded and returned a unique non-null handle.
    let job = unsafe { OwnedHandle::from_raw_handle(raw.cast()) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `raw` is the live job handle owned by `job`, and `&limits` points
    // to an initialized struct whose exact byte size is passed.
    if unsafe {
        SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(failed());
    }
    Ok(job)
}

/// An initialized two-entry process/thread attribute list. The backing buffer
/// is owned here, so it outlives the list it holds.
struct Attributes {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _memory: Vec<usize>,
}

impl Attributes {
    fn new() -> Result<Self, ProbeError> {
        let restricted = || ProbeError::ContainmentFailed("probe launch attributes were refused");
        let mut size = 0usize;
        // SAFETY: a null list queries the required buffer size into `size`.
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size);
        }
        if size == 0 {
            return Err(restricted());
        }
        // The opaque list requires pointer alignment, not Vec<u8> alignment.
        let mut memory = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        let list = memory.as_mut_ptr().cast();
        // SAFETY: `list` points to a pointer-aligned buffer of at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) } == 0 {
            return Err(restricted());
        }
        Ok(Self {
            list,
            _memory: memory,
        })
    }

    /// Adds one attribute whose value is the `values` slice.
    fn update(&mut self, attribute: u32, values: &[HANDLE]) -> Result<(), ProbeError> {
        // SAFETY: `self.list` is initialized; the caller keeps `values` alive
        // until after CreateProcessW and this list's deletion.
        if unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute as usize,
                values.as_ptr().cast(),
                std::mem::size_of_val(values),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(ProbeError::ContainmentFailed(
                "probe launch attributes were refused",
            ));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: `self.list` was initialized by InitializeProcThreadAttributeList
        // and its backing memory is still owned by `self`.
        unsafe {
            DeleteProcThreadAttributeList(self.list);
        }
    }
}

fn command_line(command: &ProbeCommand) -> Result<Vec<u16>, ProbeError> {
    let unquotable = |_| ProbeError::InvalidCommand("probe argument cannot be quoted");
    let mut line =
        crate::windows::quote_argument(command.executable.as_os_str()).map_err(unquotable)?;
    for argument in &command.args {
        line.push(b' ' as u16);
        line.extend(crate::windows::quote_argument(argument).map_err(unquotable)?);
    }
    line.push(0);
    Ok(line)
}

/// A sorted, double-NUL-terminated UTF-16 environment block of exactly `env`.
fn environment_block(command: &ProbeCommand) -> Vec<u16> {
    let mut entries: Vec<_> = command.env.iter().collect();
    entries.sort_by_key(|(key, _)| key.to_string_lossy().to_uppercase());
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(key.encode_wide());
        block.push(b'=' as u16);
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    if block.len() == 1 {
        block.push(0);
    }
    block
}

pub(super) fn run(
    command: &ProbeCommand,
    deadline: Instant,
    shutdown: Cancellation<'_>,
    input: Option<Vec<u8>>,
) -> Result<ProbeOutput, ProbeRunError> {
    let mut child_created = false;
    run_inner(command, deadline, shutdown, input, &mut child_created).map_err(|error| {
        ProbeRunError {
            error,
            cleanup_confirmed: !child_created,
        }
    })
}

fn run_inner(
    command: &ProbeCommand,
    deadline: Instant,
    shutdown: Cancellation<'_>,
    input: Option<Vec<u8>>,
    child_created: &mut bool,
) -> Result<ProbeOutput, ProbeError> {
    #[cfg(test)]
    inject_failure(FailureAt::JobSetup)?;
    let job = private_job()?;
    let (stdout, child_stdout) = pipe()?;
    let (stderr, child_stderr) = pipe()?;
    let stdin = input
        .map(|bytes| pipe().map(|(read, write)| (read, write, bytes)))
        .transpose()?;
    let mut inherited: Vec<HANDLE> = vec![
        child_stdout.as_raw_handle().cast(),
        child_stderr.as_raw_handle().cast(),
    ];
    if let Some((child_stdin, _, _)) = &stdin {
        inherited.push(child_stdin.as_raw_handle().cast());
    }
    let jobs: [HANDLE; 1] = [job.as_raw_handle().cast()];
    let mut attributes = Attributes::new()?;
    attributes.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    // Inherit only the child ends. Probes without input keep absent stdin.
    attributes.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)?;

    let application: Vec<u16> = command
        .executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut arguments = command_line(command)?;
    let environment = environment_block(command);
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of_val(&startup) as u32;
    startup.lpAttributeList = attributes.list;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited.get(2).copied().unwrap_or(std::ptr::null_mut());
    startup.StartupInfo.hStdOutput = inherited[0];
    startup.StartupInfo.hStdError = inherited[1];
    for &handle in &inherited {
        // SAFETY: each value is a live pipe end owned above. The handle list
        // limits inheritance to this launch.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(ProbeError::IoFailed(io::Error::last_os_error()));
        }
    }
    #[cfg(test)]
    inject_failure(FailureAt::BeforeCreate)?;
    let mut process = PROCESS_INFORMATION::default();
    // Job assignment is atomic with creation and precedes any child
    // instruction; the suspended start is an additional ownership gate.
    // SAFETY: `application`, `arguments`, and `environment` are NUL-terminated
    // UTF-16 buffers, `startup` carries the initialized attribute list whose
    // values (`jobs`, `inherited`) are live, and `process` is a writable
    // out-parameter.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            arguments.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            std::ptr::null(),
            &startup.StartupInfo,
            &mut process,
        )
    };
    *child_created = created != 0;
    let launch_error = io::Error::last_os_error();
    // The child (if any) holds its own copies; closing ours lets end of file
    // reach the readers once every member has exited.
    drop((child_stdout, child_stderr, attributes));
    if created == 0 {
        return Err(ProbeError::SpawnFailed(launch_error));
    }
    // SAFETY: CreateProcessW succeeded and transferred a unique process handle.
    let child = unsafe { OwnedHandle::from_raw_handle(process.hProcess.cast()) };
    // SAFETY: CreateProcessW succeeded and transferred a unique thread handle.
    let thread = unsafe { OwnedHandle::from_raw_handle(process.hThread.cast()) };
    // From here every early return drops `job`, killing the whole tree.
    #[cfg(test)]
    inject_failure(FailureAt::AfterCreate)?;
    let capture = Capture::start(
        File::from(stdout),
        command.max_stdout_bytes,
        File::from(stderr),
        command.max_stderr_bytes,
    )?;
    let input = stdin
        .map(|(child_stdin, writer, bytes)| {
            drop(child_stdin);
            start_input(writer, bytes)
        })
        .transpose()?;
    // SAFETY: `thread` is the live primary thread handle of the suspended child.
    if unsafe { ResumeThread(thread.as_raw_handle().cast()) } == u32::MAX {
        return Err(ProbeError::IoFailed(io::Error::last_os_error()));
    }
    drop(thread);

    let exit = wait_exit(&child, deadline, shutdown)?;
    let cleanup = Cleanup::new(shutdown);
    let cleanup_confirmed = terminate(&job, &child, &cleanup);
    drop(job);
    let cleanup = cleanup.next_phase();
    let ((stdout, stdout_truncated), (stderr, stderr_truncated)) = capture.finish(&cleanup)?;
    if let Some(input) = input {
        let result = cleanup.wait(&input).map_err(|_| {
            ProbeError::ContainmentFailed("probe input writer stopped or stayed open")
        })?;
        if cleanup_confirmed && exit == Some(0) {
            result.map_err(ProbeError::IoFailed)?;
        }
    }
    Ok(ProbeOutput {
        status: exit.map_or(ProbeExitStatus::TimedOut, ProbeExitStatus::Exited),
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
        cleanup_confirmed,
    })
}

/// The direct child's exit code, or `None` when the deadline expired first.
fn wait_exit(
    child: &OwnedHandle,
    deadline: Instant,
    shutdown: Cancellation<'_>,
) -> Result<Option<i32>, ProbeError> {
    let handle: HANDLE = child.as_raw_handle().cast();
    loop {
        if shutdown.requested() {
            return Ok(None);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let remaining = if !matches!(shutdown, Cancellation::None) {
            remaining.min(Duration::from_millis(15))
        } else {
            remaining
        };
        // INFINITE is u32::MAX; longer waits loop.
        let millis = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: a bounded wait on the live owned process handle.
        match unsafe { WaitForSingleObject(handle, millis) } {
            WAIT_OBJECT_0 => break,
            WAIT_TIMEOUT if Instant::now() >= deadline => return Ok(None),
            WAIT_TIMEOUT => continue,
            _ => return Err(ProbeError::IoFailed(io::Error::last_os_error())),
        }
    }
    let mut code = 0u32;
    // SAFETY: `handle` is a live process handle and `code` a valid out-pointer.
    if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
        return Err(ProbeError::IoFailed(io::Error::last_os_error()));
    }
    // NTSTATUS-style codes keep their bit pattern.
    Ok(Some(code as i32))
}

/// Terminates every job member and confirms the job is empty and the direct
/// child signaled, within the shared cleanup deadline. Termination is repeated while members
/// remain, so a process created during termination is also killed.
fn terminate(job: &OwnedHandle, child: &OwnedHandle, cleanup: &Cleanup<'_>) -> bool {
    let job: HANDLE = job.as_raw_handle().cast();
    loop {
        // SAFETY: `job` is a live owned job handle with termination rights.
        let terminated = unsafe { TerminateJobObject(job, 1) } != 0;
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: `job` is a live owned job handle and `&mut info` is a
        // writable buffer of the exact struct size.
        let queried = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
                std::ptr::null_mut(),
            )
        } != 0;
        // SAFETY: a zero-timeout wait on the live owned process handle.
        let exited =
            unsafe { WaitForSingleObject(child.as_raw_handle().cast(), 0) } == WAIT_OBJECT_0;
        if terminated && queried && info.ActiveProcesses == 0 && exited {
            return true;
        }
        let remaining = cleanup.remaining();
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(CANCELLATION_POLL));
    }
}
