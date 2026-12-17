"""Windows Job Object owned by the direct conformance runner."""

import ctypes as c
from ctypes import wintypes as w
import time


CREATE_SUSPENDED = 0x0004
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
THREAD_SUSPEND_RESUME = 0x0002
TH32CS_SNAPTHREAD = 0x0004
INVALID_HANDLE_VALUE = c.c_void_p(-1).value
ERROR_NO_MORE_FILES = 18


class BasicLimits(c.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", c.c_int64), ("PerJobUserTimeLimit", c.c_int64),
        ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", c.c_size_t),
        ("MaximumWorkingSetSize", c.c_size_t), ("ActiveProcessLimit", w.DWORD),
        ("Affinity", c.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD),
    ]


class IoCounters(c.Structure):
    _fields_ = [(name, c.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class ExtendedLimits(c.Structure):
    _fields_ = [
        ("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
        ("ProcessMemoryLimit", c.c_size_t), ("JobMemoryLimit", c.c_size_t),
        ("PeakProcessMemoryUsed", c.c_size_t), ("PeakJobMemoryUsed", c.c_size_t),
    ]


class ThreadEntry(c.Structure):
    _fields_ = [
        ("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ThreadID", w.DWORD),
        ("th32OwnerProcessID", w.DWORD), ("tpBasePri", w.LONG),
        ("tpDeltaPri", w.LONG), ("dwFlags", w.DWORD),
    ]


def _winapi(name, result, *params):
    function = getattr(c.WinDLL("kernel32", use_last_error=True), name)
    function.argtypes = params
    function.restype = result
    return function


_create = _winapi("CreateJobObjectW", w.HANDLE, w.LPVOID, w.LPCWSTR)
_set = _winapi("SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD)
_open = _winapi("OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
_assign = _winapi("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
_close = _winapi("CloseHandle", w.BOOL, w.HANDLE)
_snapshot = _winapi("CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
_first = _winapi("Thread32First", w.BOOL, w.HANDLE, c.POINTER(ThreadEntry))
_next = _winapi("Thread32Next", w.BOOL, w.HANDLE, c.POINTER(ThreadEntry))
_open_thread = _winapi("OpenThread", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
_resume = _winapi("ResumeThread", w.DWORD, w.HANDLE)
_query = _winapi("QueryInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD, w.LPVOID)
_terminate = _winapi("TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
_belongs = _winapi("IsProcessInJob", w.BOOL, w.HANDLE, w.HANDLE, c.POINTER(w.BOOL))
_wait = _winapi("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)


class ProcessIds(c.Structure):
    _fields_ = [("assigned", w.DWORD), ("listed", w.DWORD), ("ids", c.c_size_t * 4096)]


class Accounting(c.Structure):
    _fields_ = [("times", c.c_int64 * 4), ("faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("terminated", w.DWORD)]


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("Windows Job exit unconfirmed")
    return left


def _active_processes(job):
    info = Accounting()
    if not _query(job, 1, c.byref(info), c.sizeof(info), None):
        raise c.WinError(c.get_last_error())
    return info.active


def _signaled(handle):
    state = _wait(handle, 0)
    if state == 258:  # WAIT_TIMEOUT
        return False
    if state != 0:
        raise c.WinError(c.get_last_error())
    return True


class Job:
    def __init__(self):
        self._members = []
        self.handle = _create(None, None)
        if not self.handle:
            raise c.WinError(c.get_last_error())
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _set(self.handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, c.byref(limits), c.sizeof(limits)):
            error = c.WinError(c.get_last_error())
            self.close()
            raise error

    def assign(self, pid):
        process = _open(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not process:
            raise c.WinError(c.get_last_error())
        try:
            if not _assign(self.handle, process):
                raise c.WinError(c.get_last_error())
        finally:
            _close(process)

    def close(self):
        # Keep failed releases owned. A cleanup retry cannot turn a fault into success.
        error = None
        for _ in range(2):
            if self.handle:
                if _close(self.handle):
                    self.handle = None
                else:
                    error = c.WinError(c.get_last_error())
            pending = []
            for member in self._members:
                if not _close(member):
                    error = c.WinError(c.get_last_error())
                    pending.append(member)
            self._members = pending
            if not self.handle and not pending:
                break
        if error:
            raise error

    def terminate(self, deadline: float) -> None:
        """Use the worker/windows.rs exit proof while the Job is still owned."""
        _remaining(deadline)
        limits = ExtendedLimits()
        basic = limits.BasicLimitInformation
        # JOB_OBJECT_LIMIT_ACTIVE_PROCESS prevents new children while a member lives.
        basic.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | 0x8
        basic.ActiveProcessLimit = 1
        if not _set(self.handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, c.byref(limits), c.sizeof(limits)):
            raise c.WinError(c.get_last_error())
        self._retain_members(deadline)
        _remaining(deadline)
        if not _terminate(self.handle, 1):
            raise c.WinError(c.get_last_error())
        while True:
            _remaining(deadline)
            active = _active_processes(self.handle)
            _remaining(deadline)
            if not active:
                for member in self._members:
                    _remaining(deadline)
                    if not _signaled(member):
                        break
                else:
                    _remaining(deadline)
                    return
            time.sleep(min(0.005, _remaining(deadline)))

    def _retain_members(self, deadline):
        ids = ProcessIds()
        _remaining(deadline)
        if not _query(self.handle, 3, c.byref(ids), c.sizeof(ids), None):
            raise c.WinError(c.get_last_error())
        _remaining(deadline)
        if ids.assigned != ids.listed or ids.listed > len(ids.ids):
            raise OSError("incomplete Windows Job membership")
        for pid in ids.ids[:ids.listed]:
            _remaining(deadline)
            # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            handle = _open(0x101000, False, pid)
            if not handle:
                error = c.get_last_error()
                if error == 87:  # ERROR_INVALID_PARAMETER, PID already gone
                    continue
                raise c.WinError(error)
            self._members.append(handle)
            _remaining(deadline)
            matched = w.BOOL()
            if not _belongs(handle, self.handle, c.byref(matched)):
                raise c.WinError(c.get_last_error())
            if not matched.value:
                raise OSError("Windows Job member identity lost")


def resume_primary_thread(pid, deadline):
    # Popen closes its primary thread handle. The suspended process has not started any threads.
    snapshot = _snapshot(TH32CS_SNAPTHREAD, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise c.WinError(c.get_last_error())
    try:
        entry = ThreadEntry(dwSize=c.sizeof(ThreadEntry))
        found = _first(snapshot, c.byref(entry))
        thread_id = None
        while found:
            if time.monotonic() >= deadline:
                raise TimeoutError("direct adapter launch deadline expired")
            if entry.th32OwnerProcessID == pid:
                if thread_id is not None:
                    raise OSError("direct adapter launch has more than one primary thread")
                thread_id = entry.th32ThreadID
            entry.dwSize = c.sizeof(ThreadEntry)
            found = _next(snapshot, c.byref(entry))
        error = c.get_last_error()
        if error != ERROR_NO_MORE_FILES:
            raise c.WinError(error)
        if thread_id is None:
            raise OSError("direct adapter launch has no suspended primary thread")
    finally:
        _close(snapshot)
    thread = _open_thread(THREAD_SUSPEND_RESUME, False, thread_id)
    if not thread:
        raise c.WinError(c.get_last_error())
    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("direct adapter launch deadline expired")
        previous = _resume(thread)
        if previous == 0xFFFFFFFF:
            raise c.WinError(c.get_last_error())
        if previous != 1:
            raise OSError("direct adapter primary thread was not suspended exactly once")
    finally:
        _close(thread)
