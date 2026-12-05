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


class Job:
    def __init__(self):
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
        if not _close(self.handle):
            raise c.WinError(c.get_last_error())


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
