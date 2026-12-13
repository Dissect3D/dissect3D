"""Single-use start gate and runtime device identity check.

A gated launch names one inherited pipe in DISSECT3D_WORKER_GATE. The worker
waits there before any driver, adapter or child work. The engine writes
``d3d-gate/1 open`` (optionally `` device=<id>``) and a newline only after the
launch identity is durably recorded, then closes it. End-of-file without that
message means "never start". The expected device never travels in the
environment or arguments, and failure messages omit it.
"""

import ctypes
import ntpath
import os
import re
import stat
import sys
from pathlib import PurePosixPath, PureWindowsPath

from .protocol import adopt

GATE_ENV = "DISSECT3D_WORKER_GATE"
GATE_OPEN = b"d3d-gate/1 open"
GATE_BYTES = 128
_DEVICE = re.compile(rb"[A-Za-z0-9-]{1,96}")
_UUID = re.compile(r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_CUDA_SONAME = "libcuda.so.1"
_CUDA_VERSIONED_NAME = re.compile(r"libcuda\.so\.[0-9]+(?:\.[0-9]+)+")

# Settings that select or reorder CUDA devices; a grant replaces them all.
DEVICE_SELECTION = ("CUDA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER", "NVIDIA_VISIBLE_DEVICES")


class StartGateError(RuntimeError):
    """The gate closed without the open message, or carried a bad one."""


class DeviceVerificationError(RuntimeError):
    """The visible device is not the granted one. Never names a device."""


def wait_start_gate(environ):
    """Block until the gate opens. Returns ``(gated, expected_device)``."""
    value = environ.pop(GATE_ENV, None)
    if value is None:
        return False, None
    with adopt(value, "rb") as stream:
        message = stream.read(GATE_BYTES + 1)
    return True, parse_start_gate(message)


def parse_start_gate(message):
    if len(message) > GATE_BYTES or not message.endswith(b"\n"):
        raise StartGateError("start gate closed")
    line = message[:-1]
    if line == GATE_OPEN:
        return None
    prefix = GATE_OPEN + b" device="
    device = line[len(prefix):]
    if not line.startswith(prefix) or not _DEVICE.fullmatch(device):
        raise StartGateError("invalid start gate message")
    return device.decode("ascii")


def bind_granted_device(environ, expected):
    """Make the granted GPU the only visible CUDA device, logical device 0.

    Client or ambient selection settings are removed first, so neither can
    widen or redirect the grant.
    """
    if _UUID.fullmatch(expected.lower().replace("gpu-", "GPU-", 1)) is None:
        raise DeviceVerificationError("invalid granted device")
    for name in DEVICE_SELECTION:
        environ.pop(name, None)
    environ["CUDA_DEVICE_ORDER"] = "PCI_BUS_ID"
    environ["CUDA_VISIBLE_DEVICES"] = expected


def verify_granted_device(expected, visible_uuid):
    """Reject unless logical device 0 reports exactly the granted UUID.

    ``visible_uuid`` returns that device's ``GPU-<uuid>`` or None; it runs
    after binding and before any adapter code.
    """
    try:
        observed = visible_uuid()
    except Exception:
        observed = None
    if not isinstance(observed, str) or observed.lower() != expected.lower():
        raise DeviceVerificationError("granted device verification failed")


def _load_windows_cuda_driver():
    kernel = ctypes.WinDLL("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    system_directory = kernel.GetSystemDirectoryW
    system_directory.argtypes = (ctypes.c_wchar_p, ctypes.c_uint)
    system_directory.restype = ctypes.c_uint
    module_path = kernel.GetModuleFileNameW
    module_path.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint)
    module_path.restype = ctypes.c_uint

    path_buffer = ctypes.create_unicode_buffer(32768)
    if not 0 < system_directory(path_buffer, len(path_buffer)) < len(path_buffer):
        return None
    directory = PureWindowsPath(path_buffer.value)
    if not directory.is_absolute():
        return None
    expected_path = str(directory / "nvcuda.dll")
    driver = ctypes.WinDLL(expected_path, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    if not 0 < module_path(driver._handle, path_buffer, len(path_buffer)) < len(path_buffer):
        return None
    if ntpath.normcase(path_buffer.value) != ntpath.normcase(expected_path):
        return None
    return driver


def _load_linux_cuda_driver():
    host = os.uname()
    release = host.release.lower()
    if release.endswith("-microsoft-standard-wsl2"):
        directory = PurePosixPath("/usr/lib/wsl/lib")
    elif host.machine == "x86_64" and "microsoft" not in release:
        directory = PurePosixPath("/usr/lib/x86_64-linux-gnu")
    else:
        return None

    # Check each parent before following it or inspecting the driver.
    for parent in (*reversed(directory.parents), directory):
        info = os.lstat(str(parent))
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
            return None

    path = directory / _CUDA_SONAME
    info = os.lstat(str(path))
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(str(path))
        if info.st_uid != 0 or _CUDA_VERSIONED_NAME.fullmatch(target) is None:
            return None
        path = directory / target
        info = os.lstat(str(path))
    if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
        return None
    return ctypes.CDLL(str(path))


def _load_cuda_driver():
    try:
        if sys.platform == "win32":
            return _load_windows_cuda_driver()
        if sys.platform == "linux":
            return _load_linux_cuda_driver()
    except OSError:
        return None
    return None


def cuda_driver_visible_uuid():
    """Logical device 0's UUID through the native CUDA driver API, or None."""
    driver = _load_cuda_driver()
    if driver is None or driver.cuInit(0) != 0:
        return None
    device = ctypes.c_int()
    count = ctypes.c_int()
    if (driver.cuDeviceGetCount(ctypes.byref(count)) != 0 or count.value != 1
            or driver.cuDeviceGet(ctypes.byref(device), 0) != 0):
        return None
    raw = (ctypes.c_ubyte * 16)()
    query = getattr(driver, "cuDeviceGetUuid_v2", None) or driver.cuDeviceGetUuid
    if query(raw, device) != 0:
        return None
    text = bytes(raw).hex()
    return f"GPU-{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"
