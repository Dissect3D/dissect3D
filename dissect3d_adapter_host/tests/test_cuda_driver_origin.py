import os
import stat
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from dissect3d_adapter_host import gate
from dissect3d_adapter_host.tests.test_cuda_gate import GRANTED_DEVICE, cuda_driver


_SYSTEM_DIRECTORY = r"R:\Windows\System32"
_SYSTEM_DRIVER = _SYSTEM_DIRECTORY + r"\nvcuda.dll"
_LINUX_DIRECTORY = "/usr/lib/x86_64-linux-gnu"
_WSL_DIRECTORY = "/usr/lib/wsl/lib"
_SONAME = "libcuda.so.1"
_DRIVER_FILE = "libcuda.so.550.144.03"
_LINUX_DRIVER = f"{_LINUX_DIRECTORY}/{_SONAME}"
_WSL_DRIVER = f"{_WSL_DIRECTORY}/{_SONAME}"
_LINUX_TARGET = f"{_LINUX_DIRECTORY}/{_DRIVER_FILE}"
_DIRECTORY = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
_FILE = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
_LINK = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)


def write_windows_path(path):
    def write(buffer, size):
        buffer.value = path
        return len(path)
    return write


@contextmanager
def windows_loader(driver, mapped_path):
    kernel = Mock()
    kernel.GetSystemDirectoryW.side_effect = write_windows_path(_SYSTEM_DIRECTORY)
    get_module_path = write_windows_path(mapped_path)
    kernel.GetModuleFileNameW.side_effect = (
        lambda handle, buffer, size: get_module_path(buffer, size)
    )
    with (patch.object(sys, "platform", "win32"),
          patch.object(gate.ctypes, "WinDLL", side_effect=[kernel, driver], create=True) as load,
          patch.object(gate.ctypes, "CDLL", return_value=driver) as bare_load):
        yield load, bare_load


@contextmanager
def linux_loader(driver, files, *, release="6.8.0-51-generic", link=_DRIVER_FILE):
    def inspect(path):
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]

    with (patch.object(sys, "platform", "linux"),
          patch.object(gate.os, "uname", return_value=SimpleNamespace(
              release=release, machine="x86_64"
          ), create=True),
          patch.object(gate.os, "lstat", side_effect=inspect),
          patch.object(gate.os, "readlink", return_value=link),
          patch.object(gate.ctypes, "CDLL", return_value=driver) as load):
        yield load


class CudaDriverOriginTests(unittest.TestCase):
    def assert_refused(self, driver):
        with self.assertRaisesRegex(gate.DeviceVerificationError,
                                    "^granted device verification failed$"):
            gate.verify_granted_device(GRANTED_DEVICE, gate.cuda_driver_visible_uuid)
        driver.cuInit.assert_not_called()

    def test_windows_uses_system_api_and_restricted_absolute_load(self):
        driver = cuda_driver(1)
        driver._handle = 123
        with (windows_loader(driver, _SYSTEM_DRIVER.lower()) as (load, bare_load),
              patch.dict(os.environ, {"SystemRoot": r"X:\Untrusted", "PATH": r"X:\Untrusted"})):
            self.assertEqual(gate.cuda_driver_visible_uuid(), GRANTED_DEVICE)
        self.assertEqual(load.call_args_list, [
            call("kernel32.dll", winmode=0x0800),
            call(_SYSTEM_DRIVER, winmode=0x0800),
        ])
        bare_load.assert_not_called()

    def test_windows_refuses_unexpected_mapped_origin(self):
        driver = cuda_driver(1)
        driver._handle = 123
        with windows_loader(driver, r"X:\Untrusted\nvcuda.dll"):
            self.assert_refused(driver)

    def test_linux_loads_root_owned_packaged_target_by_absolute_path(self):
        driver = cuda_driver(1)
        files = dict.fromkeys(("/", "/usr", "/usr/lib", _LINUX_DIRECTORY), _DIRECTORY)
        files.update({_LINUX_DRIVER: _LINK, _LINUX_TARGET: _FILE})
        with (linux_loader(driver, files) as load,
              patch.dict(os.environ, {"LD_LIBRARY_PATH": "/untrusted"})):
            self.assertEqual(gate.cuda_driver_visible_uuid(), GRANTED_DEVICE)
        load.assert_called_once_with(_LINUX_TARGET)

    def test_linux_refuses_when_no_system_library_exists(self):
        driver = cuda_driver(1)
        files = dict.fromkeys(("/", "/usr", "/usr/lib", _LINUX_DIRECTORY), _DIRECTORY)
        with linux_loader(driver, files) as load:
            self.assert_refused(driver)
        load.assert_not_called()

    def test_linux_refuses_untrusted_components_before_loading(self):
        trusted = dict.fromkeys(("/", "/usr", "/usr/lib", _LINUX_DIRECTORY), _DIRECTORY)
        trusted.update({_LINUX_DRIVER: _LINK, _LINUX_TARGET: _FILE})
        for path, metadata in (
            ("/usr/lib", SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0)),
            (_LINUX_DIRECTORY, _LINK),
            (_LINUX_TARGET, SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=1000)),
            (_LINUX_TARGET, SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_uid=0)),
            (_LINUX_TARGET, SimpleNamespace(st_mode=stat.S_IFIFO | 0o644, st_uid=0)),
        ):
            with self.subTest(path=path, metadata=metadata):
                driver = cuda_driver(1)
                with linux_loader(driver, {**trusted, path: metadata}) as load:
                    self.assert_refused(driver)
                load.assert_not_called()

    def test_linux_refuses_symlink_escape_or_loop_before_loading(self):
        driver = cuda_driver(1)
        files = dict.fromkeys(("/", "/usr", "/usr/lib", _LINUX_DIRECTORY), _DIRECTORY)
        files.update({_LINUX_DRIVER: _LINK, "/untrusted/libcuda.so.1": _FILE})
        for target in ("/untrusted/libcuda.so.1", "../libcuda.so.1", _SONAME):
            with self.subTest(target=target):
                with linux_loader(driver, files, link=target) as load:
                    self.assert_refused(driver)
                load.assert_not_called()

    def test_wsl2_loads_only_the_projected_driver(self):
        driver = cuda_driver(1)
        files = dict.fromkeys(
            ("/", "/usr", "/usr/lib", _LINUX_DIRECTORY, "/usr/lib/wsl", _WSL_DIRECTORY),
            _DIRECTORY,
        )
        files.update({_LINUX_DRIVER: _FILE, _WSL_DRIVER: _FILE})
        release = "6.6.87.2-microsoft-standard-WSL2"
        with linux_loader(driver, files, release=release) as load:
            self.assertEqual(gate.cuda_driver_visible_uuid(), GRANTED_DEVICE)
        load.assert_called_once_with(_WSL_DRIVER)

        driver = cuda_driver(1)
        del files[_WSL_DRIVER]
        with linux_loader(driver, files, release=release) as load:
            self.assert_refused(driver)
        load.assert_not_called()

    def test_other_platform_has_no_cuda_driver_search(self):
        driver = cuda_driver(1)
        with (patch.object(sys, "platform", "darwin"),
              patch.object(gate.ctypes, "CDLL", return_value=driver) as load):
            self.assert_refused(driver)
        load.assert_not_called()
