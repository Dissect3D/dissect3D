"""Direct diagnostic teardown under native faults."""

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dissect3d_conformance import harness


@unittest.skipUnless(sys.platform == "win32", "Windows Job Object")
class WindowsCloseTests(unittest.TestCase):
    def setUp(self):
        from dissect3d_conformance.windows_job import Job

        self.native = sys.modules[Job.__module__]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        probe = root / "slow_reader.py"
        probe.write_text("import time\nprint('{}', flush=True)\ntime.sleep(8)\n", encoding="utf-8")
        target = SimpleNamespace(package_dir=root, module="unused", adapter_class="Unused",
                                 adapter_sha256="unused", verified_module_path=lambda _: probe)
        with patch.object(harness, "ADAPTER_HOST_MODULE", probe.stem), patch.object(
                sys, "path", [directory.name, *sys.path]):
            self.host = harness.DirectHost(sys.executable, target, "unused", root)
        self.addCleanup(self.cleanup_host)
        self.assertEqual(self.host.read(), {})

    def cleanup_host(self):
        try:
            self.host.close()
        except harness.HarnessError:
            pass
        self.host.process.wait(timeout=2)

    def fault(self, name, value):
        job = self.host._scope.job
        started = time.monotonic()
        with patch.object(self.native, name, return_value=value, create=True) as fault:
            with self.assertRaisesRegex(harness.HarnessError, "process"):
                self.host.close()
            self.assertTrue(fault.called)
        with self.assertRaisesRegex(harness.HarnessError, "process"):
            self.host.close()
        self.assertLess(time.monotonic() - started, 1.3)
        self.assertIsNone(job.handle)
        self.host.process.wait(timeout=2)

    def test_wait_never_signals(self):
        self.fault("_wait", 258)

    def test_wait_failed(self):
        self.fault("_wait", 0xffffffff)

    def test_no_accounting(self):
        query = self.native._query
        classes = []

        def no_accounting(job, kind, *args):
            classes.append(kind)
            return 0 if kind == 1 else query(job, kind, *args)

        with patch.object(self.native, "_query", no_accounting):
            with self.assertRaisesRegex(harness.HarnessError, "process"):
                self.host.close()
        self.assertIn(1, classes)

    def test_job_release_failure_preserves_failure_and_retries_cleanup(self):
        job = self.host._scope.job
        owned = job.handle
        close = self.native._close
        calls = []

        def fail_once(handle):
            if handle == owned:
                calls.append(handle)
                if len(calls) == 1:
                    return 0
            return close(handle)

        try:
            with patch.object(self.native, "_terminate", return_value=0), patch.object(
                    self.native, "_close", fail_once):
                with self.assertRaises(harness.HarnessError):
                    self.host.close()
            self.assertEqual(len(calls), 2)
            self.assertIsNone(job.handle)
            with self.assertRaises(harness.HarnessError):
                self.host.close()
        finally:
            if len(calls) == 1:
                close(owned)

    def test_active_job_despite_signaled_member(self):
        self.fault("_active_processes", 1)

    def test_member_release_failure_cannot_report_success(self):
        job = self.host._scope.job
        close = self.native._close
        failed = []

        def fail_once(handle):
            if handle in job._members and not failed:
                failed.append(handle)
                return 0
            return close(handle)

        with patch.object(self.native, "_close", fail_once):
            with self.assertRaises(harness.HarnessError):
                self.host.close()
        self.assertTrue(failed)
        self.assertFalse(job._members)
        self.assertIsNone(job.handle)
        with self.assertRaises(harness.HarnessError):
            self.host.close()

    def test_blocked_command_writer(self):
        process = self.host.process
        entered = threading.Event()

        def write():
            entered.set()
            try:
                process.stdin.write(b"x" * 1048576)
                process.stdin.flush()
            except OSError:
                pass

        writer = self.host._writer = threading.Thread(target=write, daemon=True)
        writer.start()
        self.assertTrue(entered.wait(timeout=1))
        self.assertTrue(writer.is_alive())
        started = time.monotonic()
        self.host.close()
        self.assertLess(time.monotonic() - started, 1.25)
        self.assertFalse(writer.is_alive())
        self.assertTrue(process.stdin.closed)
        self.assertTrue(process.stdout.closed)
