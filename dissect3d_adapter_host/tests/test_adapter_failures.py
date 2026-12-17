"""Exercise adapter failure reports through the real worker's binary pipes."""

import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import indent
from threading import Thread
import unittest


SESSION = "ses_" + "1" * 32
ATTEMPT = {"job_id": "job_" + "2" * 32, "attempt_id": "att_" + "3" * 32}
GRANT = "grt_" + "4" * 32
CANARY = "private-adapter-failure-detail"

ADAPTER = '''
from pathlib import Path
import socket
from dissect3d_adapter_host import AdapterDeviceLostError, AdapterOutOfMemoryError
from dissect3d_adapter_host.context import NetworkDeniedError, OfflineDependencyMissingError
from dissect3d_adapter_host.context import UndeclaredFallbackError

ROOT = Path(__file__).parent
DETAIL = f"private-adapter-failure-detail {{ROOT}}"
PHASE = {phase!r}

def fail(context):
{failure}

if PHASE == "import":
    fail(None)

class Probe:
    def describe(self):
        return dict(adapter_id="probe", adapter_revision="1.0", features=[])

    def validate(self, request, context):
        if PHASE == "validate":
            fail(context)
        return []

    def load(self, resolution, resources, context):
        if PHASE == "load":
            fail(context)
        return dict(loaded=True)

    def execute(self, attempt, context):
        fail(context)

    def release(self, context):
        (ROOT / "released").touch()
        if PHASE == "release":
            fail(context)
        return dict(released=True)
'''


class AdapterFailureTests(unittest.TestCase):
    def test_load_and_execute_send_typed_accelerator_failures(self):
        for phase in ("load", "execute"):
            cases = {
                "out of memory": ("raise AdapterOutOfMemoryError(DETAIL)", "out_of_memory"),
                "device lost": ("raise AdapterDeviceLostError(DETAIL)", "device_lost"),
                "subclass": ("class Lost(AdapterDeviceLostError):\n"
                             "    pass\n"
                             "raise Lost(DETAIL)", "device_lost"),
            }
            for name, (failure, code) in cases.items():
                with self.subTest(phase=phase, case=name):
                    self._exercise(phase, failure, code)

    def test_lookalike_and_ambiguous_errors_stay_generic(self):
        cases = {
            "built-in memory error": 'raise MemoryError("out_of_memory " + DETAIL)',
            "backend-like text": 'raise RuntimeError("device_lost " + DETAIL)',
            "name and code attribute": (
                'class AdapterDeviceLostError(RuntimeError):\n'
                '    code = "device_lost"\n'
                'raise AdapterDeviceLostError(DETAIL)'
            ),
            "wrapped accelerator error": (
                'raise RuntimeError(DETAIL) from AdapterOutOfMemoryError(DETAIL)'
            ),
            "overridden class attribute": (
                'class Lookalike(RuntimeError):\n'
                '    __class__ = AdapterOutOfMemoryError\n'
                'raise Lookalike(DETAIL)'
            ),
            "both types": (
                'class Ambiguous(AdapterOutOfMemoryError, AdapterDeviceLostError):\n'
                '    pass\n'
                'raise Ambiguous(DETAIL)'
            ),
        }
        for phase, code in (("load", "adapter_load_failed"),
                            ("execute", "adapter_execution_failed")):
            for name, failure in cases.items():
                with self.subTest(phase=phase, case=name):
                    self._exercise(phase, failure, code)

    def test_fallback_and_offline_failures_keep_their_codes(self):
        cases = (
            ("undeclared_cpu_fallback", 'context.record_fallback("undeclared-op", DETAIL)'),
            ("offline_dependency_missing", 'raise OfflineDependencyMissingError(DETAIL)'),
            ("network_denied", (
                'try:\n'
                '    socket.create_connection(("127.0.0.1", 1))\n'
                'except NetworkDeniedError:\n'
                '    raise AdapterDeviceLostError(DETAIL)'
            )),
        )
        for phase in ("load", "execute"):
            for code, failure in cases:
                with self.subTest(phase=phase, code=code):
                    self._exercise(phase, failure, code)

    def test_caught_fallback_stays_denied_when_the_hook_raises_another_error(self):
        cases = {
            "typed": "raise AdapterOutOfMemoryError(DETAIL)",
            "generic": "raise RuntimeError(DETAIL)",
            "ambiguous": (
                "class Ambiguous(AdapterOutOfMemoryError, AdapterDeviceLostError):\n"
                "    pass\n"
                "raise Ambiguous(DETAIL)"
            ),
        }
        fallback = (
            'try:\n'
            '    context.record_fallback("undeclared-op", DETAIL)\n'
            'except UndeclaredFallbackError:\n'
        )
        for phase in ("load", "execute"):
            for name, failure in cases.items():
                with self.subTest(phase=phase, replacement=name):
                    self._exercise(phase, fallback + indent(failure, "    "),
                                   "undeclared_cpu_fallback")

    def test_typed_accelerator_error_outside_the_two_hooks_keeps_prior_behavior(self):
        for phase, code in (("import", None), ("validate", "adapter_load_failed"),
                            ("release", None)):
            with self.subTest(phase=phase):
                self._exercise(phase, "raise AdapterOutOfMemoryError(DETAIL)", code)

    def _exercise(self, phase, failure, expected_code):
        checkout = Path(__file__).resolve().parents[2]
        with TemporaryDirectory(prefix="d3d-adapter-failure-test-") as tmp:
            root = Path(tmp)
            (root / "probe.py").write_text(
                ADAPTER.format(phase=phase, failure=indent(failure, "    ")),
                encoding="utf-8",
            )
            resolution = root / "resolution.json"
            resolution.write_text("{}", encoding="utf-8")
            parameters = root / "parameters.json"
            parameters.write_text("{}", encoding="utf-8")
            source = root / "source"
            source.write_bytes(b"input")
            env = {name: value for name, value in os.environ.items()
                   if not name.startswith("DISSECT3D_")}
            env.update(PYTHONPATH=os.pathsep.join((tmp, str(checkout))),
                       DISSECT3D_WORKER_SESSION=SESSION,
                       DISSECT3D_DISALLOW_UNDECLARED_FALLBACK="1",
                       DISSECT3D_NETWORK_DENIED="1", DISSECT3D_PRIVATE_TEST_VALUE=CANARY)
            command = [sys.executable, "-B", "-m", "dissect3d_adapter_host",
                       "--adapter-module", "probe", "--adapter-class", "Probe"]
            with subprocess.Popen(command, cwd=checkout, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
                reports = Queue()

                def read_reports():
                    for _ in range(16):
                        line = worker.stdout.readline(65537)
                        reports.put(line)
                        if not line:
                            break

                reader = Thread(target=read_reports, daemon=True)
                reader.start()

                def send(kind, payload, number, assignment=None):
                    frame = dict(protocol_version="d3d-worker/1", session_id=SESSION,
                                 message_id=f"msg_{number:032x}", command_id=f"cmd_{number:032x}",
                                 kind=kind, payload=payload, **(assignment or {}))
                    worker.stdin.write(json.dumps(frame).encode() + b"\n")
                    worker.stdin.flush()

                def receive(kind):
                    line = reports.get(timeout=10)
                    self.assertTrue(line.endswith(b"\n"), f"expected {kind}, got {line!r}")
                    self.assertFalse(line.endswith(b"\r\n"))
                    self.assertNotIn(CANARY.encode(), line)
                    frame = json.loads(line)
                    self.assertEqual(frame["kind"], kind)
                    self.assertEqual(frame["session_id"], SESSION)
                    self.assertEqual(frame["protocol_version"], "d3d-worker/1")
                    self.assertRegex(frame["message_id"], r"^msg_[0-9a-f]{32}$")
                    return frame

                try:
                    if phase != "import":
                        receive("hello")
                        send("configure", dict(resolution_handle=str(resolution),
                                             features=["release_outcome"],
                                             limits=dict(frame_bytes=65536, buffered_frames=32)), 1)
                        receive("configured")
                        send("load", dict(resolution_handle=str(resolution), grant_id=GRANT),
                             2, ATTEMPT)
                        if phase in ("execute", "release"):
                            receive("loaded")
                        if phase == "execute":
                            inputs = [dict(role="mesh", handle=str(source), byte_length=5,
                                           sha256=hashlib.sha256(b"input").hexdigest())]
                            send("execute", dict(grant_id=GRANT, inputs=inputs,
                                                 output_staging_handle=tmp,
                                                 effective_parameters_handle=str(parameters)),
                                 3, ATTEMPT)
                        if phase == "release":
                            send("shutdown", {"reason": "test_release"}, 3)
                        if expected_code is not None:
                            if phase == "execute":
                                frame = receive("execution_failed")
                                self.assertNotIn("in_reply_to", frame)
                            else:
                                frame = receive("load_failed")
                                self.assertEqual(frame["in_reply_to"], f"cmd_{2:032x}")
                            self.assertEqual({key: frame[key] for key in ATTEMPT}, ATTEMPT)
                            self.assertEqual(frame["payload"], {"code": expected_code})
                    worker.stdin.close()
                    self.assertEqual(worker.wait(timeout=10), 1)
                    self.assertEqual(reports.get(timeout=10), b"", "unexpected worker report")
                    diagnostics = worker.stderr.read()
                    self.assertIn(b'"DISSECT3D_PRIVATE_TEST_VALUE": "[REDACTED]"', diagnostics)
                    self.assertNotIn(CANARY.encode(), diagnostics)
                    self.assertEqual((root / "released").is_file(), phase != "import")
                    if expected_code is None:
                        self.assertIn(b"adapter host failed", diagnostics)
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=10)
                    reader.join(timeout=10)


if __name__ == "__main__":
    unittest.main()
