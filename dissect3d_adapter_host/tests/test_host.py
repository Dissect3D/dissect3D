import hashlib
import io
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dissect3d_adapter_host.context import (
    AdapterContext, NetworkDeniedError, UndeclaredFallbackError,
    diagnostic_environment, deny_network,
)
from dissect3d_adapter_host.host import (
    _check_command, _execute, _load_adapter_module, compute_host_build_sha256,
)
from dissect3d_adapter_host.protocol import read_frame


class HostTests(unittest.TestCase):
    def test_frame_bounds_and_json(self):
        self.assertEqual(read_frame(io.BytesIO(b'{}' + b' ' * 65533 + b'\n')), {})
        for frame in (b'{}' + b' ' * 65534 + b'\n', b'{}', b'\xff\n',
                      b'{"a":1,"a":2}\n', b'{"a":NaN}\n', b'{"a":1e999}\n'):
            with self.subTest(prefix=frame[:20], length=len(frame)):
                with self.assertRaises(ValueError):
                    read_frame(io.BytesIO(frame))

    def test_build_digest(self):
        root = Path(__file__).resolve().parents[1]
        files = sorted(root.glob("*.py"))
        expected = b"".join(
            path.name.encode() + b"\n" + path.read_bytes() + b"\n"
            for path in files
        )
        self.assertEqual(compute_host_build_sha256(), hashlib.sha256(expected).hexdigest())

    def test_loads_exact_declared_source_with_relative_imports(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules):
            package = Path(tmp) / "declared_probe"
            package.mkdir()
            (package / "__init__.py").write_bytes(b"from . import entrypoint\n")
            (package / "helpers.py").write_bytes(b"VALUE = 'from package'\n")
            entrypoint = package / "entrypoint.py"
            source = b"from .helpers import VALUE\n"
            entrypoint.write_bytes(source)
            digest = hashlib.sha256(source).hexdigest()
            with self.assertRaisesRegex(ValueError, "adapter source digest"):
                _load_adapter_module("declared_probe.entrypoint", entrypoint, "0" * 64)
            self.assertNotIn("declared_probe.entrypoint", sys.modules)
            loaded = _load_adapter_module("declared_probe.entrypoint", entrypoint, digest)
            self.assertEqual(loaded.VALUE, "from package")
            self.assertEqual(Path(loaded.__file__), entrypoint)
            self.assertIs(sys.modules["declared_probe"].entrypoint, loaded)

    def test_environment_and_fallback(self):
        self.assertEqual(diagnostic_environment({"PYTHONUTF8": "1", "SECRET": "hidden"}),
                         {"PYTHONUTF8": "1", "SECRET": "[REDACTED]"})
        with patch.dict(os.environ, {"DISSECT3D_DISALLOW_UNDECLARED_FALLBACK": "1"}):
            context = AdapterContext(Path("."), ["declared"], {})
        context.record_fallback("declared", "test")
        self.assertEqual(context.fallbacks, ["declared"])
        with self.assertRaises(UndeclaredFallbackError):
            context.record_fallback("other", "test")

    def test_network_denial(self):
        with patch.object(socket.socket, "connect"), patch.object(socket.socket, "connect_ex"), \
                patch.object(socket, "create_connection"):
            observed = deny_network()
            self.assertFalse(observed.is_set())
            with socket.socket() as connection:
                for connect in (connection.connect, connection.connect_ex, socket.create_connection):
                    with self.assertRaises(NetworkDeniedError):
                        connect(("127.0.0.1", 1))
                    self.assertTrue(observed.is_set())

    def test_caught_denials_still_fail_execution(self):
        def execute(action, exception):
            def adapter_execute(_request, _context):
                try:
                    action()
                except exception:
                    pass
            return adapter_execute

        with patch.object(socket.socket, "connect"), patch.object(socket.socket, "connect_ex"), \
                patch.object(socket, "create_connection"), patch.dict(
                    os.environ, {"DISSECT3D_DISALLOW_UNDECLARED_FALLBACK": "1"}):
            observed = deny_network()
            context = AdapterContext(Path("."), [], {})
            for code, action, exception in [
                ("undeclared_cpu_fallback",
                 lambda: context.record_fallback("ordinary-op", "test"), UndeclaredFallbackError),
                ("network_denied", lambda: socket.create_connection(("127.0.0.1", 1)),
                 NetworkDeniedError),
            ]:
                events = queue.Queue()
                adapter = SimpleNamespace(execute=execute(action, exception))
                _execute(adapter, {}, context, events, observed)
                self.assertEqual(events.get_nowait(), ("execution_failed", {"code": code}))

    def test_lifecycle_on_direct_pipes(self):
        self._exercise_cancel(during_load=False)

    def test_cancel_interrupts_cooperative_load(self):
        self._exercise_cancel(during_load=True)

    def test_ping_rejects_unrecognized_payload(self):
        session = "ses_" + "1" * 32
        with self.assertRaises(ValueError):
            _check_command(dict(
                kind="ping", protocol_version="d3d-worker/1", session_id=session,
                message_id="msg_" + "2" * 32, command_id="cmd_" + "3" * 32,
                payload={"extra": True},
            ), session)

    def _exercise_cancel(self, during_load):
        adapter = """
import os
import time

class Probe:
    def describe(self):
        return dict(adapter_id="probe", adapter_revision="1.0", features=["cooperative_cancel"])

    def validate(self, request, context):
        return []

    def load(self, resolution, resources, context):
        print("load diagnostic", flush=True)
        os.write(1, b"native diagnostic\\n")
        if resolution["wait_in_load"]:
            while not context.is_canceled():
                time.sleep(0.01)
        return {"loaded": True}

    def execute(self, attempt, context):
        assert context.read_input("mesh") == context.read_input("mesh") == b"abc"
        context.report_progress("running", 0.25)
        while not context.is_canceled():
            time.sleep(0.01)

    def release(self, context):
        from pathlib import Path
        (Path(__file__).parent / "released").touch()
        return {"released": True}

    def reset(self, context):
        raise AssertionError("one-shot session reset")
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "probe.py").write_text(adapter, encoding="utf-8")
            resolution = root / "resolution.json"
            resolution.write_text(json.dumps({"lifecycle": {"reuse": False},
                                              "wait_in_load": during_load}), encoding="utf-8")
            params = root / "parameters.json"
            params.write_text("{}", encoding="utf-8")
            source = root / "mesh"
            source.write_bytes(b"abc")
            session = "ses_" + "1" * 32
            env = dict(os.environ, PYTHONPATH=tmp, DISSECT3D_WORKER_SESSION=session,
                       DISSECT3D_FAKE_SECRET="private-marker")
            env.pop("DISSECT3D_WORKER_CONTROL", None)
            with subprocess.Popen(
                [sys.executable, "-m", "dissect3d_adapter_host", "--adapter-module",
                 "probe", "--adapter-class", "Probe"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            ) as worker:
                try:
                    frames = queue.Queue()

                    def read_reports():
                        while line := worker.stdout.readline():
                            frames.put(line)

                    reader = threading.Thread(target=read_reports, daemon=True)
                    reader.start()

                    def receive(kind):
                        line = frames.get(timeout=5)
                        self.assertTrue(line.endswith(b"\n"))
                        self.assertFalse(line.endswith(b"\r\n"))
                        frame = json.loads(line)
                        self.assertEqual((frame["kind"], frame["session_id"]), (kind, session))
                        return frame["payload"]

                    def send(kind, payload, number, scoped=False):
                        frame = dict(kind=kind, payload=payload, session_id=session,
                                     protocol_version="d3d-worker/1",
                                     message_id=f"msg_{number:032x}", command_id=f"cmd_{number:032x}")
                        if scoped:
                            frame.update(job_id="job_" + "2" * 32, attempt_id="att_" + "3" * 32)
                        worker.stdin.write(json.dumps(frame).encode() + b"\n")
                        worker.stdin.flush()

                    hello = receive("hello")
                    self.assertEqual(hello["adapter_id"], "probe")
                    self.assertEqual(hello["worker_build_sha256"], compute_host_build_sha256())
                    send("configure", dict(resolution_handle=str(resolution), features=[],
                                           limits=dict(frame_bytes=65536, buffered_frames=32)), 1)
                    receive("configured")
                    grant = "grt_" + "4" * 32
                    send("load", dict(grant_id=grant, resolution_handle=str(resolution)), 2, True)
                    if not during_load:
                        self.assertEqual(receive("loaded")["resolution_sha256"],
                                         hashlib.sha256(resolution.read_bytes()).hexdigest())
                        send("execute", dict(grant_id=grant, output_staging_handle=tmp,
                                             effective_parameters_handle=str(params),
                                             inputs=[dict(handle=str(source), role="mesh", byte_length=3,
                                                          sha256=hashlib.sha256(b"abc").hexdigest())]), 3, True)
                        self.assertEqual(receive("progress"), dict(stage="running", fraction=0.25))
                    send("ping", {}, 4)
                    receive("pong")
                    send("cancel", {"reason": "user_cancel"}, 5, True)
                    receive("cancel_ack")
                    self.assertTrue((root / "released").is_file())
                    self.assertEqual(worker.wait(timeout=5), 0)
                    reader.join(timeout=5)
                    self.assertTrue(frames.empty())
                    diagnostics = worker.stderr.read()
                    self.assertIn(b"load diagnostic", diagnostics)
                    self.assertIn(b"native diagnostic", diagnostics)
                    self.assertIn(b'"DISSECT3D_FAKE_SECRET": "[REDACTED]"', diagnostics)
                    self.assertNotIn(b"private-marker", diagnostics)
                finally:
                    if worker.poll() is None:
                        worker.kill()
