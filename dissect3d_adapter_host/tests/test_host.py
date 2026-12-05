from contextlib import closing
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
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dissect3d_adapter_host.context import (
    AdapterContext, AttemptInputs, NetworkDeniedError, UndeclaredFallbackError,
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

    def test_repeated_role_order_and_held_release(self):
        self._exercise_cancel(during_load=False, repeated=True)

    def test_guard_denials_caught_during_cancel_release_prevent_ack(self):
        for guard in ("network", "fallback"):
            with self.subTest(guard=guard):
                self._exercise_cancel(during_load=False, guard_in_release=guard)

    def test_unused_and_partially_adopted_handles_close(self):
        first = io.BytesIO(b"abc")
        env = {"DISSECT3D_WORKER_CONTROL": "3:4", "DISSECT3D_WORKER_INPUTS": "5,6"}
        with patch.dict(os.environ, env), patch(
            "dissect3d_adapter_host.context.adopt", side_effect=[first, ValueError("invalid")]
        ):
            with self.assertRaises(ValueError):
                AttemptInputs()
            self.assertTrue(first.closed)
        first = io.BytesIO(b"abc")
        second = io.BytesIO(b"def")
        with patch.dict(os.environ, env), patch(
            "dissect3d_adapter_host.context.adopt", side_effect=[first, second]
        ):
            with closing(AttemptInputs()) as inputs:
                self.assertEqual(inputs.read("5", 3), b"abc")
                self.assertTrue(first.closed)
                self.assertFalse(second.closed)
            self.assertTrue(second.closed)

    def test_input_member_checks_declared_length_and_digest_before_caching(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, clear=True):
            path = Path(tmp) / "image"
            path.write_bytes(b"abc")
            context = AdapterContext(Path(tmp), [], AttemptInputs())
            entry = {"handle": str(path), "byte_length": 3, "sha256": "0" * 64}
            context.roles = {"image": [entry]}
            with self.assertRaisesRegex(ValueError, "digest"):
                context.read_input("image")
            entry["sha256"] = hashlib.sha256(b"abc").hexdigest()
            entry["byte_length"] = 2
            with self.assertRaisesRegex(ValueError, "bound"):
                context.read_input("image")
            entry["byte_length"] = 4
            with self.assertRaisesRegex(ValueError, "length"):
                context.read_input("image")
            entry["byte_length"] = 3
            self.assertEqual(context.read_input("image"), b"abc")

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

    def _exercise_cancel(self, during_load, repeated=False, guard_in_release=None):
        adapter = """
import os
from pathlib import Path
import socket
import time

from dissect3d_adapter_host.context import NetworkDeniedError, UndeclaredFallbackError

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
        if len(attempt["inputs"]) == 2:
            assert context.read_input("mesh", 1) == b"def"
            assert context.read_input("mesh", 0) == context.read_input("mesh", 0) == b"abc"
            for role, index in [("mesh", None), ("mesh", -1), ("mesh", 2),
                                ("mesh", True), ("missing", 0)]:
                try:
                    context.read_input(role, index)
                except ValueError:
                    pass
                else:
                    raise AssertionError("ambiguous or invalid role lookup succeeded")
        else:
            assert context.read_input("mesh") == context.read_input("mesh") == b"abc"
        context.report_progress("running", 0.25)
        while not context.is_canceled():
            time.sleep(0.01)
        (Path(__file__).parent / "execute_returned").touch()

    def release(self, context):
        root = Path(__file__).parent
        if (root / "hold_release").exists():
            assert (root / "execute_returned").exists()
            (root / "release_entered").touch()
            until = time.monotonic() + 4
            while not (root / "resume_release").exists():
                if time.monotonic() >= until:
                    raise AssertionError("held release timed out")
                time.sleep(0.005)
        if (root / "network").exists():
            try:
                socket.create_connection(("127.0.0.1", 1))
            except NetworkDeniedError:
                pass
        if (root / "fallback").exists():
            try:
                context.record_fallback("ordinary-op", "test")
            except UndeclaredFallbackError:
                pass
        (root / "released").touch()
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
            entries = [dict(handle=str(source), role="mesh", byte_length=3,
                            sha256=hashlib.sha256(b"abc").hexdigest())]
            if repeated:
                second = root / "second"
                second.write_bytes(b"def")
                entries.append(dict(handle=str(second), role="mesh", byte_length=3,
                                    sha256=hashlib.sha256(b"def").hexdigest()))
                (root / "hold_release").touch()
            if guard_in_release:
                (root / guard_in_release).touch()
            session = "ses_" + "1" * 32
            env = dict(os.environ, PYTHONPATH=tmp, DISSECT3D_WORKER_SESSION=session,
                       DISSECT3D_FAKE_SECRET="private-marker")
            env.pop("DISSECT3D_WORKER_CONTROL", None)
            if guard_in_release:
                env.update(DISSECT3D_NETWORK_DENIED="1", DISSECT3D_DISALLOW_UNDECLARED_FALLBACK="1")
            with subprocess.Popen(
                [sys.executable, "-m", "dissect3d_adapter_host", "--adapter-module",
                 "probe", "--adapter-class", "Probe"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            ) as worker:
                try:
                    frames = queue.Queue(maxsize=16)

                    def read_reports():
                        for _ in range(16):
                            line = worker.stdout.readline(65537)
                            frames.put_nowait(line)
                            if not line:
                                break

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
                                             inputs=entries), 3, True)
                        self.assertEqual(receive("progress"), dict(stage="running", fraction=0.25))
                    send("ping", {}, 4)
                    receive("pong")
                    send("cancel", {"reason": "user_cancel"}, 5, True)
                    if repeated:
                        deadline = time.monotonic() + 2
                        while not (root / "release_entered").exists():
                            self.assertLess(time.monotonic(), deadline, "release was never entered")
                            time.sleep(0.005)
                        with self.assertRaises(queue.Empty):
                            frames.get(timeout=0.1)
                        (root / "resume_release").touch()
                    if guard_in_release:
                        self.assertEqual(worker.wait(timeout=5), 1)
                        reader.join(timeout=5)
                        self.assertTrue((root / "released").is_file())
                        self.assertEqual(frames.get(timeout=5), b"", "guard denial emitted a report")
                        return
                    receive("cancel_ack")
                    self.assertTrue((root / "released").is_file())
                    self.assertEqual(worker.wait(timeout=5), 0)
                    reader.join(timeout=5)
                    self.assertEqual(frames.get(timeout=5), b"", "trailing report")
                    diagnostics = worker.stderr.read()
                    self.assertIn(b"load diagnostic", diagnostics)
                    self.assertIn(b"native diagnostic", diagnostics)
                    self.assertIn(b'"DISSECT3D_FAKE_SECRET": "[REDACTED]"', diagnostics)
                    self.assertNotIn(b"private-marker", diagnostics)
                finally:
                    if worker.poll() is None:
                        worker.kill()
