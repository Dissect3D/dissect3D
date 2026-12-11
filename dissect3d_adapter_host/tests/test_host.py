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
    AdapterContext, AttemptInputs, NetworkDeniedError, OfflineDependencyMissingError,
    UndeclaredFallbackError, diagnostic_environment, deny_network,
)
from dissect3d_adapter_host.host import (
    _check_command, _execute, _load, _load_adapter_module, compute_host_build_sha256,
)
from dissect3d_adapter_host.gate import (
    DeviceVerificationError, StartGateError, bind_granted_device, parse_start_gate,
    verify_granted_device, wait_start_gate,
)
from dissect3d_adapter_host.protocol import read_frame

GRANTED = "GPU-0a1b2c3d-0000-1111-2222-333344445555"
OTHER = "GPU-99999999-0000-1111-2222-333344445555"


class HostTests(unittest.TestCase):
    def test_consumed_gate_is_removed_from_environment(self):
        for message in (b"d3d-gate/1 open\n", b""):
            with self.subTest(message=message):
                environment = {"DISSECT3D_WORKER_GATE": "42"}
                with patch("dissect3d_adapter_host.gate.adopt", return_value=io.BytesIO(message)):
                    if message:
                        self.assertEqual(wait_start_gate(environment), (True, None))
                    else:
                        with self.assertRaises(StartGateError):
                            wait_start_gate(environment)
                self.assertNotIn("DISSECT3D_WORKER_GATE", environment)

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

    def test_verified_source_bytes_do_not_reopen_the_entrypoint(self):
        source = b"VALUE = 'verified handle'\n"
        digest = hashlib.sha256(source).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules):
            entrypoint = Path(tmp) / "verified_handle.py"
            with patch.object(Path, "resolve", side_effect=PermissionError):
                with self.assertRaisesRegex(ValueError, "adapter source digest"):
                    _load_adapter_module("verified_handle", entrypoint, "0" * 64,
                                         source=source)
                loaded = _load_adapter_module("verified_handle", entrypoint, digest, source=source)
            self.assertEqual(loaded.VALUE, "verified handle")
            self.assertEqual(Path(loaded.__file__), entrypoint)

    def test_source_handle_cli_requires_declared_file_and_digest(self):
        command = [sys.executable, "-B", "-m", "dissect3d_adapter_host",
                   "--adapter-module", "probe", "--adapter-class", "Probe",
                   "--adapter-source-handle", "42"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--adapter-source-handle requires --adapter-file and --adapter-sha256",
                      result.stderr)

    def test_source_handle_rejects_invalid_launch_metadata(self):
        from dissect3d_adapter_host import host

        for platform, inherited, value in [
            ("posix", True, "42"), ("nt", False, "42"), ("nt", True, "+42"),
            ("nt", True, "0"), ("nt", True, "7"), ("nt", True, "5"),
        ]:
            with self.subTest(platform=platform, inherited=inherited, value=value):
                env = {"DISSECT3D_WORKER_SESSION": "ses_" + "1" * 32,
                       "DISSECT3D_WORKER_CONTROL": "5:6"}
                # Keep the platform override local to the host and leave pathlib alone.
                with patch.object(host, "os", SimpleNamespace(name=platform, environ=env)), \
                        patch.object(host, "open_control", return_value=(io.BytesIO(), io.BytesIO())), \
                        patch.object(host, "AttemptInputs", return_value=SimpleNamespace(
                            inherited=inherited, sources={"7": object()}, close=lambda: None)), \
                        patch.object(host, "adopt", create=True) as adopt, \
                        patch.object(host, "_load_adapter_module") as load:
                    self.assertEqual(host.run("probe", "Probe", "unused.py", "0" * 64,
                                              source_handle=value), 1)
                    adopt.assert_not_called()
                    load.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "requires adoption of a Windows handle")
    def test_source_handle_is_read_and_closed_before_verified_import(self):
        import ctypes
        from ctypes import wintypes
        from dissect3d_adapter_host import host

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetHandleInformation.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        source = b"class Probe: pass\n"
        for digest, expected in [(hashlib.sha256(source).hexdigest(), 0), ("0" * 64, 1)]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                entrypoint = Path(tmp) / "inherited_probe.py"
                handle = kernel.CreateFileW
                handle.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.HANDLE)
                handle.restype = wintypes.HANDLE
                backing = Path(tmp) / "backing.py"
                backing.write_bytes(source)
                value = handle(str(backing), 0x80000000, 1, None, 3, 0x80, None)
                self.assertNotEqual(value, ctypes.c_void_p(-1).value)

                def serve(adapter, *_args, **_kwargs):
                    self.assertEqual(type(adapter).__name__, "Probe")
                    self.assertFalse(kernel.GetHandleInformation(value, ctypes.byref(wintypes.DWORD())))
                    return 0

                with patch.dict(sys.modules), patch.dict(os.environ, {
                    "DISSECT3D_WORKER_SESSION": "ses_" + "1" * 32,
                    "DISSECT3D_WORKER_CONTROL": "5:6",
                    "DISSECT3D_WORKER_INPUTS": "",
                }, clear=True), patch.object(host, "open_control", return_value=(
                    io.BytesIO(), io.BytesIO())), patch.object(host, "_serve", side_effect=serve):
                    try:
                        self.assertEqual(host.run("inherited_probe", "Probe", entrypoint, digest,
                                                  source_handle=str(value)), expected)
                        self.assertFalse(kernel.GetHandleInformation(
                            value, ctypes.byref(wintypes.DWORD())))
                    finally:
                        if kernel.GetHandleInformation(value, ctypes.byref(wintypes.DWORD())):
                            kernel.CloseHandle(wintypes.HANDLE(value))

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

    def test_denials_are_counted_per_connection(self):
        with patch.object(socket.socket, "connect"), patch.object(socket.socket, "connect_ex"), \
                patch.object(socket, "create_connection"):
            observed = deny_network()
            self.assertEqual(observed.count, 0)
            for expected in (1, 2):
                with self.assertRaises(NetworkDeniedError):
                    socket.create_connection(("127.0.0.1", 1))
                self.assertEqual(observed.count, expected)

    def test_offline_environment_is_loggable_and_secrets_are_not(self):
        offline = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                   "DISSECT3D_OFFLINE_MODE": "1", "DISSECT3D_NETWORK_DENIED": "1"}
        self.assertEqual(diagnostic_environment({**offline, "HF_TOKEN": "hidden"}),
                         {**offline, "HF_TOKEN": "[REDACTED]"})

    def test_missing_local_dependency_is_typed_on_load_and_execute(self):
        def failing(error):
            def call(*_):
                raise error
            return call

        context = SimpleNamespace(denied_fallback=False, is_canceled=lambda: False)
        for error, suffix in [
            (OfflineDependencyMissingError("weights"), None),
            (ModuleNotFoundError("torch"), None),
            (FileNotFoundError("scratch"), "failed"),
        ]:
            with self.subTest(error=type(error).__name__):
                events = queue.Queue()
                adapter = SimpleNamespace(validate=lambda *_: [], load=failing(error),
                                          execute=failing(error))
                _load(adapter, {}, b"{}", {"grant_id": "grt"}, context, events, None)
                _execute(adapter, {}, context, events, None)
                typed = "offline_dependency_missing"
                self.assertEqual(events.get_nowait(), (
                    "load_failed", {"code": "adapter_load_failed" if suffix else typed}))
                self.assertEqual(events.get_nowait(), (
                    "execution_failed", {"code": "adapter_execution_failed" if suffix else typed}))
                self.assertTrue(events.empty(), "a failure also produced a candidate")

    def test_an_observed_denial_outranks_the_error_it_caused(self):
        def recovers(*_):
            try:
                socket.create_connection(("127.0.0.1", 1))
            except NetworkDeniedError:
                raise OfflineDependencyMissingError("not cached") from None

        with patch.object(socket.socket, "connect"), patch.object(socket.socket, "connect_ex"), \
                patch.object(socket, "create_connection"):
            events = queue.Queue()
            _execute(SimpleNamespace(execute=recovers), {}, None, events, deny_network())
            self.assertEqual(events.get_nowait(), ("execution_failed", {"code": "network_denied"}))

    def test_guard_line_reports_this_process_once_before_the_final_report(self):
        adapter = """
import os
import socket
from dissect3d_adapter_host.context import NetworkDeniedError, OfflineDependencyMissingError

class Probe:
    def describe(self):
        return dict(adapter_id="probe", adapter_revision="1.0", features=[])

    def validate(self, request, context):
        return []

    def load(self, resolution, resources, context):
        mode = os.environ["DISSECT3D_TEST_ADAPTER_FAULT"]
        if mode == "connect":
            socket.create_connection(("127.0.0.1", 1))
        if mode == "missing":
            raise OfflineDependencyMissingError("weights")
        if mode == "unset":
            del os.environ["HF_HUB_OFFLINE"]
        return {"loaded": True}

    def release(self, context):
        return {"released": True}
"""
        offline = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                   "DISSECT3D_OFFLINE_MODE": "1", "DISSECT3D_NETWORK_DENIED": "1"}
        complete = dict(hf_hub_offline=True, transformers_offline=True, offline_mode=True,
                        network_denied=True, intercepted=0)
        for mode, changes, last, code, expected in [
            ("quiet", {}, "shutdown_ack", None, complete),
            ("connect", {}, "load_failed", "network_denied", dict(complete, intercepted=1)),
            ("missing", {}, "load_failed", "offline_dependency_missing", complete),
            ("unset", {}, "shutdown_ack", None, dict(complete, hf_hub_offline=False)),
            ("quiet", {"TRANSFORMERS_OFFLINE": "0"}, "shutdown_ack", None,
             dict(complete, transformers_offline=False)),
            ("quiet", {"DISSECT3D_NETWORK_DENIED": ""}, "shutdown_ack", None, None),
        ]:
            with self.subTest(mode=mode, changes=changes), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "probe.py").write_text(adapter, encoding="utf-8")
                resolution = root / "resolution.json"
                resolution.write_text("{}", encoding="utf-8")
                session = "ses_" + "1" * 32
                env = dict(os.environ, PYTHONPATH=tmp, DISSECT3D_WORKER_SESSION=session,
                           DISSECT3D_TEST_ADAPTER_FAULT=mode, **{**offline, **changes})
                # The killed worker cannot remove its scratch folder; keep it here.
                env.update(TEMP=tmp, TMP=tmp, TMPDIR=tmp)
                env.pop("DISSECT3D_WORKER_CONTROL", None)

                def command(number, kind, payload, **extra):
                    return json.dumps(dict(
                        kind=kind, payload=payload, session_id=session,
                        protocol_version="d3d-worker/1", message_id=f"msg_{number:032x}",
                        command_id=f"cmd_{number:032x}", **extra)).encode() + b"\n"

                with subprocess.Popen(
                    [sys.executable, "-m", "dissect3d_adapter_host", "--adapter-module", "probe",
                     "--adapter-class", "Probe"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                ) as worker:
                    watchdog = threading.Timer(15, worker.kill)
                    watchdog.start()
                    try:
                        worker.stdin.write(command(1, "configure", dict(
                            resolution_handle=str(resolution), features=["release_outcome"],
                            limits=dict(frame_bytes=65536, buffered_frames=32))))
                        worker.stdin.write(command(2, "load", dict(
                            grant_id="grt_" + "4" * 32, resolution_handle=str(resolution)),
                            job_id="job_" + "2" * 32, attempt_id="att_" + "3" * 32))
                        worker.stdin.flush()
                        frames = [json.loads(worker.stdout.readline()) for _ in range(3)]
                        if code is None:
                            worker.stdin.write(command(3, "shutdown", {"reason": "done"}))
                            worker.stdin.flush()
                            frames += [json.loads(worker.stdout.readline()) for _ in range(2)]
                        # A contained worker is ended here, so the line must already be out.
                        worker.kill()
                        diagnostics = worker.stderr.read()
                    finally:
                        watchdog.cancel()
                self.assertEqual((frames[-1]["kind"], frames[-1]["payload"].get("code")), (last, code))
                lines = [line for line in diagnostics.splitlines()
                         if line.startswith(b"dissect3d-offline-guard ")]
                self.assertEqual(
                    [json.loads(line.split(b" ", 1)[1]) for line in lines],
                    [] if expected is None else [expected])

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
                    send("configure", dict(resolution_handle=str(resolution), features=["release_outcome"],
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


class GateTests(unittest.TestCase):
    """FEAT-07b T-02: start gate and runtime device identity check."""

    def test_only_the_complete_open_message_opens_the_gate(self):
        self.assertIsNone(parse_start_gate(b"d3d-gate/1 open\n"))
        self.assertEqual(parse_start_gate(b"d3d-gate/1 open device=" + GRANTED.encode() + b"\n"),
                         GRANTED)
        # Empty is the engine closing the gate after an identity-write failure.
        for message in (b"", b"d3d-gate/1 open", b"d3d-gate/2 open\n", b"d3d-gate/1 opened\n",
                        b"d3d-gate/1 open device=\n", b"d3d-gate/1 open device=GPU 1\n",
                        b"d3d-gate/1 open device=" + b"a" * 120 + b"\n"):
            with self.subTest(message=message[:30]):
                with self.assertRaises(StartGateError):
                    parse_start_gate(message)

    def test_client_and_ambient_selection_cannot_override_the_grant(self):
        environ = {"CUDA_VISIBLE_DEVICES": "1", "NVIDIA_VISIBLE_DEVICES": "all",
                   "CUDA_DEVICE_ORDER": "FASTEST_FIRST", "OTHER": "kept"}
        bind_granted_device(environ, GRANTED)
        self.assertEqual(environ, {"CUDA_VISIBLE_DEVICES": GRANTED,
                                   "CUDA_DEVICE_ORDER": "PCI_BUS_ID", "OTHER": "kept"})
        for invalid in ("1", "GPU-1", "MIG-0a1b2c3d-0000-1111-2222-333344445555"):
            with self.assertRaises(DeviceVerificationError):
                bind_granted_device({}, invalid)

    def test_wrong_or_missing_identity_is_rejected_without_naming_a_device(self):
        def broken():
            raise OSError(GRANTED)

        for visible in (lambda: OTHER, lambda: None, lambda: 7, broken):
            with self.assertRaises(DeviceVerificationError) as raised:
                verify_granted_device(GRANTED, visible)
            self.assertNotIn("0a1b2c3d", str(raised.exception))
            self.assertNotIn("99999999", str(raised.exception))
        verify_granted_device(GRANTED, lambda: GRANTED.upper())

    def test_gated_host_binds_verifies_then_enters_the_adapter(self):
        report = self._run_gated(GRANTED, observed=GRANTED, grant_kind="cuda")
        self.assertEqual(report["code"], None)
        self.assertEqual(report["imported"], {"CUDA_VISIBLE_DEVICES": GRANTED,
                                              "CUDA_DEVICE_ORDER": "PCI_BUS_ID",
                                              "NVIDIA_VISIBLE_DEVICES": None})
        # The engine's cuda:3 is the only visible device: logical cuda:0.
        self.assertEqual(report["logical_device"], "cuda:0")
        self.assertNotIn(b"0a1b2c3d", report["stderr"])

    def test_gate_failures_never_enter_adapter_hooks(self):
        cases = {
            "identity unrecorded": dict(device=None, observed=None, message=b""),
            "wrong device": dict(device=GRANTED, observed=OTHER),
            "missing device": dict(device=GRANTED, observed=""),
        }
        for name, case in cases.items():
            with self.subTest(name):
                report = self._run_gated(case["device"], observed=case["observed"],
                                         message=case.get("message"))
                self.assertEqual(report["code"], 1)
                self.assertIsNone(report["imported"])
                self.assertIsNone(report["hello"])
                self.assertNotIn(b"0a1b2c3d", report["stderr"])
                self.assertNotIn(b"99999999", report["stderr"])

    def test_a_bound_launch_rejects_a_non_cuda_grant(self):
        report = self._run_gated(GRANTED, observed=GRANTED, grant_kind="mps")
        self.assertEqual(report["code"], 1)
        self.assertIsNone(report["logical_device"])

    def _run_gated(self, device, observed, message=None, grant_kind=None):
        """Run the real host behind an inherited gate pipe; returns what happened."""
        adapter = """
import json, os
from pathlib import Path
ROOT = Path(__file__).parent
(ROOT / "imported.json").write_text(json.dumps({name: os.environ.get(name) for name in (
    "CUDA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER", "NVIDIA_VISIBLE_DEVICES")}))

class Gated:
    def describe(self):
        return dict(adapter_id="gated", adapter_revision="1.0", features=["cooperative_cancel"])
    def validate(self, request, context):
        return []
    def load(self, resolution, resources, context):
        (ROOT / "logical.txt").write_text(str(context.logical_device))
        return {"loaded": True}
    def execute(self, attempt, context):
        return None
    def release(self, context):
        return {"released": True}
"""
        driver = ("import sys\n"
                  "from dissect3d_adapter_host.host import run\n"
                  "sys.exit(run('gated', 'Gated', visible_uuid=lambda: sys.argv[1] or None))\n")
        if message is None:
            message = b"d3d-gate/1 open" + (b" device=" + device.encode() if device else b"")
            message += b"\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gated.py").write_text(adapter, encoding="utf-8")
            resolution = root / "resolution.json"
            resolution.write_text(json.dumps({"lifecycle": {"reuse": False}}), encoding="utf-8")
            session = "ses_" + "1" * 32
            env = dict(os.environ, PYTHONPATH=os.pathsep.join([tmp, str(Path(__file__).parents[2])]),
                       DISSECT3D_WORKER_SESSION=session, CUDA_VISIBLE_DEVICES="1",
                       NVIDIA_VISIBLE_DEVICES="all")
            env.pop("DISSECT3D_WORKER_CONTROL", None)
            read_end, write_end = os.pipe()
            options = {}
            if os.name == "nt":
                import msvcrt

                handle = msvcrt.get_osfhandle(read_end)
                os.set_handle_inheritable(handle, True)
                env["DISSECT3D_WORKER_GATE"] = str(handle)
                info = subprocess.STARTUPINFO()
                info.lpAttributeList = {"handle_list": [handle]}
                options["startupinfo"] = info
            else:
                os.set_inheritable(read_end, True)
                env["DISSECT3D_WORKER_GATE"] = str(read_end)
                options["pass_fds"] = (read_end,)
            with subprocess.Popen([sys.executable, "-c", driver, observed or ""],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env, **options) as worker:
                os.close(read_end)
                try:
                    # Held at the gate: nothing is imported before it opens.
                    time.sleep(0.3)
                    self.assertFalse((root / "imported.json").exists())
                    os.write(write_end, message)
                    os.close(write_end)
                    write_end = None
                    hello = worker.stdout.readline(65537) or None
                    if hello is not None and grant_kind is not None:
                        def send(kind, payload, number):
                            frame = dict(kind=kind, payload=payload, session_id=session,
                                         protocol_version="d3d-worker/1",
                                         message_id=f"msg_{number:032x}",
                                         command_id=f"cmd_{number:032x}",
                                         job_id="job_" + "2" * 32, attempt_id="att_" + "3" * 32)
                            if kind == "configure":
                                del frame["job_id"], frame["attempt_id"]
                            worker.stdin.write(json.dumps(frame).encode() + b"\n")
                            worker.stdin.flush()

                        send("configure", dict(resolution_handle=str(resolution), features=["release_outcome"],
                                               limits=dict(frame_bytes=65536,
                                                           buffered_frames=32)), 1)
                        worker.stdout.readline(65537)
                        send("load", dict(grant_id="grt_" + "4" * 32,
                                          resolution_handle=str(resolution),
                                          device_grant=dict(device_id="cuda:3",
                                                            accelerator_kind=grant_kind,
                                                            memory_budget_bytes=None)), 2)
                        loaded = json.loads(worker.stdout.readline(65537) or b"null")
                        if loaded is not None and loaded["kind"] == "loaded":
                            worker.kill()
                    worker.stdin.close()
                    code = worker.wait(timeout=10)
                    imported = root / "imported.json"
                    logical = root / "logical.txt"
                    return {
                        "code": None if grant_kind == "cuda" and logical.exists() else code,
                        "hello": hello,
                        "imported": json.loads(imported.read_text()) if imported.exists() else None,
                        "logical_device": logical.read_text() if logical.exists() else None,
                        "stderr": worker.stderr.read(),
                    }
                finally:
                    if write_end is not None:
                        os.close(write_end)
                    if worker.poll() is None:
                        worker.kill()
