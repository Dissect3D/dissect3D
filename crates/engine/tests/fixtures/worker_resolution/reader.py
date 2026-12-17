"""Drive configure and load over inherited handles against a sealed host."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest


WORKER_ROOT = Path(sys.argv[1])
FRAME_LIMIT = 65_536
SESSION = "ses_" + "a" * 32
JOB = "job_" + "b" * 32
ATTEMPT = "att_" + "c" * 32
GRANT = "grt_" + "d" * 32

ADAPTER = '''\
from pathlib import Path

class Adapter:
    def describe(self):
        return dict(adapter_id="resolution-reader", adapter_revision="1", features=[])

    def validate(self, resolution, context):
        root = Path(__file__).parent
        (root / "validated").write_bytes(b"validated")
        return []

    def load(self, resolution, resources, context):
        (Path(__file__).parent / "loaded").touch()
        return {"loaded": True}

    def execute(self, attempt, context):
        (Path(__file__).parent / "executed").write_bytes(b"executed")
        return None

    def release(self, context):
        return {"released": True}
'''


def control_frame(sequence, kind, payload, *, assigned=False):
    command = dict(
        protocol_version="d3d-worker/1",
        session_id=SESSION,
        message_id=f"msg_{sequence:032x}",
        command_id=f"cmd_{sequence:032x}",
        kind=kind,
        payload=payload,
    )
    if assigned:
        command.update(job_id=JOB, attempt_id=ATTEMPT)
    encoded = json.dumps(command, separators=(",", ":")).encode("utf-8")
    return encoded + b"\n"


def child_handles(fds):
    if os.name != "nt":
        return fds, {"pass_fds": fds}, lambda: None

    import msvcrt

    handles = tuple(msvcrt.get_osfhandle(fd) for fd in fds)
    info = subprocess.STARTUPINFO()
    info.lpAttributeList = {"handle_list": list(handles)}
    for handle in handles:
        os.set_handle_inheritable(handle, True)

    def restore():
        for handle in handles:
            os.set_handle_inheritable(handle, False)

    return handles, {"startupinfo": info}, restore


class WorkerResolutionReaderTests(unittest.TestCase):
    def exchange(self):
        with TemporaryDirectory(prefix="d3d-resolution-") as folder, ExitStack() as stack:
            root = Path(folder)
            adapter = root / "resolution_test_adapter.py"
            adapter.write_bytes(ADAPTER.encode("utf-8"))
            resolution = Path(sys.argv[2])
            input_file = stack.enter_context(resolution.open("rb"))
            commands_in, commands_out = os.pipe()
            reports_in, reports_out = os.pipe()
            binary = getattr(os, "O_BINARY", 0)
            if binary:
                import msvcrt

                for fd in (commands_in, commands_out, reports_in, reports_out):
                    msvcrt.setmode(fd, binary)
            child_in = stack.enter_context(os.fdopen(commands_in, "rb"))
            child_out = stack.enter_context(os.fdopen(reports_out, "wb"))
            commands = stack.enter_context(os.fdopen(commands_out, "wb", buffering=0))
            reports = stack.enter_context(os.fdopen(reports_in, "rb"))
            fds = (commands_in, reports_out, input_file.fileno())
            handles, options, restore = child_handles(fds)
            env = {
                name: os.environ[name]
                for name in ("SystemRoot", "WINDIR")
                if name in os.environ
            }
            env.update(
                TMP=folder,
                TEMP=folder,
                TMPDIR=folder,
                DISSECT3D_WORKER_SESSION=SESSION,
                DISSECT3D_WORKER_CONTROL=f"{handles[0]}:{handles[1]}",
                DISSECT3D_WORKER_INPUTS=",".join(map(str, handles[2:])),
                DISSECT3D_NETWORK_DENIED="1",
                DISSECT3D_DISALLOW_UNDECLARED_FALLBACK="1",
            )
            try:
                worker = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-s",
                        "-S",
                        "-m",
                        "dissect3d_adapter_host",
                        "--adapter-module",
                        "resolution_test_adapter",
                        "--adapter-class",
                        "Adapter",
                        "--adapter-file",
                        str(adapter),
                        "--adapter-sha256",
                        hashlib.sha256(adapter.read_bytes()).hexdigest(),
                    ],
                    cwd=WORKER_ROOT,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **options,
                )
            finally:
                restore()
            child_in.close()
            child_out.close()
            received = Queue()

            def read_reports():
                while line := reports.readline(FRAME_LIMIT + 1):
                    received.put(line)
                received.put(b"")

            reader = Thread(target=read_reports, daemon=True)
            reader.start()

            def receive():
                line = received.get(timeout=10)
                if line:
                    self.assertLessEqual(len(line), FRAME_LIMIT)
                    self.assertTrue(line.endswith(b"\n"))
                    return json.loads(line)
                return None

            def send(sequence, kind, payload, **kwargs):
                encoded = control_frame(sequence, kind, payload, **kwargs)
                self.assertEqual(commands.write(encoded), len(encoded))

            try:
                hello = receive()
                self.assertIsNotNone(hello, "adapter host exited before hello")
                self.assertEqual(hello["kind"], "hello")
                self.assertEqual(hello["payload"]["worker_build_sha256"], sys.argv[3])
                handle = str(handles[2])
                send(
                    1,
                    "configure",
                    dict(
                        resolution_handle=handle,
                        features=["release_outcome"],
                        limits={"frame_bytes": FRAME_LIMIT, "buffered_frames": 32},
                    ),
                )
                self.assertEqual(receive()["kind"], "configured")
                send(2, "load", dict(resolution_handle=handle, grant_id=GRANT), assigned=True)
                result = receive()
                loaded = result is not None and result["kind"] == "loaded"
                if result is not None:
                    send(3, "shutdown", {"reason": "witness_complete"})
                    if loaded:
                        self.assertEqual(receive()["kind"], "released")
                    self.assertEqual(receive()["kind"], "shutdown_ack")
                    self.assertIsNone(receive())
                code = worker.wait(timeout=10)
                self.assertEqual((root / "loaded").exists(), loaded)
                return result, code, (root / "validated").is_file()
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=10)
                reader.join(timeout=10)
                self.assertFalse(reader.is_alive())

if __name__ == "__main__":
    case = WorkerResolutionReaderTests()
    raw = Path(sys.argv[2]).read_bytes()
    result, code, validated = case.exchange()
    if sys.argv[4] == "load":
        case.assertEqual((code, validated), (0, True))
        case.assertEqual(result["kind"], "loaded")
        case.assertEqual(result["payload"], {"grant_id": GRANT, "resolution_sha256": hashlib.sha256(raw).hexdigest()})
    else:
        case.assertEqual((result, code, validated), (None, 1, False))
