"""Isolated engine host for conformance runs (FEAT-15 C-05, C-06).

Each host gets a private temporary root: ``execution_fixture_tool prepare``,
the ``execution_test_host`` with the package under test, two CLI profiles
enrolled with execution access, and a provider fixture exported into a folder
the tool creates owner-private. Hosts are always stopped and their roots
removed, and requests go only to the loopback endpoint the host published.
"""

import http.client
import json
import os
import queue
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

EXE = ".exe" if os.name == "nt" else ""
JOB_CONTRACT = {"Dissect3D-Job-Contract": "we-0.1"}
TERMINAL = {"succeeded", "partial", "failed", "canceled", "interrupted"}
HOST_START_SECONDS = 20.0
REQUEST_SECONDS = 15.0
ADAPTER_HOST_MODULE = "dissect3d_adapter_host"


class HarnessError(RuntimeError):
    """The engine host, its tools or the endpoint could not be used."""


class Binaries:
    """The engine build the kit drives, located next to ``execution_test_host``."""

    def __init__(self, engine_host):
        engine_host = Path(engine_host)
        examples = engine_host.parent
        build = examples.parent
        self.engine_host = engine_host
        self.fixture_tool = examples / f"execution_fixture_tool{EXE}"
        self.fixture_worker = examples / f"execution_fixture_worker{EXE}"
        self.cli = build / f"dissect3d{EXE}"
        self.guardian = build / f"dissect3d-worker-guardian{EXE}"

    def check(self):
        required = [self.engine_host, self.fixture_tool, self.fixture_worker, self.cli]
        if os.name != "nt":
            required.append(self.guardian)
        missing = [path.name for path in required if not path.is_file()]
        if missing:
            raise HarnessError(f"engine build is missing: {', '.join(missing)}")


def _cli_environment(config):
    environment = {k: v for k, v in os.environ.items() if not k.startswith("DISSECT3D_")}
    environment["DISSECT3D_CONFIG_FILE"] = str(config)
    return environment


def _run(command, environment=None, timeout=30):
    result = subprocess.run(command, env=environment, capture_output=True, text=True,
                            timeout=timeout, check=False)
    if result.returncode != 0:
        raise HarnessError(f"{Path(command[0]).name} {command[1]} failed "
                           f"({result.returncode}): {result.stderr.strip()[:400]}")
    return result


class EngineHost:
    """One running ``execution_test_host`` with one or more catalog packages."""

    def __init__(self, binaries, python_bin, packages, flags=()):
        self.binaries = binaries
        self.python_bin = Path(python_bin)
        self.packages = [Path(p) for p in packages]
        self.flags = list(flags)
        self.root = None
        self.process = None
        self.stderr_path = None

    def __enter__(self):
        try:
            self._start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *_):
        self.stop()

    def _start(self):
        self.root = Path(tempfile.mkdtemp(prefix="d3d-conf-"))
        data_root = self.root / "root"
        prepare = [str(self.binaries.fixture_tool), "prepare", "--data-root", str(data_root),
                   "--worker", str(self.binaries.fixture_worker)]
        if os.name != "nt":
            prepare += ["--guardian", str(self.binaries.guardian)]
        _run(prepare)
        command = [str(self.binaries.engine_host), "--data-root", str(data_root),
                   "--python-bin", str(self.python_bin)]
        for package in self.packages:
            command += ["--catalog-package", str(package)]
        command += self.flags
        self.stderr_path = self.root / "host-stderr.log"
        with self.stderr_path.open("wb") as stderr:
            self.process = subprocess.Popen(command, cwd=str(self.root),
                                            stdout=subprocess.DEVNULL, stderr=stderr)
        endpoint = data_root / "run" / "endpoint.json"
        deadline = time.monotonic() + HOST_START_SECONDS
        while not endpoint.is_file():
            if self.process.poll() is not None:
                raise HarnessError(f"engine host exited at startup ({self.process.returncode}): "
                                   f"{self.diagnostics()}")
            if time.monotonic() > deadline:
                raise HarnessError("engine host did not publish its endpoint")
            time.sleep(0.05)
        configs = [self.root / "cli-a.json", self.root / "cli-b.json"]
        for config in configs:
            environment = _cli_environment(config)
            _run([str(self.binaries.cli), "config", "set", "connection.data_root",
                  str(data_root)], environment)
            _run([str(self.binaries.cli), "auth", "setup", "--execution-access"], environment)
        fixture = self.root / "export" / "fixture.json"
        _run([str(self.binaries.fixture_tool), "write-provider-fixture",
              "--data-root", str(data_root), "--config-a", str(configs[0]),
              "--config-b", str(configs[1]), "--cli", str(self.binaries.cli),
              "--output", str(fixture)])
        exported = json.loads(fixture.read_text(encoding="utf-8"))
        base = urllib.parse.urlparse(exported["base_url"])
        if base.scheme != "https" or base.hostname not in ("127.0.0.1", "::1", "localhost"):
            raise HarnessError("engine endpoint is not loopback HTTPS")
        self.host, self.port = base.hostname, base.port
        self.context = ssl.create_default_context(cafile=exported["ca_file"])
        self.context.check_hostname = False
        self.token = Path(exported["credential_file"]).read_text(encoding="utf-8").strip()

    def diagnostics(self):
        try:
            return self.stderr_path.read_bytes()[-600:].decode("utf-8", "replace").strip()
        except (OSError, AttributeError):
            return ""

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        if self.root is not None:
            for _ in range(20):
                shutil.rmtree(self.root, ignore_errors=True)
                if not self.root.exists():
                    break
                time.sleep(0.1)
            self.root = None

    def request(self, method, path, body=None, media_type="application/json", headers=None):
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context,
                                                 timeout=REQUEST_SECONDS)
        try:
            sent = {"Authorization": f"Bearer {self.token}", "Host": f"{self.host}:{self.port}"}
            sent.update(headers or {})
            payload = None
            if body is not None:
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                sent["Content-Type"] = media_type
            connection.request(method, path, body=payload, headers=sent)
            response = connection.getresponse()
            raw = response.read()
        except (OSError, http.client.HTTPException) as error:
            raise HarnessError(f"engine request failed: {type(error).__name__}") from None
        finally:
            connection.close()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw

    def upload(self, data, media_type):
        status, body = self.request("POST", "/v1/inputs", data, media_type)
        return status, body.get("input_id") if isinstance(body, dict) else None

    def submit(self, target, inputs, parameters, key):
        body = {
            "api_version": "1.0", "support_ref": target.support_ref,
            "task": {"id": target.task_id, "version": target.task_version},
            "runtime_ref": target.runtime_ref, "variant": target.variant,
            "inputs": {role: [{"input_id": input_id}] for role, input_id in inputs.items()},
            "parameters": parameters, "required_features": ["job_execution.we-0.1"],
            "evaluation_consent": False,
        }
        return self.request("POST", "/v1/jobs", body,
                            headers=dict(JOB_CONTRACT, **{"Idempotency-Key": key}))

    def job(self, job_id):
        status, body = self.request("GET", f"/v1/jobs/{job_id}", headers=JOB_CONTRACT)
        if status != 200:
            raise HarnessError(f"job read returned {status}")
        return body

    def wait(self, job_id, states=TERMINAL, timeout=60.0):
        deadline = time.monotonic() + timeout
        while True:
            snapshot = self.job(job_id)
            if snapshot.get("state") in states:
                return snapshot
            if time.monotonic() > deadline:
                raise HarnessError(f"job did not reach {sorted(states)} in {timeout:.0f}s")
            time.sleep(0.05)

    def cancel(self, job_id):
        return self.request("POST", f"/v1/jobs/{job_id}/cancel",
                            {"api_version": "1.0", "required_features": []},
                            headers=dict(JOB_CONTRACT, **{"Idempotency-Key": f"cancel-{job_id}"}))

    def job_count(self):
        status, body = self.request("GET", "/v1/jobs")
        if status != 200:
            raise HarnessError(f"job list returned {status}")
        return len(body["items"])


FRAME_BYTES = 65536
FRAME_SECONDS = 20.0
DIRECT_FRAMES_MAX = 256


class DirectHost:
    """The shared adapter host driven over its own stdin/stdout (``d3d-worker/1``).

    The engine path uses inherited handles instead; both carry the same frames.
    Every frame sent and received is kept for schema verification.
    """

    def __init__(self, python_bin, target, session, scratch, fault=None):
        import importlib.util
        spec = importlib.util.find_spec(ADAPTER_HOST_MODULE)
        if spec is None or spec.origin is None:
            raise HarnessError("dissect3d_adapter_host is not importable")
        host_root = Path(spec.origin).resolve().parent.parent
        environment = {
            "PYTHONPATH": os.pathsep.join([str(host_root), str(target.package_dir)]),
            "PYTHONUTF8": "1", "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
            "DISSECT3D_OFFLINE_MODE": "1", "DISSECT3D_NETWORK_DENIED": "1",
            "DISSECT3D_DISALLOW_UNDECLARED_FALLBACK": "1",
            "PYTORCH_ENABLE_MPS_FALLBACK": "0", "DISSECT3D_WORKER_SESSION": session,
        }
        # Same allowlist shape as the engine launcher: no inherited PATH.
        if os.name == "nt":
            environment["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
            environment["TEMP"] = environment["TMP"] = str(scratch)
        else:
            environment["TMPDIR"] = str(scratch)
        if fault is not None:
            environment["DISSECT3D_TEST_ADAPTER_FAULT"] = fault
        self.sent, self.received = [], []
        self.process = subprocess.Popen(
            [str(python_bin), "-B", "-s", "-m", ADAPTER_HOST_MODULE,
             "--adapter-module", target.module, "--adapter-class", target.adapter_class,
             "--adapter-file", str(target.verified_module_path()),
             "--adapter-sha256", target.adapter_sha256],
            cwd=str(scratch), env=environment, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._lines = queue.Queue(maxsize=32)
        self._stop_reader = threading.Event()
        self._deadline = time.monotonic() + FRAME_SECONDS
        self._writer = None

        def pump():
            with self.process.stdout as stdout:
                while not self._stop_reader.is_set():
                    line = stdout.readline(FRAME_BYTES + 1)
                    while not self._stop_reader.is_set():
                        try:
                            self._lines.put(line, timeout=0.1)
                            break
                        except queue.Full:
                            continue
                    if not line or len(line) > FRAME_BYTES:
                        return

        self._reader = threading.Thread(target=pump, daemon=True)
        self._reader.start()

    def send(self, frame):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise HarnessError("direct adapter session exceeded its time limit")
        line = json.dumps(frame).encode("utf-8") + b"\n"
        if len(line) > FRAME_BYTES:
            raise HarnessError("direct adapter command exceeds its frame limit")
        failure = []

        def write():
            try:
                self.process.stdin.write(line)
                self.process.stdin.flush()
            except OSError as error:
                failure.append(error)

        self._writer = threading.Thread(target=write, daemon=True)
        self._writer.start()
        self._writer.join(timeout=remaining)
        if self._writer.is_alive():
            raise HarnessError("adapter host did not accept a direct command in time")
        if failure:
            raise HarnessError("adapter host closed the direct command pipe") from failure[0]
        self.sent.append(frame)

    def read(self):
        """The next report frame, or None at end of stream."""
        remaining = self._deadline - time.monotonic()
        if remaining <= 0 or len(self.received) >= DIRECT_FRAMES_MAX:
            raise HarnessError("direct adapter session exceeded its frame or time limit")
        try:
            line = self._lines.get(timeout=remaining)
        except queue.Empty:
            raise HarnessError("adapter host sent no report in time") from None
        if not line:
            return None
        if len(line) > FRAME_BYTES or not line.endswith(b"\n"):
            raise HarnessError("adapter host sent an oversized or unterminated frame")
        frame = json.loads(line.decode("utf-8"))
        if not isinstance(frame, dict):
            raise HarnessError("adapter host report is not an object")
        self.received.append(frame)
        return frame

    def finish(self):
        """Wait for exit; returns the exit code (killing a host that hangs)."""
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            code = self.process.wait(timeout=max(0, self._deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = self.process.wait(timeout=FRAME_SECONDS)
            raise HarnessError("adapter host did not exit") from None
        finally:
            self._reader.join(timeout=FRAME_SECONDS)
        return code

    def close(self):
        self._stop_reader.set()
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=FRAME_SECONDS)
        if self._writer is not None:
            self._writer.join(timeout=FRAME_SECONDS)
        try:
            self.process.stdin.close()
        except OSError:
            pass
        self._reader.join(timeout=FRAME_SECONDS)


def adapter_host_processes(module):
    """PIDs of live shared adapter hosts running ``module`` (cross-platform)."""
    marker = ("-m", ADAPTER_HOST_MODULE, "--adapter-module", module)
    found = set()
    if sys.platform.startswith("linux"):
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    argv = (entry / "cmdline").read_bytes().split(b"\0")
                except OSError:
                    continue
                if _matches([a.decode("utf-8", "replace") for a in argv], marker):
                    found.add(int(entry.name))
        return found
    if os.name == "nt":
        script = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
                  f"'*{ADAPTER_HOST_MODULE}*' }} | ForEach-Object {{ \"$($_.ProcessId)`t"
                  "$($_.CommandLine)\" }")
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    else:
        command = ["ps", "-axww", "-o", "pid=,command="]
    output = subprocess.run(command, capture_output=True, text=True, timeout=30,
                            check=False).stdout
    for line in output.splitlines():
        pid, _, text = line.strip().replace("\t", " ").partition(" ")
        if pid.isdigit() and _matches(text.split(), marker):
            found.add(int(pid))
    return found


def _matches(argv, marker):
    words = [word.strip('"') for word in argv]
    return any(tuple(words[i:i + len(marker)]) == marker for i in range(len(words)))
