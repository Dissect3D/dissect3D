"""Isolated engine host for conformance runs.

Each host gets a private temporary root: ``execution_fixture_tool prepare``,
the ``execution_test_host`` with the package under test, two CLI profiles
enrolled with execution access, and a provider fixture exported into a folder
the tool creates owner-private. Hosts are always stopped and their roots
removed, and requests go only to the loopback endpoint the host published.
"""

import hashlib
import http.client
import json
import os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from dissect3d_adapter_host.protocol import decode
from .direct_process import DirectProcess
from .target import _read_bounded

EXE = ".exe" if os.name == "nt" else ""
JOB_CONTRACT = {"Dissect3D-Job-Contract": "we-0.1"}
TERMINAL = {"succeeded", "partial", "failed", "canceled", "interrupted"}
HOST_START_SECONDS = 20.0
REQUEST_SECONDS = 15.0
INVOCATION_SECONDS = 25.0
CONTROL_BYTES_MAX = 262_144
ARTIFACT_BYTES_MAX = 268_435_456
DIAGNOSTIC_BYTES_MAX = 1_048_576
TEARDOWN_SECONDS = 1.0
ADAPTER_HOST_MODULE = "dissect3d_adapter_host"
# Set by the engine for every offline worker.
OFFLINE_ENVIRONMENT = ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "DISSECT3D_OFFLINE_MODE",
                       "DISSECT3D_NETWORK_DENIED")


class HarnessError(RuntimeError):
    """The engine host, its tools or the endpoint could not be used."""


def remaining(deadline, cap):
    seconds = min(cap, deadline - time.monotonic())
    if seconds <= 0:
        raise HarnessError("conformance deadline expired")
    return seconds


class CapturedOutput:
    def __init__(self, pipe):
        self.data = bytearray()
        self.overflow = threading.Event()
        self.reader = threading.Thread(target=self._drain, args=(pipe,), daemon=True)
        self.reader.start()

    def _drain(self, pipe):
        with pipe:
            while chunk := pipe.read(8192):
                available = DIAGNOSTIC_BYTES_MAX - len(self.data)
                self.data.extend(chunk[:available])
                if len(chunk) > available:
                    self.overflow.set()

    def finish(self, deadline=None):
        self.reader.join(timeout=_teardown_wait(deadline))
        if self.reader.is_alive() or self.overflow.is_set():
            raise HarnessError("subprocess output is incomplete or exceeds its limit")
        return bytes(self.data)


def _teardown_wait(deadline):
    return TEARDOWN_SECONDS if deadline is None else max(0, deadline - time.monotonic())


def _kill_and_reap(process, deadline=None):
    if process.poll() is None:
        process.kill()
    try:
        return process.wait(timeout=_teardown_wait(deadline))
    except subprocess.TimeoutExpired:
        raise HarnessError("subprocess did not exit after termination") from None


class PrivateEvidenceReader:
    """Read at most one bounded native-attempt observation stream."""

    def __init__(self, pipe):
        self.launch_id = None
        self.frames = queue.Queue(maxsize=5)
        self.reader = threading.Thread(target=self._drain, args=(pipe,), daemon=True)
        self.reader.start()

    def _drain(self, pipe):
        try:
            for _ in range(4):
                line = pipe.readline(513)
                if not line.endswith(b"\n") or len(line) > 512:
                    break
                row = decode(line)
                self.frames.put_nowait(row)
                if isinstance(row, dict) and row.get("fact", {}).get("kind") == "end":
                    return
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        self.frames.put_nowait(None)

    def collect(self, job_id, attempt_id, timeout=2.0):
        if not (isinstance(job_id, str) and re.fullmatch("job_[0-9a-f]{32}", job_id)
                and isinstance(attempt_id, str) and re.fullmatch("att_[0-9a-f]{32}", attempt_id)):
            raise HarnessError("native evidence has no valid job or attempt binding")
        deadline = time.monotonic() + timeout
        facts = []
        launch = None
        for ordinal in range(1, 5):
            try:
                row = self.frames.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if (not isinstance(row, dict) or
                    set(row) != {"version", "job_id", "attempt_id", "launch_id", "ordinal", "fact"}
                    or row["version"] != "1.0" or row["job_id"] != job_id
                    or row["attempt_id"] != attempt_id or type(row["ordinal"]) is not int
                    or row["ordinal"] != ordinal or not isinstance(row["launch_id"], str)
                    or not re.fullmatch("[0-9a-f]{64}", row["launch_id"])):
                break
            if launch is None:
                launch = row["launch_id"]
            if row["launch_id"] != launch or not isinstance(row["fact"], dict):
                break
            fact = row["fact"]
            if fact == {"kind": "end", "complete": True} and type(fact["complete"]) is bool:
                self.launch_id = launch
                return facts
            if not (
                fact == {"kind": "cancel_acknowledged"}
                or (set(fact) == {"kind", "confirmed"} and fact["kind"] == "native_cleanup"
                    and type(fact["confirmed"]) is bool)
                or (set(fact) == {"kind", "index"} and fact["kind"] == "lowest_omitted_face"
                    and type(fact["index"]) is int and 0 <= fact["index"] <= 1_000_000)
                or _is_guard_fact(fact)
            ):
                break
            facts.append(fact)
        raise HarnessError("native evidence is missing, incomplete or mismatched")


def _is_guard_fact(fact):
    if set(fact) != {"kind", "environment", "intercepted"} or fact["kind"] != "offline_guard":
        return False
    environment = fact["environment"]
    return (isinstance(environment, dict) and set(environment) == set(OFFLINE_ENVIRONMENT)
            and all(type(active) is bool for active in environment.values())
            and type(fact["intercepted"]) is int and 0 <= fact["intercepted"] < 2**32)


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
    # Enrollment replies after a durable commit, which can outlast the CLI's 1 s default.
    environment["DISSECT3D_CONNECT_TIMEOUT_MS"] = str(int(REQUEST_SECONDS * 1000))
    return environment


def _run(command, environment=None, timeout=30, capture=False):
    process = subprocess.Popen(command, env=environment, stderr=subprocess.PIPE,
                               stdout=subprocess.PIPE if capture else subprocess.DEVNULL)
    diagnostics = CapturedOutput(process.stderr)
    output = CapturedOutput(process.stdout) if capture else None
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise HarnessError("subprocess did not finish before its deadline") from None
    finally:
        shutdown = time.monotonic() + TEARDOWN_SECONDS
        _kill_and_reap(process, shutdown)
        diagnostics.finish(shutdown)
        data = output.finish(shutdown) if output else b""
    if code != 0:
        raise HarnessError(f"{Path(command[0]).name} failed ({code})")
    return data


def python_identity(python_bin, deadline):
    """Implementation and version of the interpreter that runs the adapter host."""
    code = "import platform; print(platform.python_implementation(), platform.python_version())"
    output = _run([str(python_bin), "-I", "-B", "-c", code],
                  timeout=remaining(deadline, HOST_START_SECONDS), capture=True)
    return output.decode("ascii", "replace").strip()[:64]


class EngineHost:
    """One running ``execution_test_host`` with one or more catalog packages."""

    def __init__(self, binaries, python_bin, packages, flags=(), deadline=None):
        self.binaries = binaries
        self.python_bin = Path(python_bin)
        self.packages = [Path(p) for p in packages]
        self.flags = list(flags)
        self.root = None
        self.process = None
        self.deadline = deadline if deadline is not None else time.monotonic() + INVOCATION_SECONDS
        self.stderr = None
        self.evidence = None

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
        _run(prepare, timeout=remaining(self.deadline, HOST_START_SECONDS))
        command = [str(self.binaries.engine_host), "--data-root", str(data_root),
                   "--python-bin", str(self.python_bin)]
        for package in self.packages:
            command += ["--catalog-package", str(package)]
        command += self.flags
        evidence_pipe = "--conformance-evidence" in self.flags
        self.process = subprocess.Popen(command, cwd=str(self.root),
                                        stdout=subprocess.PIPE if evidence_pipe else subprocess.DEVNULL,
                                        stderr=subprocess.PIPE)
        self.stderr = CapturedOutput(self.process.stderr)
        if evidence_pipe:
            self.evidence = PrivateEvidenceReader(self.process.stdout)
        endpoint = data_root / "run" / "endpoint.json"
        deadline = min(self.deadline, time.monotonic() + HOST_START_SECONDS)
        while not endpoint.is_file():
            if self.process.poll() is not None:
                raise HarnessError(f"engine host exited at startup ({self.process.returncode})")
            if time.monotonic() > deadline:
                raise HarnessError("engine host did not publish its endpoint")
            time.sleep(0.05)
        configs = [self.root / "cli-a.json", self.root / "cli-b.json"]
        for config in configs:
            environment = _cli_environment(config)
            _run([str(self.binaries.cli), "config", "set", "connection.data_root",
                  str(data_root)], environment, timeout=remaining(deadline, HOST_START_SECONDS))
            _run([str(self.binaries.cli), "auth", "setup", "--execution-access"], environment,
                 timeout=remaining(deadline, HOST_START_SECONDS))
        fixture = self.root / "export" / "fixture.json"
        _run([str(self.binaries.fixture_tool), "write-provider-fixture",
              "--data-root", str(data_root), "--config-a", str(configs[0]),
              "--config-b", str(configs[1]), "--cli", str(self.binaries.cli),
              "--output", str(fixture)], timeout=remaining(deadline, HOST_START_SECONDS))
        exported = decode(_read_bounded(fixture, CONTROL_BYTES_MAX, deadline))
        base = urllib.parse.urlparse(exported["base_url"])
        if base.scheme != "https" or base.hostname not in ("127.0.0.1", "::1"):
            raise HarnessError("engine endpoint is not loopback HTTPS")
        self.host, self.port = base.hostname, base.port
        ca = _read_bounded(Path(exported["ca_file"]), CONTROL_BYTES_MAX, deadline)
        self.context = ssl.create_default_context(cadata=ca.decode("ascii") if ca.startswith(b"-----BEGIN") else ca)
        self.context.check_hostname = False
        self.token = _read_bounded(Path(exported["credential_file"]), 4096, deadline).decode().strip()

    def stop(self):
        shutdown = time.monotonic() + TEARDOWN_SECONDS
        try:
            if self.process is not None and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    _kill_and_reap(self.process, shutdown)
            if self.evidence is not None:
                self.evidence.reader.join(timeout=_teardown_wait(shutdown))
                if self.evidence.reader.is_alive():
                    raise HarnessError("native evidence pipe did not close")
                self.process.stdout.close()
            if self.stderr is not None:
                self.stderr.finish(shutdown)
        finally:
            if self.root is not None:
                while self.root.exists():
                    try:
                        shutil.rmtree(self.root)
                    except OSError:
                        if time.monotonic() >= shutdown:
                            raise HarnessError("test host root could not be removed") from None
                        time.sleep(0.05)
                self.root = None

    def request(self, method, path, body=None, media_type="application/json", headers=None,
                verify_artifact=None, verify_manifest=False):
        deadline = min(self.deadline, time.monotonic() + REQUEST_SECONDS)
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context,
                                                 timeout=remaining(deadline, REQUEST_SECONDS))
        canceled = threading.Event()
        response = None
        try:
            connection.connect()
            remaining(deadline, REQUEST_SECONDS)
            transport = connection.sock

            def interrupt():
                # A timed wait can return early on Windows. Recheck the absolute deadline.
                while (seconds := deadline - time.monotonic()) > 0:
                    if canceled.wait(seconds):
                        return
                if canceled.is_set():
                    return
                try:
                    transport.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            threading.Thread(target=interrupt, daemon=True).start()
            sent = {"Authorization": f"Bearer {self.token}", "Host": f"{self.host}:{self.port}"}
            sent.update(headers or {})
            payload = None
            if body is not None:
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                sent["Content-Type"] = media_type
            connection.request(method, path, body=payload, headers=sent)
            response = connection.getresponse()
            declared = response.length
            limit = CONTROL_BYTES_MAX
            digest = None
            if verify_artifact is not None:
                limit, expected = verify_artifact
                if (response.status != 200 or declared != limit
                        or response.getheader("X-Content-SHA256") != expected):
                    raise HarnessError("committed artifact headers do not match the manifest")
                digest = hashlib.sha256()
            if declared is not None and not 0 <= declared <= limit:
                raise HarnessError("engine response exceeds its byte limit")
            raw = bytearray()
            received = 0
            while received <= limit:
                remaining(deadline, REQUEST_SECONDS)
                chunk = response.read1(min(65_536, limit + 1 - received))
                if not chunk:
                    break
                received += len(chunk)
                if digest is None:
                    raw.extend(chunk)
                else:
                    digest.update(chunk)
            remaining(deadline, REQUEST_SECONDS)
            if received > limit or (declared is not None and received != declared):
                raise HarnessError("engine response is truncated or exceeds its byte limit")
            if digest is not None:
                if digest.hexdigest() != expected:
                    raise HarnessError("committed artifact digest differs from the manifest")
                return response.status, None
            if verify_manifest and response.status == 200 and (
                    declared is None or response.getheader("X-Content-SHA256")
                    != hashlib.sha256(raw).hexdigest()):
                raise HarnessError("result manifest differs from its committed digest or length")
        except (OSError, http.client.HTTPException) as error:
            remaining(deadline, REQUEST_SECONDS)
            raise HarnessError(f"engine request failed: {type(error).__name__}") from None
        finally:
            canceled.set()
            if response is not None:
                response.close()
            connection.close()
        try:
            return response.status, decode(raw)
        except ValueError:
            raise HarnessError("engine emitted an invalid JSON control response") from None

    def manifest(self, result_id):
        """The published manifest, verified against its committed digest and length."""
        return self.request("GET", f"/v1/results/{result_id}/manifest", verify_manifest=True)

    def results(self):
        """Every result ID the live result surface lists for this host."""
        status, body = self.request("GET", "/v1/results")
        if status != 200 or body["truncated"] is not False:
            raise HarnessError("live result list is unavailable or incomplete")
        return [item["result_id"] for item in body["items"]]

    def verify_artifact(self, descriptor):
        artifact = descriptor["artifact_id"]
        length, digest = descriptor["byte_length"], descriptor["sha256"]
        if (not re.fullmatch("art_[0-9a-f]{32}", artifact)
                or type(length) is not int or not 1 <= length <= ARTIFACT_BYTES_MAX
                or not re.fullmatch("[0-9a-f]{64}", digest)):
            raise HarnessError("committed artifact descriptor has invalid identity or bounds")
        self.request("GET", f"/v1/artifacts/{artifact}", verify_artifact=(length, digest))

    def upload(self, data, media_type):
        status, body = self.request("POST", "/v1/inputs", data, media_type)
        return status, body.get("input_id") if isinstance(body, dict) else None

    def submit(self, target, inputs, parameters, key):
        body = {
            "api_version": "1.0", "support_ref": target.support_ref,
            "task": {"id": target.task_id, "version": target.task_version},
            "runtime_ref": target.runtime_ref, "variant": target.variant,
            "inputs": {role: [{"input_id": input_id} for input_id in members]
                       for role, members in inputs.items()},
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
        status, body = self.request("GET", "/v1/jobs", headers=JOB_CONTRACT)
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

    def __init__(self, python_bin, target, session, scratch, fault=None, deadline=None,
                 *, installed_site=None, probe_environment=None, diagnostics=None):
        if installed_site is None:
            import importlib.util
            spec = importlib.util.find_spec(ADAPTER_HOST_MODULE)
            if spec is None or spec.origin is None:
                raise HarnessError("dissect3d_adapter_host is not importable")
            host_root = Path(spec.origin).resolve().parent.parent
            pythonpath = os.pathsep.join([str(host_root), str(target.package_dir)])
        else:
            pythonpath = str(installed_site)
        environment = {
            "PYTHONPATH": pythonpath,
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
        if installed_site is not None:
            environment["PYTHONHOME"] = str(Path(python_bin).parents[0 if os.name == "nt" else 1])
        environment.update(probe_environment or {})
        self._deadline = min(time.monotonic() + FRAME_SECONDS,
                             deadline if deadline is not None else float("inf"))
        remaining(self._deadline, FRAME_SECONDS)
        self.sent, self.received = [], []
        self._lines = queue.Queue(maxsize=32)
        self._stop_reader = threading.Event()
        self._writer = None
        self._close_error = None
        self._closed = False
        flags = ["-B", "-s", "-S"] if installed_site is not None else ["-B", "-s"]
        command = [str(python_bin), *flags, "-m", ADAPTER_HOST_MODULE,
             "--adapter-module", target.module, "--adapter-class", target.adapter_class,
             "--adapter-file", str(target.verified_module_path(self._deadline)),
             "--adapter-sha256", target.adapter_sha256]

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
        self._scope = DirectProcess(command, self._deadline, cwd=str(scratch), env=environment,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=diagnostics if diagnostics is not None else subprocess.DEVNULL)
        self.process = self._scope.process
        try:
            self._reader.start()
        except BaseException:
            self._stop_reader.set()
            try:
                self._terminate(time.monotonic() + TEARDOWN_SECONDS)
            finally:
                if self._reader.ident is None:
                    self.process.stdout.close()
                self._close_commands()
            raise

    @property
    def deadline(self):
        return self._deadline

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
        frame = decode(line)
        if not isinstance(frame, dict):
            raise HarnessError("adapter host report is not an object")
        self.received.append(frame)
        return frame

    def finish(self):
        """Wait for normal exit and tear down the subprocess scope."""
        try:
            if self._writer is None or not self._writer.is_alive():
                self._close_commands()
            self._scope.wait_for_exit(self._deadline)
        except subprocess.TimeoutExpired:
            raise HarnessError("adapter host did not exit") from None
        finally:
            self.close()
        return self.process.returncode

    def _close_commands(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass

    def close_input(self):
        """End a direct pipe session that reported a terminal phase failure."""
        self._close_commands()

    def close(self):
        if self._close_error:
            raise HarnessError(self._close_error)
        if self._closed:
            return
        deadline = time.monotonic() + TEARDOWN_SECONDS
        self._stop_reader.set()
        try:
            try:
                self._terminate(deadline)
                self._check_close_deadline(deadline)
            finally:
                writer_stuck = self._close_pipes(deadline)
            self._check_close_deadline(deadline)
            if writer_stuck:
                raise HarnessError("direct adapter command pipe did not close")
            if self._reader.is_alive():
                raise HarnessError("direct adapter report pipe did not close")
            self._check_close_deadline(deadline)
        except HarnessError as error:
            if os.name == "nt":
                self._close_error = str(error)
            raise
        self._closed = True

    @staticmethod
    def _check_close_deadline(deadline):
        if os.name == "nt" and time.monotonic() >= deadline:
            raise HarnessError("direct adapter process tree cleanup exceeded its deadline")

    def _close_pipes(self, deadline):
        writer_stuck = False
        if self._writer is not None:
            self._writer.join(timeout=_teardown_wait(deadline))
            writer_stuck = self._writer.is_alive()
        if not writer_stuck:
            self._close_commands()
        self._reader.join(timeout=_teardown_wait(deadline))
        return writer_stuck

    def _terminate(self, deadline):
        try:
            self._scope.terminate(deadline)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise HarnessError("direct adapter process scope did not terminate") from error


def adapter_host_processes(module, deadline=None):
    """PID and native creation observation for live hosts running ``module``."""
    marker = ("-m", ADAPTER_HOST_MODULE, "--adapter-module", module)
    deadline = deadline if deadline is not None else time.monotonic() + REQUEST_SECONDS
    found = set()
    if sys.platform.startswith("linux"):
        for count, entry in enumerate(Path("/proc").iterdir(), 1):
            remaining(deadline, REQUEST_SECONDS)
            if count > 4096:
                raise HarnessError("native process enumeration exceeds its limit")
            if entry.name.isdigit():
                try:
                    with (entry / "cmdline").open("rb") as command_line:
                        raw = command_line.read(65_537)
                except OSError:
                    continue
                if len(raw) > 65_536:
                    raise HarnessError("native process command exceeds its limit")
                argv = raw.split(b"\0")
                if _matches([a.decode("utf-8", "replace") for a in argv], marker):
                    try:
                        with (entry / "stat").open("rb") as native_fact:
                            tail = native_fact.read(4097).rsplit(b")", 1)[-1].split()
                    except FileNotFoundError:
                        continue
                    if len(tail) <= 19 or not tail[19].isdigit():
                        raise HarnessError("native worker creation observation is incomplete")
                    found.add((int(entry.name), tail[19].decode("ascii")))
        return found
    if os.name == "nt":
        script = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
                  f"'*{ADAPTER_HOST_MODULE}*' }} | ForEach-Object {{ \"$($_.ProcessId)`t"
                  "$($_.CreationDate.ToFileTimeUtc())`t"
                  "$($_.CommandLine)\" }")
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    else:
        command = ["ps", "-axww", "-o", "pid=,lstart=,command="]
    output = _run(command, timeout=remaining(deadline, REQUEST_SECONDS), capture=True).decode(
        "utf-8", "replace")
    for line in output.splitlines():
        if os.name == "nt":
            fields = line.strip().split("\t", 2)
        else:
            parts = line.split(None, 6)
            fields = [parts[0], " ".join(parts[1:6]), parts[6]] if len(parts) == 7 else []
        if len(fields) == 3 and fields[0].isdigit() and _matches(fields[2].split(), marker):
            if not fields[1]:
                raise HarnessError("native worker creation observation is incomplete")
            found.add((int(fields[0]), fields[1]))
    return found


def _matches(argv, marker):
    words = [word.strip('"') for word in argv]
    return any(tuple(words[i:i + len(marker)]) == marker for i in range(len(words)))
