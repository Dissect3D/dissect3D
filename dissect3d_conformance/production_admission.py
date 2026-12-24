"""Bounded subprocess access to the ordinary CLI and the kit admission helper."""

import json
import hashlib
import os
import queue
import subprocess
import threading
import time

from dissect3d_adapter_host.protocol import decode
from . import KIT_VERSION, checks, wire_schema
from .qualify import execution_seconds, require
from .receipt import ReceiptError
from .target import _open_regular, _read_bounded, confined_path, sha256

MAX_FRAME_BYTES = 1_100_000
ADMISSION_VERSION = "1.0"
PIN_ENV = "DISSECT3D_QUALIFICATION_PIN"
TERMINAL = {"succeeded", "partial", "failed", "canceled", "interrupted"}


def _remaining(deadline, cap):
    left = min(deadline - time.monotonic(), cap)
    require(left > 0, "qualification deadline expired")
    return left


def _encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


class OrdinaryCli:
    def __init__(self, binary, config, deadline):
        self.binary = binary
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.upper().startswith("DISSECT3D_")}
        self.environment["DISSECT3D_CONFIG_FILE"] = str(config)
        self.deadline = deadline

    def call(self, *args, cap=15, teardown=False):
        end = time.monotonic() + cap if teardown else self.deadline
        command = [str(self.binary), "--json", "--non-interactive", *map(str, args)]
        with subprocess.Popen(command, env=self.environment, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            result = queue.Queue(maxsize=1)

            def read():
                try:
                    result.put(process.stdout.read(MAX_FRAME_BYTES + 1))
                except OSError:
                    result.put(None)

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            try:
                raw = result.get(timeout=_remaining(end, cap))
                require(raw is not None and 0 < len(raw) <= MAX_FRAME_BYTES,
                        "ordinary CLI returned invalid or oversized output")
                reply = decode(raw)
                status = process.wait(timeout=_remaining(end, cap))
                if status != 0 or reply["ok"] is not True:
                    # Never relay arbitrary error strings, arguments or profile paths.
                    if args[:2] == ("models", "prepare"):
                        error = reply.get("error") if isinstance(reply, dict) else None
                        timeout = (status == 14 and isinstance(error, dict)
                                   and error.get("category") == "observation_timeout")
                        detail = ", observation_timeout" if timeout else ""
                        raise ReceiptError(f"ordinary CLI refused models prepare (exit {status}{detail})")
                    raise ReceiptError(f"ordinary CLI refused {' '.join(map(str, args[:2]))}")
                return reply["data"]
            except (queue.Empty, subprocess.TimeoutExpired) as error:
                raise ReceiptError("ordinary CLI did not respond within its deadline") from error
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=2)
                reader.join(timeout=1)

    def wait(self, job_id):
        while True:
            snapshot = self.call("jobs", "show", job_id)
            if snapshot["state"] in TERMINAL:
                return snapshot
            time.sleep(_remaining(self.deadline, 0.08))


def run_cancellation(cli, helper, job_id):
    while True:
        snapshot = cli.call("jobs", "show", job_id)
        require(snapshot["state"] not in TERMINAL, "job finished before the observed cancellation window")
        if snapshot["state"] == "running" and snapshot["phase"] == "executing":
            census = helper.call("census")
            require(census["matching_workers"] <= 1 and census["observed_workers"] <= 1,
                    "more than one worker identity matches the cancellation launch")
            if census["matching_workers"] == 1 and census["observed_workers"] == 1:
                cli.call("jobs", "cancel", job_id)
                break
        time.sleep(_remaining(cli.deadline, 0.03))
    snapshot = cli.wait(job_id)
    require(snapshot["state"] == "canceled" and snapshot["cleanup"]["status"] == "confirmed"
            and not snapshot["result_ids"],
            "cancellation did not settle with confirmed cleanup")
    observation = cli.call("jobs", "observation", job_id)
    require(not wire_schema.validate_named(observation, wire_schema.ATTEMPT_OBSERVATION)
            and observation["available"] is True, "cancellation has no complete launch observation")
    launch = observation["observation"]
    require(launch["cancel_acknowledged"] is True and launch["complete"] is True
            and launch["native_cleanup"] == {"confirmed": True, "evidence_kind": "live_termination"}
            and all(snapshot[key] == launch[key] for key in ("job_id", "attempt_id")),
            "cancellation did not have a legal acknowledgement for the observed launch")
    census = helper.call("census")
    require(census["observed_workers"] == 1 and census["surviving_descendants"] == 0,
            "cancellation worker or a tracked descendant survived")
    return snapshot, observation, {"observed_workers": census["observed_workers"],
                                   "leaked_workers": census["surviving_descendants"]}


class Admission:
    """Rust retains the bootstrap snapshot, credential and exact process handle."""

    def __init__(self, helper, environment, deadline):
        self.deadline = deadline
        self.pin = None
        self.process = subprocess.Popen(
            [str(helper)], env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0,
        )
        try:
            require(self.call("version") == {"version": ADMISSION_VERSION},
                    "qualification admission helper version mismatch")
        except BaseException:
            self.close()
            raise

    def call(self, kind, **fields):
        request = _encode({"version": ADMISSION_VERSION, "request": {"kind": kind, **fields}}) + b"\n"
        require(len(request) <= MAX_FRAME_BYTES, "qualification admission request exceeds its bound")
        results = queue.Queue(maxsize=1)

        def exchange():
            try:
                pending = memoryview(request)
                while pending:
                    count = self.process.stdin.write(pending)
                    if not count:
                        raise OSError("qualification helper pipe closed")
                    pending = pending[count:]
                results.put(self.process.stdout.readline(MAX_FRAME_BYTES + 1))
            except OSError:
                results.put(None)

        worker = threading.Thread(target=exchange, daemon=True)
        worker.start()
        try:
            response = results.get(timeout=_remaining(self.deadline, 25))
        except queue.Empty as error:
            raise ReceiptError("qualification admission request timed out") from error
        require(response and len(response) <= MAX_FRAME_BYTES and response.endswith(b"\n"),
                "invalid qualification admission frame")
        reply = decode(response)
        if (isinstance(reply, dict) and reply.keys() == {"version", "ok", "error"}
                and reply["version"] == ADMISSION_VERSION and reply["ok"] is False):
            raise ReceiptError(f"qualification admission refused {kind}")
        require(isinstance(reply, dict) and reply.keys() == {"version", "ok", "data"}
                and reply["version"] == ADMISSION_VERSION and reply["ok"] is True,
                "qualification admission response version or shape mismatch")
        return reply["data"]

    def start(self):
        response = self.call("launch")
        pin = response.get("pin")
        require(response.keys() == {"pin"} and isinstance(pin, str) and len(pin) == 64
                and all(char in "0123456789abcdef" for char in pin), "invalid launch pin")
        self.pin = pin
        return pin

    def close(self):
        process = self.process
        try:
            # EOF permits Rust to retire the exact launched process on errors.
            # An active exchange owns the writer lock, so do not wait on it.
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired as error:
                process.kill()
                process.wait(timeout=2)
                raise ReceiptError("qualification admission helper did not shut down") from error
        finally:
            process.stdout.close()


class AdmissionVectors:
    def __init__(self, helper, cli, creator, consent):
        self.helper, self.cli, self.creator, self.consent = helper, cli, creator, consent

    def request(self, method, path, body, media):
        require(method == "POST" and path in {"/v1/jobs", "/v1/inputs"}, "invalid kit admission route")
        reply = self.helper.call("raw", pin=self.helper.pin, creator=self.creator,
                                 route="job" if path == "/v1/jobs" else "input",
                                 media=media, bytes=list(body))
        return reply["status"], reply["body"]

    def upload(self, data, media):
        status, body = self.request("POST", "/v1/inputs", data, media)
        return status, body.get("input_id")

    def submit(self, target, inputs, parameters, _key):
        body = _encode({
            "api_version": "1.0", "support_ref": target.support_ref,
            "task": {"id": target.task_id, "version": target.task_version},
            "runtime_ref": target.runtime_ref, "variant": target.variant,
            "inputs": {role: [{"input_id": input_id} for input_id in ids] for role, ids in inputs.items()},
            "parameters": parameters, "required_features": ["job_execution.we-0.1"],
            "evaluation_consent": self.consent, "execution": {"timeout_ms": execution_seconds(target) * 1000},
        })
        return self.request("POST", "/v1/jobs", body, "application/json")

    def jobs(self):
        cursor = None
        for _ in range(25):
            page = self.helper.call("list", pin=self.helper.pin, creator=self.creator, cursor=cursor)
            require(page["job_contract"] == "we-0.1", "unexpected admission job contract")
            yield from page["items"]
            cursor = page["next_cursor"]
            if cursor is None:
                return
        raise ReceiptError("qualification job listing exceeds its page bound")

    def job_count(self):
        return sum(1 for _ in self.jobs())

    def wait(self, job_id):
        snapshot = self.cli.wait(job_id)
        require(snapshot["cleanup"]["status"] == "confirmed",
                "admission companion did not establish cleanup")
        return snapshot


def verify_download_rows(root, rows, descriptors, manifest_bytes, deadline):
    """Match the authenticated downloader's exact installed row inventory."""
    require(isinstance(rows, list) and 1 <= len(descriptors) <= 64 and len(rows) == len(descriptors) + 1,
            "download row inventory differs from its manifest")
    compare_keys = {"artifact_id", "filename", "byte_length", "sha256"}
    expected = {item["artifact_id"]: {key: item[key] for key in compare_keys} for item in descriptors}
    require(len(expected) == len(descriptors), "manifest names duplicate artifacts")
    manifest_row = {"filename": "manifest.json", "byte_length": len(manifest_bytes),
                    "sha256": sha256(manifest_bytes)}
    seen = set()
    found_manifest = False
    filenames = {"manifest.json"}
    for row in rows:
        require(isinstance(row, dict) and type(row.get("byte_length")) is int, "invalid download row")
        if "artifact_id" not in row:
            require(not found_manifest and row == manifest_row, "manifest save row is invalid")
            found_manifest = True
            continue
        artifact = row["artifact_id"]
        filename = row["filename"]
        require(artifact in expected and artifact not in seen and row == expected[artifact]
                and filename.casefold() not in filenames and "/" not in filename
                and 0 < row["byte_length"] <= 268_435_456, "invalid saved artifact row")
        path = confined_path(root, filename)
        digest = hashlib.sha256()
        length = 0
        with _open_regular(path, row["byte_length"], deadline) as source:
            while True:
                _remaining(deadline, 30)
                chunk = source.read(min(65_536, row["byte_length"] + 1 - length))
                if not chunk:
                    break
                length += len(chunk)
                require(length <= row["byte_length"], "saved artifact exceeds its recorded length")
                digest.update(chunk)
        require(length == row["byte_length"] and digest.hexdigest() == row["sha256"],
                "saved artifact differs from the downloaded bytes")
        seen.add(artifact)
        filenames.add(filename.casefold())
    require(found_manifest and seen == expected.keys(), "download inventory is incomplete")
    return len(seen)


def collect_download(root, download, snapshot, target, deadline):
    raw = _read_bounded(root / "manifest.json", 262_144, deadline)
    manifest = decode(raw)
    require(not wire_schema.validate_named(manifest, wire_schema.MANIFEST),
            "downloaded manifest did not match the full part-set schema")
    require(download["complete"] is True
            and all(download[key] == manifest[key] for key in ("result_id", "job_id", "attempt_id", "publication_id"))
            and snapshot["result_ids"] == [manifest["result_id"]]
            and all(snapshot[key] == manifest[key] for key in ("job_id", "attempt_id")),
            "authenticated download and published manifest identities disagree")
    count = verify_download_rows(root, download["files"], manifest["files"], raw, deadline)
    validation = manifest["validation"]
    expected_segmentation = True if target.task_shape == checks.SEGMENTATION else None
    require(validation["validator_id"] == "dissect3d.part_set.validator"
            and validation["validator_revision"] == "1"
            and validation["policy"] == "part-set-declaration-v1"
            and validation["geometry_valid"] is True and validation["part_count_valid"] is True
            and validation["segmentation_valid"] is expected_segmentation,
            "downloaded manifest lacks engine part-set validator evidence")
    provenance = manifest["provenance"]
    preprocess = provenance["preprocessing_path"]
    require(isinstance(preprocess, str) and bool(preprocess.strip())
            and provenance["conformance_kit_version"] == KIT_VERSION,
            "live provenance lacks preprocessing or qualification-kit evidence")
    return manifest, {"result_id": manifest["result_id"], "manifest_verified": True,
                      "validated_download": True, "verified_artifact_count": count,
                      "expected_artifact_count": len(manifest["files"])}
