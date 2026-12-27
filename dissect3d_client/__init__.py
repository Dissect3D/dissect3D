"""Standard-library client for the Dissect3D local API."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode
from unicodedata import category

__all__ = [
    "ApiError", "Client", "ClientError", "Incompatible", "TransportError",
    "UncertainRequest", "encode_request",
]

_API = "1.0"
_JOB = "we-0.1"
_JOB_HEADER = {"Dissect3D-Job-Contract": _JOB}
_RESULT_FEATURE = "result_publication.rp-0.1"
_PART_SET_FEATURE = "result_publication.part-set-1.0"
_WHOLE_MESH_FEATURE = "result_publication.whole-mesh-1.0"
_COPY_FORMATS = {_RESULT_FEATURE: ("obj", "application/octet-stream"),
                 _WHOLE_MESH_FEATURE: ("glb", "model/gltf-binary")}
_PART_SET_MESH_FORMATS = {"obj": "model/obj", "glb": "model/gltf-binary"}
_JSON_LIMIT = 262_144
_REQUEST_LIMIT = 65_536
_TRANSFER_LIMIT = 268_435_456
_CHUNK = 65_536
_TRANSIENT = {
    "busy", "engine_recovering", "engine_stopping", "engine_unavailable",
    "persistence_unavailable", "profile_busy", "storage_unavailable", "store_unavailable",
}
_CAPABILITIES = {
    "discovery": ("version", _API, "operations", []),
    "job_execution": ("contract_version", _JOB, "operations", ["job_execution.we-0.1"]),
    "preparation": ("contract_version", "prep-1.0", "supported_kinds", []),
    "result_publication": ("contract_version", "rp-0.1", "operations", [_RESULT_FEATURE]),
}


class ClientError(RuntimeError):
    """A safe diagnostic about a local request or its response."""


class Incompatible(ClientError):
    """A local identity, API generation or required capability did not match."""


class TransportError(ClientError):
    """A connection, read or bounded observation could not complete."""


class UncertainRequest(TransportError):
    """A mutation may have reached the engine. Recover before sending new work."""


class ApiError(ClientError):
    """A typed engine rejection with the public error code and correlation ID."""

    def __init__(self, status, code, retryable=False, correlation_id=None):
        self.status = status
        self.code = code
        self.retryable = retryable
        self.correlation_id = correlation_id
        super().__init__(f"Dissect3D request rejected ({status}, {code})")


@dataclass(frozen=True)
class _Connection:
    installation_id: str
    instance_id: str
    client_id: str
    anchor_sha256: bytes
    port: int
    tls: ssl.SSLContext
    authorization: str = field(repr=False)

    def binding(self):
        return self.installation_id, self.client_id, self.anchor_sha256


def encode_request(document):
    """Encode a bounded JSON request once and retain those bytes for replay."""
    body = json.dumps(
        document, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    if not 0 < len(body) <= _REQUEST_LIMIT:
        raise ValueError("Request exceeds the 65,536-byte limit")
    return body


def _record(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate key")
        return result

    def invalid_constant(_):
        raise ValueError("Non-finite value")

    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                            parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise ClientError("Invalid Dissect3D JSON response") from None
    if not isinstance(result, dict):
        raise ClientError("Expected a Dissect3D JSON object")
    return result


def _matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _id(value, prefix):
    if not _matches(value, prefix + r"[0-9a-f]{32}"):
        raise ValueError(f"Expected a {prefix} identifier")
    return value


def _octets(value, limit):
    if not isinstance(value, list) or not 0 < len(value) <= limit:
        raise ValueError("Invalid connection bytes")
    return bytes(value)


def _header(response, name):
    values = response.headers.get_all(name, [])
    if len(values) > 1:
        raise ClientError("Duplicate Dissect3D response header")
    return values[0] if values else None


def _size(response):
    size = _header(response, "Content-Length")
    if not _matches(size, r"[0-9]{1,12}"):
        raise ClientError("Invalid Dissect3D response length")
    return int(size)


def _manifest_files(files, feature):
    if not isinstance(files, list) or not 1 <= len(files) <= 64:
        raise Incompatible("Result manifest file table exceeds its profile bounds")
    artifact_ids, filenames = set(), set()
    for entry in files:
        if not isinstance(entry, dict):
            raise Incompatible("Invalid result manifest file")
        artifact_id, filename = entry.get("artifact_id"), entry.get("filename")
        form, media_type = entry.get("format"), entry.get("media_type")
        length = entry.get("byte_length")
        if (not _matches(artifact_id, r"art_[0-9a-f]{32}")
                or not _matches(filename, r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
                or filename.endswith(".")
                or filename.lower() == "manifest.json"
                or not _matches(form, r"[a-z0-9][a-z0-9_.-]*")
                or not _matches(media_type, r"[a-z0-9!#$&^_.+\-]+/[a-z0-9!#$&^_.+\-]+")
                or len(media_type) > 128
                or type(length) is not int or not 0 < length <= _TRANSFER_LIMIT
                or not _matches(entry.get("sha256"), r"[0-9a-f]{64}")
                or type(entry.get("mandatory")) is not bool
                or entry.get("availability") not in ("available", "data_deleted", "artifact_unavailable")
                or artifact_id in artifact_ids or filename.lower() in filenames):
            raise Incompatible("Invalid or ambiguous result manifest file table")
        if (feature == _PART_SET_FEATURE and form in _PART_SET_MESH_FORMATS
                and media_type != _PART_SET_MESH_FORMATS[form]):
            raise Incompatible("Part-set mesh media type disagrees with its format")
        artifact_ids.add(artifact_id)
        filenames.add(filename.lower())
    if feature in _COPY_FORMATS:
        expected = _COPY_FORMATS[feature]
        file = files[0]
        if (len(files) != 1 or (file["format"], file["media_type"]) != expected
                or file.get("role") != "mesh" or file["mandatory"] is not True
                or file.get("availability") != "available"
                or file.get("fidelity") != "byte_preserving_copy"
                or file["byte_length"] > 1_048_576
                or (feature == _WHOLE_MESH_FEATURE and file["filename"] != "mesh.glb")):
            raise Incompatible("Result file layout does not match the advertised mesh profile")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TransportError("Dissect3D observation deadline elapsed")
    return remaining


def _json_bytes(response):
    size = _size(response)
    if (size > _JSON_LIMIT or _header(response, "Content-Type") != "application/json"
            or _header(response, "Transfer-Encoding") is not None
            or _header(response, "Content-Encoding") is not None):
        raise ClientError("Invalid or oversized Dissect3D JSON response")
    raw = _read(response, size)
    if len(raw) != size:
        raise TransportError("Dissect3D response ended early")
    return raw


def _read(response, size):
    try:
        return response.read(size)
    except (OSError, http.client.HTTPException):
        raise TransportError("Dissect3D response body could not be read") from None


def _api_error(response):
    data = _record(_json_bytes(response))
    error = data.get("error")
    if (data.get("api_version") != _API or not isinstance(error, dict)
            or not _matches(error.get("code"), r"[a-z0-9_]{1,80}")
            or type(error.get("retryable")) is not bool
            or not _matches(error.get("correlation_id"), r"corr_[0-9a-f]{32}")):
        raise ClientError("Invalid Dissect3D error response")
    return ApiError(response.status, error["code"], error["retryable"], error["correlation_id"])


def _idempotency(key):
    if not _matches(key, r"[a-zA-Z0-9_.:\-]{1,128}"):
        raise ValueError("Invalid idempotency key")
    return {"Idempotency-Key": key}


class Client:
    """Connect a dedicated local CLI profile and use the public HTTPS API directly."""

    def __init__(self, executable, config, *, timeout=5.0):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Timeout must be positive and finite")
        executable, config = Path(executable), Path(config)
        if not executable.is_absolute() or not config.is_absolute():
            raise ValueError("CLI executable and configuration paths must be absolute")
        self._command = [str(executable), "--json", "auth", "connection", "--pipe"]
        self._env = {**os.environ, "DISSECT3D_CONFIG_FILE": str(config)}
        self._timeout = timeout
        self._connection = None
        self.reconnect()

    @property
    def client_id(self):
        return self._connection.client_id

    @property
    def installation_id(self):
        return self._connection.installation_id

    def reconnect(self, *, timeout=None):
        """Rediscover a running instance, retaining the existing installation and client pin."""
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        try:
            run = subprocess.run(self._command, env=self._env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=_remaining(deadline), check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise TransportError("Could not obtain a verified local connection from the CLI") from None
        if run.returncode != 0:
            self._connection_failure(run)
        if not 0 < len(run.stdout) <= 16_384:
            raise Incompatible("Invalid connection handoff size")
        material = _record(run.stdout)
        if material.get("connection_version") != _API:
            raise Incompatible("Use a CLI that supports connection handoff version 1.0")
        endpoint = re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})/?",
                                str(material.get("base_url", "")))
        try:
            port = int(endpoint[1]) if endpoint else 0
            anchor = _octets(material["trust_anchor_der"], 16_384)
            pin = _octets(material["trust_anchor_sha256"], 32)
            installation = _id(material["installation_id"], "ins_")
            client_id = _id(material["client_id"], "cli_")
            instance = _id(material["instance_id"], "eng_")
            secret = material["secret_hex"]
            if (not 0 < port <= 65535 or hashlib.sha256(anchor).digest() != pin
                    or not _matches(secret, r"[0-9a-f]{64}")):
                raise ValueError("Invalid connection fields")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_verify_locations(cadata=anchor)
        except (KeyError, TypeError, ValueError, ssl.SSLError):
            raise Incompatible("Invalid local connection material") from None
        selected = _Connection(installation, instance, client_id, pin, port, context,
                               f"Bearer {client_id}.{secret}")
        previous = self._connection
        if previous is not None and previous.binding() != selected.binding():
            raise Incompatible("Selected installation, trust anchor or client changed")
        self._connection = selected
        try:
            info = self.info(timeout=_remaining(deadline))
            status = self._json("GET", "/v1/auth/status", timeout=_remaining(deadline))
            if (status.get("client_id") != client_id or status.get("active") is not True
                    or status.get("instance_id") != instance
                    or status.get("installation_id") != installation):
                raise Incompatible("Engine did not confirm the selected client identity")
        except BaseException:
            self._connection = previous
            raise
        return info

    @staticmethod
    def _connection_failure(run):
        if run.returncode in (3, 7):
            raise TransportError("Selected engine or profile is temporarily unavailable")
        if run.returncode == 4:
            raise ClientError("Enroll the selected profile or verify its installation trust")
        raise Incompatible("Check the CLI version, profile configuration and installation trust")

    @contextmanager
    def _request(self, method, path, *, body=None, headers=None, timeout=None):
        selected = self._connection
        connection = http.client.HTTPSConnection(
            "127.0.0.1", selected.port, timeout=timeout or self._timeout, context=selected.tls,
        )
        try:
            try:
                connection.request(method, path, body=body,
                                   headers={"Authorization": selected.authorization, **(headers or {})})
                response = connection.getresponse()
            except ssl.SSLCertVerificationError:
                raise Incompatible("The endpoint did not prove the pinned installation's TLS identity") from None
            except (OSError, http.client.HTTPException):
                raise TransportError("Dissect3D HTTPS request failed") from None
            with response:
                if response.status >= 400:
                    raise _api_error(response)
                if response.status not in (200, 201):
                    raise ClientError("Unexpected Dissect3D HTTP status")
                yield response
        finally:
            connection.close()

    def _json(self, method, path, **kwargs):
        with self._request(method, path, **kwargs) as response:
            value = _record(_json_bytes(response))
        if value.get("api_version") != _API:
            raise Incompatible("Expected Dissect3D API version 1.0")
        return value

    def _mutation(self, path, body, headers, validate):
        if not isinstance(body, bytes) or not 0 < len(body) <= _REQUEST_LIMIT:
            raise ValueError("Supply retained JSON request bytes up to 65,536 bytes")
        try:
            with self._request("POST", path, body=body,
                               headers={"Content-Type": "application/json", **headers}) as response:
                value = _record(_json_bytes(response))
                if not validate(value, response.status):
                    raise Incompatible("Unexpected Dissect3D mutation receipt")
                return value
        except ApiError:
            raise
        except ClientError:
            raise UncertainRequest("Request outcome unknown. Recover using the original key and request") from None

    def info(self, *, timeout=None):
        data = self._json("GET", "/v1/info", timeout=timeout)
        if (data.get("installation_id") != self.installation_id
                or data.get("instance_id") != self._connection.instance_id
                or data.get("required_features") != []
                or not isinstance(data.get("granted_operations"), list)):
            raise Incompatible("Engine identity or required API features changed")
        return data

    def _require(self, group, operation, *, info=None):
        info = self.info() if info is None else info
        cap = info.get(group)
        if cap is None:
            raise ApiError(503, "operation_unavailable")
        version_field, version, operations, features = _CAPABILITIES[group]
        required = cap.get("required_features", []) if isinstance(cap, dict) else None
        if (not isinstance(cap, dict) or cap.get(version_field) != version
                or not isinstance(cap.get(operations), list)
                or not isinstance(required, list) or any(item not in features for item in required)
                or (group == "result_publication" and required != features)):
            raise Incompatible("Upgrade the client or select an engine with a compatible capability")
        if group == "job_execution":
            submission = info.get("submission")
            if (not isinstance(submission, dict) or submission.get("version") != _API
                    or type(cap.get("dispatch_enabled")) is not bool
                    or submission.get("dispatch_enabled") is not cap["dispatch_enabled"]):
                raise Incompatible("Engine execution and submission capabilities disagree")
        if operation not in cap[operations]:
            raise ApiError(503, "operation_unavailable")
        grant = cap.get("authorization_grant") if group == "discovery" else operation
        if grant not in info["granted_operations"]:
            raise ApiError(403, "forbidden")
        return info

    def discover(self, kind, selector=None, **query):
        """Read a model, runtime or task page/detail, including selection and schemas."""
        if kind not in ("models", "runtimes", "tasks"):
            raise ValueError("Choose models, runtimes or tasks")
        self._require("discovery", kind + (".list" if selector is None else ".show"))
        path = f"/v1/{kind}" if selector is None else f"/v1/{kind}/{quote(selector, safe='')}"
        if isinstance(query.get("loaded"), bool):
            query["loaded"] = str(query["loaded"]).lower()
        return self._json("GET", path + ("?" + urlencode(query) if query else ""))

    def upload(self, source, media_type):
        info = self._require("job_execution", "inputs.create")
        limits = info["submission"].get("limits")
        limit = limits.get("input_bytes_max") if isinstance(limits, dict) else None
        if type(limit) is not int or not 0 < limit <= _TRANSFER_LIMIT:
            raise Incompatible("Invalid engine input limit")
        if not _matches(media_type, r"[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*"):
            raise ValueError("Use a lowercase media type")
        with Path(source).open("rb") as stream:
            metadata = os.fstat(stream.fileno())
            length = metadata.st_size
            if not stat.S_ISREG(metadata.st_mode) or not 0 < length <= limit:
                raise ValueError("Use a nonempty regular input file within the engine transfer limit")

            def chunks():
                remaining = length
                while remaining:
                    chunk = stream.read(min(remaining, _CHUNK))
                    if not chunk:
                        raise TransportError("Input file changed while uploading")
                    remaining -= len(chunk)
                    yield chunk

            receipt = self._json("POST", "/v1/inputs", body=chunks(), headers={
                **_JOB_HEADER, "Content-Type": media_type, "Content-Length": str(length),
            })
        if (receipt.get("complete") is not True or receipt.get("media_type") != media_type
                or receipt.get("byte_length") != length
                or not _matches(receipt.get("input_id"), r"inp_[0-9a-f]{32}")
                or not _matches(receipt.get("sha256"), r"[0-9a-f]{64}")):
            raise ClientError("Invalid captured input receipt")
        return receipt

    def submit(self, key, request):
        """Send once, or recover by replaying the exact original bytes with the same key."""
        self._require("job_execution", "jobs.submit")
        return self._mutation("/v1/jobs", request, {**_JOB_HEADER, **_idempotency(key)},
                              _submission_receipt)

    def save_submission(self, path, key, request):
        """Save one job before sending. Use a new path in an application-private directory."""
        _idempotency(key)
        if not isinstance(request, bytes) or not 0 < len(request) <= _REQUEST_LIMIT:
            raise ValueError("Supply retained JSON request bytes up to 65,536 bytes")
        _record(request)
        identity = encode_request({
            "job_contract": _JOB, "installation_id": self.installation_id,
            "client_id": self.client_id, "anchor": self._connection.anchor_sha256.hex(),
            "key": key,
        })
        # The checksum detects torn writes and local corruption. It does not authenticate files.
        payload = identity + b"\n" + request
        with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
            out.write(hashlib.sha256(payload).digest() + payload)
            out.flush()
            os.fsync(out.fileno())

    def resume_submission(self, path):
        """Replay as the original client. A replacement can only look up its receipt."""
        with open(path, "rb") as source:
            data = source.read(_REQUEST_LIMIT + 1024 + 1)
        payload = data[32:]
        if len(data) > _REQUEST_LIMIT + 1024 or data[:32] != hashlib.sha256(payload).digest():
            raise ClientError("Incomplete or damaged submission record")
        header, _, request = payload.partition(b"\n")
        record = _record(header)
        if (record.get("job_contract") != _JOB
                or record.get("installation_id") != self.installation_id
                or record.get("anchor") != self._connection.anchor_sha256.hex()):
            raise Incompatible("Submission belongs to another installation, trust anchor or contract")
        original = _id(record.get("client_id"), "cli_")
        key = record.get("key")
        if original != self.client_id:
            return self.recover(original, key)
        return self.submit(key, request)

    def recover(self, original_client, key, source_job=None):
        """Look up an existing receipt from a replacement client with owner.read."""
        _idempotency(key)
        body = {"api_version": _API, "required_features": [],
                "client_id": _id(original_client, "cli_"), "key": key}
        if source_job is not None:
            body["source"] = _id(source_job, "job_")
        if "owner.read" not in self.info()["granted_operations"]:
            raise ApiError(403, "forbidden")
        return self._mutation("/v1/jobs/recover", encode_request(body), _JOB_HEADER,
                              lambda value, status: _submission_receipt(value, status, source_job)
                              and value["replayed"])

    def job(self, job_id, *, timeout=None):
        job_id = _id(job_id, "job_")
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        self._require("job_execution", "jobs.show", info=self.info(timeout=_remaining(deadline)))
        return self._read_job(job_id, timeout=_remaining(deadline))

    def _read_job(self, job_id, *, timeout):
        value = self._json("GET", f"/v1/jobs/{job_id}", headers=_JOB_HEADER, timeout=timeout)
        if value.get("job_id") != job_id or value.get("job_contract") != _JOB:
            raise Incompatible("Unexpected job identity or contract")
        return value

    def cancel(self, job_id):
        self._require("job_execution", "jobs.cancel")
        job_id = _id(job_id, "job_")
        return self._mutation(f"/v1/jobs/{job_id}/cancel",
                              encode_request({"api_version": _API, "required_features": []}),
                              _JOB_HEADER, lambda value, status: status == 200
                              and value.get("cancel_effect") in (
                                  "requested", "canceled_before_dispatch", "already_terminal",
                              )
                              and isinstance(value.get("job_snapshot"), dict)
                              and value["job_snapshot"].get("api_version") == _API
                              and value["job_snapshot"].get("job_contract") == _JOB
                              and value["job_snapshot"].get("job_id") == job_id)

    def prepare(self, key, request, *, acquisition=None):
        """Start an explicitly selected operation; acquisition is an optional (provider, secret)."""
        if not isinstance(request, bytes) or len(request) > _REQUEST_LIMIT:
            raise ValueError("Supply retained preparation JSON request bytes")
        document = _record(request)
        kind, target = document.get("kind"), document.get("target")
        targets = {"models.prepare": "model", "models.verify": "model",
                   "runtimes.prepare": "runtime", "runtimes.verify": "runtime"}
        if (not isinstance(kind, str) or kind not in targets
                or not isinstance(target, dict) or target.get("kind") != targets[kind]):
            raise ValueError("Choose an explicit preparation or verification kind")
        headers = _idempotency(key)
        if acquisition is not None:
            if (not kind.endswith(".prepare") or not isinstance(acquisition, tuple)
                    or len(acquisition) != 2 or not _matches(acquisition[0], r"[a-z0-9_.-]{1,64}")
                    or not isinstance(acquisition[1], str) or not acquisition[1]
                    or any(category(character) in ("Cc", "Cs") for character in acquisition[1])):
                raise ValueError("Supply a provider and an in-memory secret only for preparation")
            encoded = json.dumps({"provider_id": acquisition[0], "secret": acquisition[1]},
                                 ensure_ascii=True, separators=(",", ":"))
            if len(encoded) > 4096:
                raise ValueError("Acquisition credentials exceed the API header limit")
            headers["Dissect3D-Acquisition-Auth"] = encoded
        self._require("preparation", kind)
        return self._mutation("/v1/operations", request, headers,
                              lambda value, status: value.get("api_version") == _API
                              and value.get("accepted") is True
                              and isinstance(value.get("target"), dict)
                              and value["target"].get("kind") == targets[kind]
                              and value.get("replayed") is (status == 200)
                              and _matches(value.get("operation_id"), r"op_[0-9a-f]{32}"))

    def operation(self, operation_id, *, timeout=None):
        operation_id = _id(operation_id, "op_")
        value = self._json("GET", f"/v1/operations/{operation_id}", timeout=timeout)
        if value.get("operation_id") != operation_id:
            raise Incompatible("Unexpected operation identity")
        return value

    def wait_job(self, job_id, *, timeout=None, observe=None):
        """Poll until terminal, interrupted, or an optional observation timeout expires."""
        return self._wait(self._read_job, _id(job_id, "job_"),
                          {"queued", "running", "cancel_requested"},
                          {"succeeded", "partial", "failed", "canceled", "interrupted"},
                          timeout, observe, capability=("job_execution", "jobs.show"))

    def wait_operation(self, operation_id, *, timeout=None, observe=None):
        """Poll an operation until terminal, interrupted, or the optional timeout expires."""
        return self._wait(self.operation, _id(operation_id, "op_"), {"queued", "running"},
                          {"succeeded", "failed", "interrupted"}, timeout, observe)

    def _wait(self, read, identity, pending, terminal, timeout, observe, *, capability=None):
        if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("Observation timeout must be positive and finite")
        deadline = math.inf if timeout is None else time.monotonic() + timeout
        verified_connection = None
        failures = 0
        while (now := time.monotonic()) < deadline:
            try:
                poll_deadline = min(now + self._timeout, deadline)
                if capability is not None and verified_connection is not self._connection:
                    connection = self._connection
                    self._require(*capability, info=self.info(timeout=_remaining(poll_deadline)))
                    verified_connection = connection
                snapshot = read(identity, timeout=_remaining(poll_deadline))
            except (ApiError, TransportError) as error:
                if isinstance(error, ApiError) and not (error.retryable and error.code in _TRANSIENT):
                    raise
                if failures >= 5:
                    raise TransportError("Observation reconnect limit reached") from None
                time.sleep(min(0.25 * 2 ** failures, max(0, deadline - time.monotonic())))
                failures += 1
                if time.monotonic() < deadline:
                    verified_connection = None
                    try:
                        info = self.reconnect(timeout=min(_remaining(deadline), self._timeout))
                    except TransportError:
                        pass
                    except ApiError as error:
                        if not (error.retryable and error.code in _TRANSIENT):
                            raise
                    else:
                        if capability is not None:
                            self._require(*capability, info=info)
                            verified_connection = self._connection
                continue
            if time.monotonic() >= deadline:
                break
            failures = 0
            state = snapshot.get("state")
            if not isinstance(state, str) or state not in pending | terminal:
                raise Incompatible("Unknown observation state")
            if observe is not None:
                observe(snapshot)
            if state in terminal:
                return snapshot
            time.sleep(min(0.25, max(0, deadline - time.monotonic())))
        raise TransportError("Observation deadline elapsed; last known state may be stale")

    def manifest(self, result_id):
        """Check manifest integrity and the download file table; return it with its wire bytes."""
        self._require("result_publication", "results.show")
        result_id = _id(result_id, "res_")
        with self._request("GET", f"/v1/results/{result_id}/manifest") as response:
            raw = _json_bytes(response)
            if _header(response, "X-Content-SHA256") != hashlib.sha256(raw).hexdigest():
                raise ClientError("Result manifest integrity check failed")
        value = _record(raw)
        required = value.get("required_features")
        if (value.get("manifest_version") != _API or value.get("result_id") != result_id
                or not isinstance(required, list) or len(required) != 1
                or not _matches(required[0], r"[a-z0-9_.-]+")
                or (required[0] not in _COPY_FORMATS and required[0] != _PART_SET_FEATURE)):
            raise Incompatible("Unsupported result manifest or unexpected result identity")
        _manifest_files(value.get("files"), required[0])
        return value, raw

    def download(self, result_id, artifact_id, destination, *, max_bytes=_TRANSFER_LIMIT):
        """Install one verified artifact at a caller-selected new path."""
        artifact_id = _id(artifact_id, "art_")
        self._require("result_publication", "artifacts.read")
        manifest, _ = self.manifest(result_id)
        entries = [item for item in manifest["files"]
                   if isinstance(item, dict) and item.get("artifact_id") == artifact_id]
        if len(entries) != 1:
            raise ClientError("The artifact is missing or ambiguous in the verified manifest")
        entry = entries[0]
        expected, length = entry.get("sha256"), entry.get("byte_length")
        if (not _matches(expected, r"[0-9a-f]{64}") or type(length) is not int
                or length <= 0 or type(max_bytes) is not int or length > max_bytes):
            raise ClientError("Artifact metadata exceeds the download limit or is invalid")
        destination = Path(destination)
        if os.path.lexists(destination):
            raise FileExistsError(destination)
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
            temporary = Path(output.name)
            try:
                with self._request("GET", f"/v1/artifacts/{artifact_id}") as response:
                    if (response.status != 200 or _size(response) != length
                            or _header(response, "X-Content-SHA256") != expected
                            or _header(response, "Content-Type") != entry.get("media_type")
                            or any(_header(response, name) is not None for name in (
                                "Content-Range", "Content-Encoding", "Transfer-Encoding"))):
                        raise ClientError("Artifact response does not match the verified manifest")
                    digest = hashlib.sha256()
                    remaining = length
                    while remaining:
                        chunk = _read(response, min(remaining, _CHUNK))
                        if not chunk:
                            raise TransportError("Artifact response ended early")
                        remaining -= len(chunk)
                        digest.update(chunk)
                        output.write(chunk)
                if digest.hexdigest() != expected:
                    raise ClientError("Artifact integrity check failed")
                output.flush()
                os.fsync(output.fileno())
                output.close()
                os.link(temporary, destination)
            finally:
                output.close()
                temporary.unlink()
        return destination


def _submission_receipt(value, status, source=None):
    return (value.get("api_version") == _API and value.get("job_contract") == _JOB
            and value.get("accepted") is True
            and value.get("replayed") is (status == 200) and value.get("retry_of") == source
            and _matches(value.get("job_id"), r"job_[0-9a-f]{32}"))
