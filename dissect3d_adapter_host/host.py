"""One-shot d3d-worker/1 adapter lifecycle."""

from contextlib import closing
import hashlib
import importlib
from importlib.machinery import ModuleSpec, SourceFileLoader
from importlib.util import spec_from_file_location
import json
import os
from pathlib import Path
from queue import Queue
import re
import sys
from tempfile import TemporaryDirectory
from threading import Semaphore, Thread
from typing import Protocol

from . import AdapterDeviceLostError, AdapterOutOfMemoryError
from .gate import (
    bind_granted_device, cuda_driver_visible_uuid, verify_granted_device, wait_start_gate,
)
from .context import (
    AdapterContext, AttemptInputs, NetworkDeniedError, OfflineDependencyMissingError,
    UndeclaredFallbackError, deny_network, diagnostic_environment,
)
from .protocol import (
    BUFFERED_FRAMES, FRAME_BYTES, RESOLUTION_BYTES, VERSION, Reporter, adopt, decode,
    is_id, open_control, read_frame,
)

# Apply the submission size limit again at the worker boundary.
MAX_INPUT_BYTES = 268_435_456
LEGACY_CANDIDATE_LIMIT = 64
MAX_ADAPTER_SOURCE_BYTES = 1_048_576


class Adapter(Protocol):
    def describe(self) -> dict: ...
    def validate(self, request: dict, context: AdapterContext) -> list: ...
    def load(self, resolution: dict, resources: dict, context: AdapterContext) -> dict: ...
    def execute(self, attempt: dict, context: AdapterContext) -> dict | None: ...
    def release(self, context: AdapterContext) -> dict: ...


def compute_host_build_sha256():
    digest = hashlib.sha256()
    root = Path(__file__).resolve().parent
    for name in ("__init__.py", "__main__.py", "context.py", "gate.py", "host.py", "protocol.py"):
        digest.update(name.encode("utf-8") + b"\n")
        digest.update((root / name).read_bytes())
        digest.update(b"\n")
    return digest.hexdigest()


def _read_commands(commands, events, slots):
    try:
        while True:
            slots.acquire()
            command = read_frame(commands)
            if command is None:
                break
            events.put(("command", command))
    except (ValueError, OSError, RecursionError):
        pass
    finally:
        events.put(("closed", None))


def _assignment(command):
    return command["job_id"], command["attempt_id"]


def _check_command(command, session):
    kind = command["kind"]
    fields = {"kind", "payload", "protocol_version", "session_id", "command_id", "message_id"}
    if kind in ("load", "execute", "cancel"):
        fields |= {"job_id", "attempt_id"}
        if not is_id(command.get("job_id"), "job_") or not is_id(command.get("attempt_id"), "att_"):
            raise ValueError("invalid assignment")
    if (command.keys() != fields or command["protocol_version"] != VERSION
            or command["session_id"] != session or not is_id(command["command_id"], "cmd_")
            or not is_id(command["message_id"], "msg_") or not isinstance(command["payload"], dict)):
        raise ValueError("invalid command")
    payload = command["payload"]
    payload_fields = {
        "configure": {"resolution_handle", "features", "limits"},
        "load": {"resolution_handle", "grant_id"},
        "execute": {"grant_id", "inputs", "output_staging_handle", "effective_parameters_handle"},
        "ping": set(),
        "cancel": {"reason"},
        "shutdown": {"reason"},
    }.get(kind)
    actual = payload.keys() - ({"device_grant"} if kind in ("load", "execute") else set())
    if actual != payload_fields:
        raise ValueError("invalid command payload")
    if kind == "configure":
        limits = payload["limits"]
        if (not _features(payload["features"]) or not isinstance(limits, dict)
                or limits != {"frame_bytes": FRAME_BYTES, "buffered_frames": BUFFERED_FRAMES}
                or any(type(value) is not int for value in limits.values())):
            raise ValueError("invalid configure negotiation")
    if "device_grant" in payload:
        device = payload["device_grant"]
        if (not isinstance(device, dict)
                or device.keys() != {"device_id", "accelerator_kind", "memory_budget_bytes"}
                or not _bounded(device["device_id"], 128)
                or device["accelerator_kind"] not in ("cuda", "mps")):
            raise ValueError("invalid device grant")
        budget = device["memory_budget_bytes"]
        if budget is not None and (type(budget) is not int or not 0 <= budget < 2**64):
            raise ValueError("invalid device memory budget")
    for key in ("resolution_handle", "output_staging_handle", "effective_parameters_handle"):
        if key in payload and not _bounded(payload[key], 1024):
            raise ValueError("invalid path or handle")
    if kind == "cancel" and payload["reason"] not in ("user_cancel", "deadline", "engine_shutdown"):
        raise ValueError("invalid cancellation reason")
    if kind == "shutdown" and not _bounded(payload["reason"], 128):
        raise ValueError("invalid shutdown reason")
    if kind == "execute":
        entries = payload["inputs"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= 16:
            raise ValueError("invalid input list")
        for entry in entries:
            if (not isinstance(entry, dict)
                    or entry.keys() != {"role", "handle", "byte_length", "sha256"}
                    or not _bounded(entry["role"], 64) or not _bounded(entry["handle"], 1024)
                    or not isinstance(entry["sha256"], str)
                    or not re.fullmatch("[0-9a-f]{64}", entry["sha256"])
                    or type(entry["byte_length"]) is not int
                    or not 1 <= entry["byte_length"] <= MAX_INPUT_BYTES):
                raise ValueError("invalid input entry")


def _bounded(value, size):
    return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= size

def _features(value):
    return (isinstance(value, list) and len(value) <= 32
            and all(_bounded(feature, 128) for feature in value)
            and len(set(value)) == len(value))


def _check_network(network_denial):
    if _network_was_denied(network_denial):
        raise NetworkDeniedError("outbound connection denied")


def _report_guard(network_denial):
    if network_denial is not None:
        network_denial.report()


def _network_was_denied(network_denial):
    return network_denial is not None and network_denial.is_set()


def _failure_code(error, network_denial, other, *, hook_context):
    if isinstance(error, UndeclaredFallbackError):
        return "undeclared_cpu_fallback"
    # An intercepted connection is the cause even when a library replaced it
    # with its own "not cached" error.
    if isinstance(error, NetworkDeniedError) or _network_was_denied(network_denial):
        return "network_denied"
    if isinstance(error, (OfflineDependencyMissingError, ModuleNotFoundError)):
        return "offline_dependency_missing"
    if hook_context is not None:
        if hook_context.denied_fallback:
            return "undeclared_cpu_fallback"
        error_type = type(error)
        out_of_memory = issubclass(error_type, AdapterOutOfMemoryError)
        device_lost = issubclass(error_type, AdapterDeviceLostError)
        if out_of_memory != device_lost:
            return "out_of_memory" if out_of_memory else "device_lost"
    return other


def _check_fallback(context):
    if context.denied_fallback:
        raise UndeclaredFallbackError("undeclared CPU fallback")


def _load(adapter, resolution, raw, resources, context, events, network_denial):
    hook_context = None
    try:
        _check_network(network_denial)
        findings = adapter.validate(resolution, context)
        _check_network(network_denial)
        _check_fallback(context)
        if any(item.get("severity") == "error" for item in findings):
            raise ValueError("adapter rejected configuration")
        hook_context = context
        loaded = adapter.load(resolution, resources, context)
        hook_context = None
        _check_network(network_denial)
        _check_fallback(context)
        if loaded.get("loaded") is not True:
            raise ValueError("adapter failed to load")
    except Exception as error:
        events.put(("load_failed", {
            "code": _failure_code(error, network_denial, "adapter_load_failed",
                                  hook_context=hook_context)}))
    else:
        events.put(("loaded", {"grant_id": resources["grant_id"],
                               "resolution_sha256": hashlib.sha256(raw).hexdigest()}))


def _candidate_file_limit(resolution):
    limit = resolution.get("candidate_file_limit", LEGACY_CANDIDATE_LIMIT)
    if type(limit) is not int or not 1 <= limit <= 65535:
        raise ValueError("invalid candidate file limit")
    return limit


def _execute(adapter, payload, context, events, network_denial, candidate_limit=LEGACY_CANDIDATE_LIMIT):
    hook_context = context
    try:
        candidate = adapter.execute(payload, context)
        hook_context = None
        _check_network(network_denial)
        _check_fallback(context)
        if context.is_canceled():
            events.put(("canceled", None))
            return
        if candidate is None:
            raise ValueError("adapter returned no candidate")
        description = candidate["description"]
        provenance = description["provenance_notes"]
        provenance["declared_cpu_fallbacks"] = context.fallbacks
        files = candidate["files"]
        if not isinstance(files, list) or not 1 <= len(files) <= candidate_limit:
            raise ValueError("invalid candidate file count")
        encoded = json.dumps(description, allow_nan=False).encode("utf-8")
        if len(encoded) > FRAME_BYTES:
            raise ValueError("oversized candidate description")
        name = "description.json"
        with (context.staging_dir / name).open("xb") as output:
            output.write(encoded)
        events.put(("candidate", {"description_handle": name, "files": files}))
    except Exception as error:
        events.put(("execution_failed", {
            "code": _failure_code(error, network_denial, "adapter_execution_failed",
                                  hook_context=hook_context)}))


def _serve(adapter, commands, reporter, scratch, inputs, network_denial, bound_device=False):
    details = adapter.describe()
    if details.get("interface_version", "1.0") != "1.0":
        raise ValueError("incompatible adapter")
    hello = {field: details[field] for field in ("adapter_id", "adapter_revision", "features")}
    if (not _bounded(hello["adapter_id"], 128) or not _bounded(hello["adapter_revision"], 128)
            or not _features(hello["features"])):
        raise ValueError("invalid adapter identity")
    hello["features"] = list(dict.fromkeys([*hello["features"], "release_outcome"]))
    if not _features(hello["features"]):
        raise ValueError("too many adapter features")
    hello["worker_build_sha256"] = compute_host_build_sha256()
    reporter.send("hello", hello)
    events = Queue()
    slots = Semaphore(BUFFERED_FRAMES)
    Thread(target=_read_commands, args=(commands, events, slots), daemon=True).start()
    context = None
    assignment = None
    grant_id = None
    resolution_handle = None
    active = None
    executed = False
    load_reply = None
    loaded = False
    candidate_sent = False
    completing_candidate = False
    released = False
    cancel = None
    shutdown = None
    try:
        while True:
            event, value = events.get()
            if event == "closed":
                return 1
            if event != "command":
                active.join()
                active = None
                load_event = event in ("loaded", "load_failed")
                if cancel is None and shutdown is None:
                    # The engine contains a failed worker without a shutdown.
                    if event in ("load_failed", "execution_failed"):
                        _report_guard(network_denial)
                    reporter.send(event, value, reply=load_reply if load_event else None,
                                  assignment=assignment)
                    candidate_sent = event == "candidate"
                    loaded = loaded or event == "loaded"
                    continue
                break

            slots.release()
            _check_command(value, reporter.session)
            kind, payload, reply = value["kind"], value["payload"], value["command_id"]
            if kind == "ping":
                reporter.send("pong", {}, reply=reply)
            elif kind == "configure" and resolution_handle is None:
                if "release_outcome" not in payload["features"] or not set(payload["features"]).issubset(hello["features"]):
                    raise ValueError("incompatible features")
                resolution_handle = payload["resolution_handle"]
                reporter.send("configured", {"accepted": True}, reply=reply)
            elif kind == "load" and context is None and resolution_handle is not None:
                if payload["resolution_handle"] != resolution_handle or not is_id(payload["grant_id"], "grt_"):
                    raise ValueError("invalid load")
                raw = inputs.read(resolution_handle, RESOLUTION_BYTES, read_ahead=False)
                resolution = decode(raw)
                candidate_limit = _candidate_file_limit(resolution)
                context = AdapterContext(scratch, resolution.get("declared_cpu_fallbacks", []), inputs)
                context.device_grant = payload.get("device_grant")
                if bound_device:
                    # The bound GPU is the only visible device: logical 0.
                    grant = context.device_grant
                    if grant is None or grant["accelerator_kind"] != "cuda":
                        raise ValueError("device grant does not match the bound device")
                    context.logical_device = "cuda:0"
                assignment, grant_id = _assignment(value), payload["grant_id"]
                load_reply = reply
                active = Thread(target=_load, args=(
                    adapter, resolution, raw, payload, context, events, network_denial))
                active.start()
            elif kind == "execute" and context is not None and not executed:
                if (not loaded or _assignment(value) != assignment
                        or payload["grant_id"] != grant_id
                        or payload.get("device_grant") != context.device_grant):
                    raise ValueError("invalid execution assignment")
                roles = {}
                parameters_handle = payload["effective_parameters_handle"]
                handles = {resolution_handle, parameters_handle}
                if len(handles) != 2:
                    raise ValueError("resolution overlaps effective parameters")
                for entry in payload["inputs"]:
                    handle = entry["handle"]
                    if handle in handles or (inputs.inherited and handle not in inputs.sources):
                        raise ValueError("input handle is not distinct and available")
                    handles.add(handle)
                    roles.setdefault(entry["role"], []).append(entry)
                context.roles = roles
                context.staging_dir = Path(payload["output_staging_handle"])
                attempt = dict(payload, effective_parameters=decode(
                    inputs.read(parameters_handle, FRAME_BYTES)
                ))
                context.progress = lambda stage, fraction: reporter.send(
                    "progress", {"stage": stage, "fraction": fraction}, assignment=assignment
                )
                executed = True
                active = Thread(target=_execute, args=(
                    adapter, attempt, context, events, network_denial, candidate_limit))
                active.start()
            elif kind == "cancel" and context is not None and _assignment(value) == assignment:
                context.cancel_event.set()
                cancel = reply
                if active is None:
                    break
            elif kind == "shutdown":
                completing_candidate = candidate_sent and payload["reason"] == "attempt_complete"
                shutdown = reply
                if active is None:
                    break
                context.cancel_event.set()
            else:
                raise ValueError("command is illegal in this state")

        if context is not None:
            released = True
            network_already_denied = _network_was_denied(network_denial)
            fallback_already_denied = context.denied_fallback
            try:
                release_result = adapter.release(context)
            except Exception:
                if not (completing_candidate and cancel is None and _network_was_denied(network_denial)):
                    raise
                release_result = None
            if completing_candidate and cancel is None and _network_was_denied(network_denial):
                _report_guard(network_denial)
                reporter.send("release_failed", {"code": "network_denied"}, reply=shutdown,
                              assignment=assignment)
                return 0
            if release_result.get("released") is not True:
                raise ValueError("adapter failed to release")
            if cancel is not None or not network_already_denied:
                _check_network(network_denial)
            if cancel is not None or not fallback_already_denied:
                _check_fallback(context)
        _report_guard(network_denial)
        if cancel is not None:
            reporter.send("cancel_ack", {"observed": True}, reply=cancel, assignment=assignment)
        else:
            if loaded:
                reporter.send("released", {"grant_id": grant_id},
                              reply=shutdown if completing_candidate else None, assignment=assignment)
            reporter.send("shutdown_ack", {"observed": True}, reply=shutdown)
        return 0
    finally:
        if context is not None and not released:
            context.cancel_event.set()
            if active is not None:
                active.join()
            adapter.release(context)


def _load_adapter_module(name, source_path, expected_digest, *, source=None):
    source_path = Path(source_path)
    parents = {}
    package_root = source_path.parent
    parent_name, _, _ = name.rpartition(".")
    while parent_name:
        parents[parent_name] = package_root
        package_root = package_root.parent
        parent_name, _, _ = parent_name.rpartition(".")
    if source is None:
        resolved_source = source_path.resolve(strict=True)
        if not resolved_source.is_relative_to(package_root.resolve(strict=True)):
            raise ValueError("adapter source is outside its package")
        with resolved_source.open("rb") as stream:
            source = stream.read(MAX_ADAPTER_SOURCE_BYTES + 1)
    elif not source_path.is_absolute():
        raise ValueError("adapter source path is not absolute")
    if (len(source) > MAX_ADAPTER_SOURCE_BYTES
            or hashlib.sha256(source).hexdigest() != expected_digest):
        raise ValueError("invalid adapter source digest")

    if name in sys.modules or any(parent in sys.modules for parent in parents):
        raise ValueError("adapter entrypoint already imported")

    class VerifiedSourceLoader(SourceFileLoader):
        executed_module = None

        def get_code(self, fullname):
            return self.source_to_code(source, str(source_path))

        def exec_module(self, module):
            super().exec_module(module)
            self.executed_module = module

    loader = VerifiedSourceLoader(name, str(source_path))

    class AdapterFinder:
        def find_spec(self, fullname, path, target=None):
            if fullname == name:
                return spec_from_file_location(name, source_path, loader=loader)
            directory = parents.get(fullname)
            if directory is None:
                return None
            initializer = directory / "__init__.py"
            if initializer.is_file():
                return spec_from_file_location(fullname, initializer)
            spec = ModuleSpec(fullname, loader=None, is_package=True)
            spec.submodule_search_locations = [str(directory)]
            return spec

    finder = AdapterFinder()
    sys.meta_path.insert(0, finder)
    try:
        module = importlib.import_module(name)
        if module is not loader.executed_module:
            raise ValueError("adapter module was not loaded from verified source")
        return module
    finally:
        sys.meta_path.remove(finder)


def run(module, cls, source_path=None, expected_digest=None,
        visible_uuid=cuda_driver_visible_uuid, *, source_handle=None):
    try:
        commands, reports = open_control()
        session = os.environ["DISSECT3D_WORKER_SESSION"]
        if not is_id(session, "ses_"):
            raise ValueError("invalid worker session")
        print(json.dumps(diagnostic_environment(os.environ)), file=sys.stderr, flush=True)
        # Wait at the start gate before any driver, adapter or child work;
        # a granted GPU is bound and verified before the adapter is imported.
        _, expected_device = wait_start_gate(os.environ)
        if expected_device is not None:
            bind_granted_device(os.environ, expected_device)
            verify_granted_device(expected_device, visible_uuid)
        network_denial = (deny_network()
                          if os.environ.get("DISSECT3D_NETWORK_DENIED") == "1" else None)
        if os.environ.get("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK") == "1":
            os.environ["PYTORCH_ENABLE_MPS_FALLBACK"] = "0"
        with TemporaryDirectory(prefix="d3d-adapter-") as scratch, reports, \
                closing(AttemptInputs()) as inputs:
            if source_handle is not None:
                if (source_path is None or expected_digest is None
                        or os.name != "nt" or not inputs.inherited
                        or not re.fullmatch(r"[1-9][0-9]{0,19}", source_handle)
                        or source_handle in inputs.sources
                        or source_handle in os.environ["DISSECT3D_WORKER_CONTROL"].split(":")):
                    raise ValueError("invalid adapter source handle")
                with adopt(source_handle, "rb") as stream:
                    source = stream.read(MAX_ADAPTER_SOURCE_BYTES + 1)
                adapter_module = _load_adapter_module(module, source_path, expected_digest,
                                                      source=source)
            elif source_path is None:
                adapter_module = importlib.import_module(module)
            else:
                adapter_module = _load_adapter_module(module, source_path, expected_digest)
            adapter = getattr(adapter_module, cls)()
            return _serve(adapter, commands, Reporter(reports, session), Path(scratch), inputs,
                          network_denial, bound_device=expected_device is not None)
    except Exception:
        print("adapter host failed", file=sys.stderr, flush=True)
        return 1
