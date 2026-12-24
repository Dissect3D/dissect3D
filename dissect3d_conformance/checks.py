"""The eight mandatory conformance checks and the report.

One *nominal* host (network denied, undeclared CPU fallback disabled, plus the
optional ``--inject-adapter-fault``) carries the declaration, admission,
offline, fallback and provenance checks over a single valid job. Cancellation
and each part-set defect start their own host with the kit's deterministic
fault. Only hosts needed by the selected checks are started.

Faults reach the adapter as ``DISSECT3D_TEST_ADAPTER_FAULT``. The kit expects a
test-support adapter to honor the fault names in ``PART_FAULTS`` (or
``SEGMENTATION_FAULTS`` for segmentation), ``cancel_wait``,
``outbound_network_connect``, ``offline_dependency_missing`` and
``undeclared_cpu_fallback``; an adapter that ignores one fails the
corresponding check rather than passing silently.
"""

import hashlib
from copy import deepcopy
import json
import platform
import secrets
import tempfile
import time
import unicodedata
from pathlib import Path

from dissect3d_adapter_host.protocol import decode
from . import CHECK_IDS, KIT_VERSION, REPORT_VERSION, evidence, harness, inputs, wire_schema
from .harness import OFFLINE_ENVIRONMENT
from .target import Target, TargetError, _open_regular, _read_bounded, load_target, sha256

TASK_SHAPES = {"image_part_count", "image_part_mask", "mesh_part_segmentation",
               "mesh_part_completion"}
SEGMENTATION = "mesh_part_segmentation"
CONSTRAINT_KINDS = {"alignment", "alpha_valid", "requires", "mutually_exclusive",
                    "range_relation"}
PART_FAULTS = ("missing_part", "placeholder_single_vertex", "zero_area_triangle",
               "worker_failed_part")
SEGMENTATION_FAULTS = ("segmentation_overlap", "segmentation_oob_face",
                       "segmentation_omitted_face")
PART_FINDING_CODES = {
    "missing_part": "missing_required_part",
    "placeholder_single_vertex": "invalid_part_geometry",
    "zero_area_triangle": "invalid_part_geometry",
    "worker_failed_part": "worker_reported_unusable_part",
    "segmentation_overlap": "overlapping_face_assignment",
    "segmentation_oob_face": "face_index_out_of_bounds",
    "segmentation_omitted_face": "segmentation_incomplete_face_coverage",
}
# The guard covers Python socket connect, connect_ex and create_connection in
# the adapter host process. It is not an OS firewall.
GUARD_SCOPE = "in_process_python_socket_connect"
OFFLINE_OUTCOMES = ("network_denied", "offline_dependency_missing")
GUARDS = ("--network-denied", "--disallow-undeclared-cpu-fallback")
NOMINAL_CHECKS = {"protocol_legality_and_wire_fixtures", "declaration_validity",
                  "admission_rejection", "offline_network_denied",
                  "undeclared_fallback_disabled", "provenance_completeness"}
LEAK_SECONDS = 10.0
WORKER_START_SECONDS = 20.0


def result(check_id, passed, details, observations=None):
    return {"id": check_id, "status": "passed" if passed else "failed",
            "passed": bool(passed), "details": list(details),
            "observations": observations or {}}


def build_report(target_summary, results, selected=None):
    by_id = {r["id"]: r for r in results}
    if not by_id or set(by_id) - set(CHECK_IDS) or len(by_id) != len(results):
        raise ValueError("report needs distinct known check results")
    checks = [by_id.get(check) or {"id": check, "status": "not_selected", "passed": False,
                                   "details": ["not selected for this run"], "observations": {}}
              for check in CHECK_IDS]
    return {
        "conformance_report_version": REPORT_VERSION,
        "conformance_kit_version": KIT_VERSION,
        **target_summary,
        "selected_checks": [check for check in CHECK_IDS if check in (
            by_id if selected is None else selected)],
        "overall_passed": all(check["passed"] for check in checks),
        "checks": checks,
    }


class Run:
    """State shared by the checks of one kit invocation."""

    def __init__(self, target, binaries, python_bin, fault=None, deadline=None):
        self.target = target
        self.binaries = binaries
        self.python_bin = Path(python_bin)
        self.fault = fault
        self.deadline = deadline if deadline is not None else time.monotonic() + harness.INVOCATION_SECONDS
        self.nominal = {}
        self.direct = None

    def host(self, fault=None, private_evidence=False):
        flags = list(GUARDS) + (["--inject-adapter-fault", fault] if fault else [])
        if private_evidence:
            flags.append("--conformance-evidence")
        return harness.EngineHost(self.binaries, self.python_bin, [self.target.package_dir],
                                  flags, deadline=self.deadline)

    def upload(self, host, representation, media, size=inputs.IMAGE_SIZE, alpha=None):
        data = (inputs.png(size, size, alpha=alpha) if alpha
                else inputs.role_bytes(representation, size))
        status, input_id = host.upload(data, media)
        if status != 201:
            raise harness.HarnessError(f"{representation} upload returned {status}")
        return input_id, data

    def submit_valid(self, host, key):
        plan = {role: (media, rep)
                for role, media, rep in inputs.input_plan(self.target.input_schema)}
        selected, parameters = _request(self.target, plan)
        uploaded = {role: [(*self.upload(host, rep, media), media)
                           for _ in range(inputs.role_count(self.target.input_schema, role))]
                    for role, (media, rep) in selected.items()}
        status, body = host.submit(self.target, {role: [item[0] for item in members]
                                                 for role, members in uploaded.items()},
                                   parameters, key)
        return status, body, uploaded, parameters


def _request(target, available):
    constraints = _selected_constraints(target)
    return inputs.nominal_request(available, target.input_schema, target.parameter_schema,
                                  constraints)


def _selected_constraints(target):
    variant = next(v for v in target.support["variants"] if v["id"] == target.variant)
    return target.binding.get("constraints", []) + variant.get("constraints", [])


def _fallback_list(entries, max_bytes, *, allow_controls):
    if not isinstance(entries, list) or len(entries) > 64:
        raise TargetError("invalid declared CPU fallback list")
    for entry in entries:
        if not isinstance(entry, str) or not entry:
            raise TargetError("invalid declared CPU fallback name")
        try:
            size = len(entry.encode("utf-8"))
        except UnicodeEncodeError:
            raise TargetError("invalid declared CPU fallback name") from None
        if size > max_bytes or (not allow_controls and any(
                unicodedata.category(character) == "Cc" for character in entry)):
            raise TargetError("invalid declared CPU fallback name")
    return entries


def _effective_fallbacks(runtime):
    """Select the ordered catalog policy and check part-set publishability."""
    realization = runtime.get("realization", {})
    if not isinstance(realization, dict):
        raise TargetError("invalid runtime realization")
    top = _fallback_list(runtime.get("declared_cpu_fallbacks", []), 4096, allow_controls=True)
    nested = _fallback_list(realization.get("declared_cpu_fallbacks", []), 256,
                            allow_controls=False)
    if top and nested and top != nested:
        raise TargetError("conflicting declared CPU fallback lists")
    effective = top or nested
    if any(len(entry) > 128 for entry in effective):
        raise TargetError("declared CPU fallback name exceeds 128 Unicode scalar values")
    return effective


def run_checks(run, selected):
    if NOMINAL_CHECKS & set(selected):
        try:
            with run.host(run.fault,
                          private_evidence="offline_network_denied" in selected) as host:
                _nominal(run, host, selected)
        except (harness.HarnessError, OSError, AttributeError, KeyError, TypeError,
                ValueError, RecursionError) as error:
            run.nominal["error"] = _safe_failure(error)
    results = []
    for check in CHECK_IDS:
        if check in selected:
            try:
                if hasattr(run, "deadline"):
                    harness.remaining(run.deadline, harness.INVOCATION_SECONDS)
                results.append(CHECKS[check](run))
            except (harness.HarnessError, OSError, AttributeError, KeyError, TypeError,
                    ValueError, RecursionError) as error:
                results.append(result(check, False, [f"harness: {_safe_failure(error)}"]))
    return results


def _safe_failure(error):
    if isinstance(error, harness.HarnessError):
        return str(error)[:240]
    if isinstance(error, KeyError) and error.args in {
            ("input_schema",), ("parameter_schema",), ("output_schema",)}:
        return f"missing declaration field {error.args[0]}"
    return type(error).__name__


def _nominal(run, host, selected):
    """Discovery, one valid job, then the rejection vectors.

    The valid job runs first: private evidence covers only a host's first
    attempt, and the live result surface then holds at most that job's result.
    """
    nominal = run.nominal
    nominal["model_status"], nominal["model"] = host.request(
        "GET", f"/v1/models/{run.target.support_ref}")
    status, body, uploaded, parameters = run.submit_valid(host, "conformance-nominal")
    nominal.update(submit_status=status, uploaded=uploaded, parameters=parameters)
    if status == 201:
        _nominal_outcome(run, host, body["job_id"], selected)
    else:
        nominal["submit_error"] = (body.get("error") or {}).get("code") if isinstance(
            body, dict) else None
    if "admission_rejection" in selected:
        nominal["admission"] = _admission_vectors(run, host)


def _nominal_outcome(run, host, job, selected):
    nominal = run.nominal
    nominal["snapshot"] = snapshot = host.wait(job)
    if snapshot.get("state") == "succeeded" and snapshot.get("result_ids"):
        nominal["manifest_status"], nominal["manifest"] = host.manifest(snapshot["result_ids"][0])
        if (nominal["manifest_status"] == 200
                and {"provenance_completeness", "offline_network_denied"} & set(selected)):
            files = nominal["manifest"]["files"]
            if not isinstance(files, list) or not 1 <= len(files) <= 64:
                raise harness.HarnessError("manifest artifact inventory exceeds its limits")
            for descriptor in files:
                host.verify_artifact(descriptor)
            nominal["verified_artifacts"] = len(files)
    if "offline_network_denied" in selected:
        nominal["results"] = host.results()
        try:
            facts = host.evidence.collect(job, snapshot.get("attempt_id"),
                                          timeout=harness.remaining(run.deadline, 2))
        except harness.HarnessError:
            facts = []
        guards = [fact for fact in facts if fact["kind"] == "offline_guard"]
        # Cleanup facts on the same stream belong to cancellation_and_cleanup.
        nominal["offline"] = None if len(guards) != 1 else {
            "job_id": job, "attempt_id": snapshot["attempt_id"],
            "launch_id": host.evidence.launch_id, "environment": guards[0]["environment"],
            "intercepted": guards[0]["intercepted"]}


def _cleanup_facts(host, snapshot, job, deadline):
    """Native facts without the guard observation, which proves no cleanup."""
    facts = host.evidence.collect(job, snapshot.get("attempt_id"),
                                  timeout=harness.remaining(deadline, 2))
    return [fact for fact in facts if fact["kind"] != "offline_guard"]


def _nominal_job(run, check):
    """``(snapshot, None)`` or ``(None, failing result)``."""
    nominal = run.nominal
    if "error" in nominal:
        return None, result(check, False, [f"harness: {nominal['error']}"])
    if nominal.get("submit_status") != 201:
        return None, result(check, False, [
            f"valid request was not accepted ({nominal.get('submit_status')} "
            f"{nominal.get('submit_error')})"])
    return nominal["snapshot"], None


def _outcome(snapshot):
    return {"state": snapshot.get("state"),
            "outcome": (snapshot.get("outcome") or {}).get("code"),
            "cleanup": (snapshot.get("cleanup") or {}).get("status"),
            "result_ids": snapshot.get("result_ids") or []}


def _manifest(run):
    if run.nominal.get("manifest_status") != 200:
        return None
    return run.nominal["manifest"]


# --------------------------------------------------------------------------
# 1. protocol_legality_and_wire_fixtures
# --------------------------------------------------------------------------

def _new_id(prefix):
    return prefix + secrets.token_hex(16)


def _direct_session(run, problems, cancel=False, fault=None):
    """Drive one full direct-pipe lifecycle; returns the frames exchanged."""
    from dissect3d_adapter_host.host import compute_host_build_sha256
    target = run.target
    with tempfile.TemporaryDirectory(prefix="d3d-conf-direct-") as temporary:
        root = Path(temporary)
        scratch, staging = root / "scratch", root / "staging"
        scratch.mkdir()
        staging.mkdir()
        resolution = root / "resolution.json"
        resolution_bytes = json.dumps({
            "resolution_version": "ap-test-1.0", "support_ref": target.support_ref,
            "task": {"id": target.task_id, "version": target.task_version},
            "task_shape": target.task_shape, "runtime_ref": target.runtime_ref,
            "variant": target.variant,
            "declared_cpu_fallbacks": _effective_fallbacks(target.runtime),
        }).encode()
        resolution.write_bytes(resolution_bytes)
        parameters = root / "parameters.json"
        plan = {role: rep for role, _, rep in inputs.input_plan(target.input_schema)}
        selected, values = _request(target, plan)
        parameters.write_bytes(json.dumps(dict(target.default_parameters(), **values)).encode())
        entries = []
        for role, representation in selected.items():
            data = inputs.role_bytes(representation)
            for _ in range(inputs.role_count(target.input_schema, role)):
                path = root / f"input-{len(entries)}"
                path.write_bytes(data)
                entries.append({"role": role, "handle": str(path), "sha256": sha256(data),
                                "byte_length": len(data)})
        session, job, attempt, grant = (_new_id(p) for p in ("ses_", "job_", "att_", "grt_"))
        host = harness.DirectHost(run.python_bin, target, session, scratch,
                                  fault="cancel_wait" if cancel else fault,
                                  deadline=getattr(run, "deadline", None))

        def command(kind, payload, assigned=True):
            frame = {"protocol_version": "d3d-worker/1", "kind": kind, "session_id": session,
                     "message_id": _new_id("msg_"), "command_id": _new_id("cmd_"),
                     "payload": payload}
            if assigned:
                frame.update(job_id=job, attempt_id=attempt)
            host.send(frame)
            return frame["command_id"]

        def expect(kind, reply=None):
            frame = host.read()
            if frame is None or frame.get("kind") != kind:
                raise harness.HarnessError(f"adapter did not send the expected {kind} report")
            if reply is not None and frame.get("in_reply_to") != reply:
                problems.append(f"{kind} does not reply to its command")
            return frame

        try:
            hello = expect("hello")["payload"]
            adapter = target.support["adapter"]
            if (hello["adapter_id"], hello["adapter_revision"]) != (adapter["id"],
                                                                   adapter["revision"]):
                problems.append("hello names another adapter identity")
            if hello["worker_build_sha256"] != compute_host_build_sha256():
                problems.append("hello worker_build_sha256 is not the shared host build")
            if not {"cooperative_cancel", "release_outcome"}.issubset(hello["features"]):
                problems.append("adapter host does not announce cooperative_cancel and release_outcome")
            reply = command("configure", {
                "resolution_handle": str(resolution), "features": ["cooperative_cancel", "release_outcome"],
                "limits": {"frame_bytes": harness.FRAME_BYTES, "buffered_frames": 32}},
                assigned=False)
            expect("configured", reply)
            reply = command("load", {"resolution_handle": str(resolution), "grant_id": grant})
            loaded = expect("loaded", reply)["payload"]
            if loaded != {"grant_id": grant, "resolution_sha256": sha256(resolution_bytes)}:
                problems.append("loaded does not echo the grant and resolution digest")
            command("execute", {"grant_id": grant, "inputs": entries,
                                "output_staging_handle": str(staging),
                                "effective_parameters_handle": str(parameters)})
            if cancel:
                expect("progress")
                reply = command("cancel", {"reason": "user_cancel"})
                report = expect("cancel_ack", reply)
                if report["payload"] != {"observed": True}:
                    problems.append("cancel_ack did not confirm observation")
                if any(staging.iterdir()):
                    problems.append("cooperative cancel left candidate files")
                terminal = "cancel_ack"
            else:
                while True:
                    frame = host.read()
                    kind = None if frame is None else frame.get("kind")
                    if kind == "progress":
                        continue
                    if kind != "candidate":
                        code = (frame or {}).get("payload", {})
                        code = code.get("code") if isinstance(code, dict) else None
                        if code in (*OFFLINE_OUTCOMES, "undeclared_cpu_fallback"):
                            raise harness.HarnessError(f"adapter failed with {code}")
                        raise harness.HarnessError("adapter did not produce a candidate")
                    _check_candidate(target, staging, frame["payload"], problems, host.deadline)
                    break
                reply = command("shutdown", {"reason": "conformance_complete"}, assigned=False)
                expect("released")
                expect("shutdown_ack", reply)
                terminal = "shutdown_ack"
            if host.read() is not None:
                problems.append(f"adapter host reported after {terminal}")
            if host.finish() != 0:
                problems.append("adapter host exited with a failure status")
        except (harness.HarnessError, KeyError, TypeError, ValueError, RecursionError) as error:
            problems.append(f"direct lifecycle: {_safe_failure(error)}")
        finally:
            host.close()
        return host.sent, host.received


def _check_candidate(target, staging, payload, problems, deadline):
    def staged_file(name):
        path = staging / name
        if path.name != name or path.parent != staging:
            raise harness.HarnessError("candidate file is outside staging or is not regular")
        return path

    raw = _read_bounded(staged_file(payload["description_handle"]), harness.FRAME_BYTES, deadline)
    description = decode(raw)
    if wire_schema.validate_named(description, wire_schema.DESCRIPTION):
        problems.append("candidate description does not match the pinned schema")
    if description.get("task_shape") != target.task_shape:
        problems.append("part-set description names another task_shape")
    listed = set()
    files = payload["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= 64:
        raise harness.HarnessError("candidate artifact inventory exceeds its limit")
    for entry in files:
        claimed = entry["byte_length"]
        if type(claimed) is not int or not 1 <= claimed <= 268_435_456:
            raise harness.HarnessError("candidate artifact exceeds its byte limit")
        path = staged_file(entry["relative_name"])
        length = 0
        digest = hashlib.sha256()
        with _open_regular(path, claimed, deadline) as stream:
            while length <= claimed:
                harness.remaining(deadline, harness.FRAME_SECONDS)
                chunk = stream.read(min(65_536, claimed - length + 1))
                if not chunk:
                    break
                length += len(chunk)
                digest.update(chunk)
        harness.remaining(deadline, harness.FRAME_SECONDS)
        if (length, digest.hexdigest()) != (claimed, entry["sha256"]):
            problems.append("a candidate file does not match its declared length and digest")
        listed.add(entry["relative_name"])
    for part in description.get("parts", []):
        if part.get("filename") and part["filename"] not in listed:
            problems.append("a candidate part names an unlisted file")


def _guarded_direct(run):
    if run.direct is None:
        problems = []
        sent, received = _direct_session(run, problems, fault=run.fault)
        if any(wire_schema.validate_named(frame, wire_schema.WORKER) for frame in sent + received):
            problems.append("a direct frame does not match the pinned schema")
        run.direct = problems, sent, received
    return run.direct


# This adapter exercises the installed host's protocol and guards without a
# GPU grant or a mutation to the ordinary engine's catalog.
QUALIFICATION_PROBE = """\
import hashlib
import os
import pathlib
import socket
import time
from dissect3d_adapter_host.context import OfflineDependencyMissingError

class QualificationProbe:
    def describe(self):
        return {"adapter_id": "dissect3d.qualification-probe", "adapter_revision": "1",
                "interface_version": "1.0", "features": ["cooperative_cancel"]}

    def validate(self, request, context):
        return []

    def trigger(self, phase, context):
        if os.environ["D3D_PROBE_PHASE"] != phase:
            return
        fault = os.environ["D3D_PROBE_FAULT"]
        if fault == "network_denied":
            socket.create_connection(("127.0.0.1", 9), timeout=1)
        if fault == "offline_dependency_missing":
            raise OfflineDependencyMissingError("controlled missing dependency")
        if fault == "undeclared_cpu_fallback":
            context.record_fallback("aten::unsupported", "qualification probe")

    def load(self, resolution, resources, context):
        self.trigger("load", context)
        return {"loaded": True}

    def execute(self, attempt, context):
        self.trigger("execute", context)
        if os.environ["D3D_PROBE_PHASE"] == "cancel":
            context.report_progress("waiting", 0.25)
            while not context.is_canceled():
                time.sleep(0.01)
            return None
        mesh = b"v 0 0 0\\nv 1 0 0\\nv 0 1 0\\nf 1 2 3\\n"
        (context.staging_dir / "part.obj").write_bytes(mesh)
        return {"description": {"description_version": "1.0", "task_shape": "image_part_count",
                "parts": [{"component_id": "part_0", "part_index": 0, "filename": "part.obj",
                "format": "obj", "role": "part_mesh", "status": "valid", "failure_reason": None,
                "parent_id": None, "local_transform": [1,0,0,0,0,1,0,0,0,0,1,0,0,0,0,1]}],
                "coordinates": {"axes": "unknown", "handedness": "unknown", "units": "unknown",
                "scale_assumption": "unknown"}, "materials": {"status": "none", "filenames": []},
                "provenance_notes": {"preprocessing_path": "none", "effective_seed": None,
                "declared_cpu_fallbacks": [], "transformations": [], "reproducibility_limits": []}},
                "files": [{"relative_name": "part.obj", "byte_length": len(mesh),
                "sha256": hashlib.sha256(mesh).hexdigest()}]}

    def release(self, context):
        self.trigger("release", context)
        pathlib.Path(os.environ["D3D_PROBE_RELEASE"]).write_bytes(b"released")
        return {"released": True}
"""


def qualification_direct_controls(interpreter, site, worker_digest, root, deadline):
    """Run the eight deterministic phase controls through the installed host."""
    from types import SimpleNamespace

    probe = root / "qualification_probe.py"
    probe.write_bytes(QUALIFICATION_PROBE.encode("utf-8"))
    probe_target = SimpleNamespace(
        module="qualification_probe", adapter_class="QualificationProbe",
        adapter_sha256=sha256(QUALIFICATION_PROBE.encode("utf-8")),
        verified_module_path=lambda _: probe,
    )
    phases = [(phase, code) for code in (*OFFLINE_OUTCOMES, "undeclared_cpu_fallback")
              for phase in ("load", "execute")]
    phases.extend((("release", "network_denied"), ("cancel", None)))
    resolution = root / "resolution.json"
    resolution_bytes = b'{"schema":"ap-prepared-1.0","declared_cpu_fallbacks":[]}'
    resolution.write_bytes(resolution_bytes)
    parameters = root / "parameters.json"
    parameters.write_bytes(b"{}")
    input_file = root / "input.bin"
    input_file.write_bytes(b"probe")
    results = []
    description = None
    for index, (phase, code) in enumerate(phases):
        staging = root / f"staging-{index}"
        staging.mkdir()
        released = root / f"release-{index}"
        session, job, attempt, grant = (_new_id(prefix) for prefix in ("ses_", "job_", "att_", "grt_"))
        environment = {"D3D_PROBE_PHASE": phase, "D3D_PROBE_FAULT": code or "",
                       "D3D_PROBE_RELEASE": str(released)}
        with tempfile.TemporaryFile(dir=root) as diagnostics:
            host = harness.DirectHost(interpreter, probe_target, session, root, deadline=deadline,
                                      installed_site=site, probe_environment=environment,
                                      diagnostics=diagnostics)

            def expect(kind, reply=None):
                frame = host.read()
                if (frame is None or frame["kind"] != kind or frame["session_id"] != session
                        or (reply is not None and frame.get("in_reply_to") != reply)
                        or wire_schema.validate_named(frame, wire_schema.WORKER)):
                    raise harness.HarnessError(f"direct qualification control expected {kind}")
                return frame["payload"]

            def send(kind, payload, assigned=True):
                command_id = _new_id("cmd_")
                frame = {"protocol_version": "d3d-worker/1", "session_id": session, "kind": kind,
                         "message_id": _new_id("msg_"), "command_id": command_id, "payload": payload}
                if assigned:
                    frame.update(job_id=job, attempt_id=attempt)
                if wire_schema.validate_named(frame, wire_schema.WORKER):
                    raise harness.HarnessError("direct qualification command violates the pinned schema")
                host.send(frame)
                return command_id

            try:
                hello = expect("hello")
                if (hello.get("worker_build_sha256") != worker_digest
                        or hello.get("adapter_id") != "dissect3d.qualification-probe"
                        or not {"cooperative_cancel", "release_outcome"}.issubset(hello.get("features", []))):
                    raise harness.HarnessError("direct qualification host identity mismatch")
                expect("configured", send("configure", {
                    "resolution_handle": str(resolution), "features": ["cooperative_cancel", "release_outcome"],
                    "limits": {"frame_bytes": harness.FRAME_BYTES, "buffered_frames": 32},
                }, False))
                load = send("load", {"resolution_handle": str(resolution), "grant_id": grant})
                if phase == "load":
                    outcome = expect("load_failed", load)
                    host.close_input()
                else:
                    if expect("loaded", load) != {"grant_id": grant, "resolution_sha256": sha256(resolution_bytes)}:
                        raise harness.HarnessError("direct load did not echo the bound grant and digest")
                    send("execute", {
                        "grant_id": grant, "inputs": [{"role": "image", "handle": str(input_file),
                                                       "byte_length": 5, "sha256": sha256(b"probe")}],
                        "output_staging_handle": str(staging), "effective_parameters_handle": str(parameters),
                    })
                    if phase == "execute":
                        outcome = expect("execution_failed")
                        host.close_input()
                    elif phase == "release":
                        candidate = expect("candidate")
                        problems = []
                        _check_candidate(SimpleNamespace(task_shape="image_part_count"),
                                         staging, candidate, problems, host.deadline)
                        if problems:
                            raise harness.HarnessError(problems[0])
                        description = decode(_read_bounded(staging / candidate["description_handle"],
                                                           harness.FRAME_BYTES, host.deadline))
                        outcome = expect("release_failed", send("shutdown", {"reason": "attempt_complete"}, False))
                    else:
                        expect("progress")
                        if released.exists():
                            raise harness.HarnessError("direct control released before the cancel request")
                        outcome = expect("cancel_ack", send("cancel", {"reason": "user_cancel"}))
                        if outcome != {"observed": True} or released.read_bytes() != b"released":
                            raise harness.HarnessError("direct cancel acknowledgement preceded release")
                if code is not None and outcome.get("code") != code:
                    raise harness.HarnessError("direct control returned a different typed failure")
                if host.read() is not None or (phase != "release" and any(staging.iterdir())):
                    raise harness.HarnessError("direct control produced an unexpected candidate or report")
                status = host.finish()
                if phase == "cancel" and status != 0:
                    raise harness.HarnessError("direct cooperative cancel did not exit cleanly")
            finally:
                host.close()
            diagnostics.seek(0)
            raw = diagnostics.read(65_537)
            marker = b"dissect3d-offline-guard "
            facts = [decode(line[len(marker):]) for line in raw.splitlines() if line.startswith(marker)]
            if (len(raw) > 65_536 or len(facts) != 1
                    or type(facts[0].get("intercepted")) is not int
                    or (facts[0]["intercepted"] >= 1 if code == "network_denied"
                        else facts[0]["intercepted"] == 0) is not True):
                raise harness.HarnessError("direct control has invalid offline guard diagnostics")
        results.append({"phase": phase, "outcome": code or "cancel_ack"})
    return results, qualification_description_controls(description)


def qualification_description_controls(base):
    """Exercise the closed wire boundary for the seven publication defects."""
    if not isinstance(base, dict) or wire_schema.validate_named(base, wire_schema.DESCRIPTION):
        raise harness.HarnessError("description controls need a valid direct-host candidate")
    vectors = []

    def check(name, description, *, expects_wire_rejection, mesh_bytes=None):
        failures = wire_schema.validate_named(description, wire_schema.DESCRIPTION)
        if bool(failures) != expects_wire_rejection:
            raise harness.HarnessError(f"unexpected wire result for part-set control {name}")
        observations = {"id": name, "wire_rejected": expects_wire_rejection}
        if mesh_bytes is not None:
            observations["candidate_geometry_sha256"] = sha256(mesh_bytes)
        vectors.append(observations)

    missing = dict(base, parts=[])
    check("missing_part", missing, expects_wire_rejection=True)
    check("placeholder_single_vertex", base, expects_wire_rejection=False, mesh_bytes=b"v 0 0 0\n")
    check("zero_area_triangle", base, expects_wire_rejection=False,
          mesh_bytes=b"v 0 0 0\nv 1 0 0\nv 2 0 0\nf 1 2 3\n")
    failed = deepcopy(base)
    failed["parts"][0].update(status="failed", filename=None, format=None, failure_reason="worker failed")
    check("worker_failed_part", failed, expects_wire_rejection=False)

    # The wire records face indices, while the committed source mesh
    # determines which indices exist and whether every face has coverage.
    segmentation = deepcopy(base)
    segmentation["task_shape"] = SEGMENTATION
    first = dict(segmentation["parts"][0], source_face_indices=[0])
    second = dict(first, component_id="part_1", part_index=1, filename="part_1.obj")
    source = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 1 1 0\nf 1 2 3\nf 2 4 3\n"
    check("segmentation_overlap", dict(segmentation, parts=[first, second]),
          expects_wire_rejection=False, mesh_bytes=source)
    check("segmentation_oob_face", dict(segmentation, parts=[first, dict(second, source_face_indices=[2])]),
          expects_wire_rejection=False, mesh_bytes=source)
    check("segmentation_omitted_face", dict(segmentation, parts=[first]),
          expects_wire_rejection=False, mesh_bytes=source)
    return vectors


def protocol_legality(run):
    check = "protocol_legality_and_wire_fixtures"
    direct_problems, sent, received = _guarded_direct(run)
    problems = list(direct_problems)
    snapshot, failure = _nominal_job(run, check)
    if failure:
        problems += failure["details"]
    elif snapshot.get("state") != "succeeded":
        problems.append(f"engine-launched job did not succeed: {_outcome(snapshot)}")
    elif _manifest(run) is None:
        problems.append("published manifest was not readable")
    elif wire_schema.validate_named(_manifest(run), wire_schema.MANIFEST):
        problems.append("published manifest does not match the pinned schema")
    details = problems or [f"direct lifecycle and engine job legal; {len(sent) + len(received)} "
                           "frames and the manifest match the pinned schemas"]
    return result(check, not problems, details, {
        "direct_frames_sent": [f.get("kind") for f in sent],
        "direct_frames_received": len(received),
        "schemas": {name: digest for name, digest in wire_schema.PINNED.items()}})


# --------------------------------------------------------------------------
# 2. declaration_validity
# --------------------------------------------------------------------------

def inspect_declaration(target):
    problems = []
    refs = [entry["ref"] for entry, _ in target.documents]
    if len(set(refs)) != len(refs):
        problems.append("package index repeats a document ref")
    entries = {(entry["kind"], entry["ref"]): entry for entry, _ in target.documents}
    if target.task_shape not in TASK_SHAPES:
        problems.append(f"task_shape {target.task_shape!r} is not a declared shape")
    for key in ("input_schema", "parameter_schema", "output_schema"):
        reference = target.binding[key]
        entry = entries.get(("schema", f"{reference['id']}@{reference['version']}"))
        document = target.schema_document(key)
        if entry is None or document is None or entry["sha256"] != reference["sha256"]:
            problems.append(f"{key} is not the indexed document of that digest")
            continue
        body = document["schema"]
        if body.get("type") != "object" or body.get("additionalProperties") is not False:
            problems.append(f"{key} is not a closed object schema")
    if not problems:
        _check_schema_bodies(target, problems)
    _check_selection(target, problems)
    observations = {"evidence": []}
    for item in target.support.get("evidence", []):
        if any(field in item for field in ("conformance_kit_version", "conformance_validity_effect")):
            if item.get("runtime_ref") not in target.support.get("runtime_refs", []):
                problems.append("kit-versioned evidence does not identify a declared runtime")
            try:
                evidence.evaluate_evidence(item.get("conformance_kit_version"), KIT_VERSION)
            except ValueError:
                problems.append("kit-versioned evidence has an invalid version")
    for item in target.conformance_evidence():
        try:
            effect = evidence.evidence_effect(item["conformance_kit_version"], KIT_VERSION)
        except ValueError:
            problems.append(f"evidence {item.get('id')} has a malformed kit version")
            continue
        if item.get("conformance_validity_effect") not in (
                "valid", "revalidation_required", "invalidated"):
            problems.append(f"evidence {item.get('id')} has no explicit validity effect")
        observations["evidence"].append(dict(effect, id=item.get("id")))
    return problems, observations


def declaration_validity(run):
    check = "declaration_validity"
    target = run.target
    problems, observations = inspect_declaration(target)
    if run.nominal.get("error"):
        problems.append(f"harness: {run.nominal['error']}")
    elif run.nominal.get("model_status") != 200:
        problems.append(f"engine did not discover the support ({run.nominal.get('model_status')})")
    else:
        tasks = run.nominal["model"]["item"]["declaration"]["tasks"]
        shapes = [t.get("task_shape") for t in tasks
                  if t.get("task") == {"id": target.task_id, "version": target.task_version}]
        if shapes != [target.task_shape]:
            problems.append("engine discovery does not show the declared task_shape")
    details = problems or [f"closed {target.task_shape} declaration is consistent and discovered"]
    return result(check, not problems, details, observations)


def _check_schema_bodies(target, problems):
    parameters = target.parameter_schema.get("properties", {})
    roles = target.input_schema.get("properties", {})
    for role, entry in roles.items():
        representations = entry.get("x-representations") or []
        if (entry.get("x-role") != role or not entry.get("x-media-types")
                or not set(representations) <= set(inputs.MEDIA_FOR_REPRESENTATION)
                or not representations):
            problems.append(f"input role {role} lacks a known role, media or representation")
    for name, spec in parameters.items():
        if "type" not in spec and "enum" not in spec:
            problems.append(f"parameter {name} has no type")
    try:
        policy = target.output_policy
    except (KeyError, StopIteration):
        problems.append("output schema has no x-output-policy")
        return
    count = policy.get("part_count") or {}
    if count.get("kind") == "parameter_ref" and count.get("parameter") not in parameters:
        problems.append("parameter-linked part count names an undeclared parameter")
    segmentation = target.task_shape == SEGMENTATION
    if segmentation != (policy.get("segmentation_face_refs") != "forbidden"):
        problems.append("segmentation face references do not match the task_shape")
    if segmentation and policy.get("require_unassigned_faces_list") is not True:
        problems.append("segmentation must require the unassigned faces list")
    for constraint in _selected_constraints(target):
        if constraint.get("kind") not in CONSTRAINT_KINDS:
            problems.append(f"constraint kind {constraint.get('kind')!r} is unknown")
        for field_name in constraint.get("fields", []):
            scope, _, name = field_name.partition(".")
            known = roles if scope == "inputs" else parameters if scope == "parameters" else {}
            if name not in known:
                problems.append(f"constraint field {field_name} is not declared")


def _check_selection(target, problems):
    support, runtime = target.support, target.runtime
    try:
        _effective_fallbacks(runtime)
    except TargetError as error:
        problems.append(str(error))
    if target.runtime_ref not in support.get("runtime_refs", []):
        problems.append("support does not list the runtime_ref")
    variant = next(v for v in support["variants"] if v["id"] == target.variant)
    if ({"id": target.task_id, "version": target.task_version} not in variant.get("task_keys", [])
            or target.runtime_ref not in variant.get("runtime_refs", [])):
        problems.append("variant does not declare the task and runtime")
    try:
        target.verified_module_path()
    except TargetError as error:
        problems.append(str(error))
    rights = {item["id"] for item in support.get("rights", [])}
    for asset in support.get("assets", []):
        for rights_id in [asset.get("rights_id")] + list(asset.get("rights_ids", [])):
            if rights_id is not None and rights_id not in rights:
                problems.append(f"asset {asset.get('id')} names unknown rights {rights_id}")
    runtime_rights = {item["id"]: item for item in runtime.get("rights", [])}
    dependencies = {item["id"] for item in runtime.get("dependencies", [])}
    for dependency in runtime.get("dependencies", []):
        if dependency.get("rights_id") not in runtime_rights:
            problems.append(f"runtime dependency {dependency['id']} has no rights record")
    for item in runtime_rights.values():
        if not set(item.get("component_ids", [])) <= dependencies:
            problems.append(f"runtime rights {item['id']} names unknown components")


# --------------------------------------------------------------------------
# 3. admission_rejection
# --------------------------------------------------------------------------

def _admission_vectors(run, host):
    target = run.target
    plan = {role: (media, rep) for role, media, rep in inputs.input_plan(target.input_schema)}
    outcomes = []
    malformed_errors = []
    jobs_before = host.job_count()
    status, body = host.request("POST", "/v1/inputs", b"conformance plain text", "text/plain")
    outcomes.append(("unsupported_media_type", status))
    if status != 415 or _error_code(body) != "unsupported_media_type":
        malformed_errors.append("unsupported media did not return its typed rejection")
    available = {role: [run.upload(host, rep, media)[0]
                        for _ in range(inputs.role_count(target.input_schema, role))]
                 for role, (media, rep) in plan.items()}
    valid, parameters = _request(target, available)

    def submit(name, chosen, values):
        status, body = host.submit(target, chosen, values, f"conformance-reject-{len(outcomes)}")
        outcomes.append((name, status))
        if _error_code(body) not in {"invalid_input", "invalid_request", "unsupported_parameter"}:
            malformed_errors.append(f"{name} did not return a typed admission rejection")

    for name, values in inputs.parameter_vectors(target.parameter_schema, parameters):
        submit(name, valid, values)
    for role in target.input_schema.get("required", []):
        submit(f"missing_role:{role}", {r: i for r, i in valid.items() if r != role},
               parameters)
    for name, chosen in inputs.multiplicity_vectors(target.input_schema, available, valid):
        submit(name, chosen, parameters)
    submit("undeclared_role", dict(valid, **{inputs.UNDECLARED: next(iter(valid.values()))}),
           parameters)
    for role, (_, representation) in plan.items():
        members = available[role]
        if not members:
            continue
        other = ("rgb", "image/png") if representation == "obj" else ("obj", "model/obj")
        input_id, _ = run.upload(host, *other)
        for index in range(len(members)):
            mismatched = list(members)
            mismatched[index] = input_id
            submit(f"wrong_representation:{role}:{index}", dict(valid, **{role: mismatched}), parameters)
    skipped = []
    controls = {}
    vector_start = len(outcomes)

    def submit_constraint(name, chosen, values, control):
        if len(outcomes) - vector_start >= inputs.CONSTRAINT_VECTORS_MAX:
            raise ValueError("combined declared constraints exceed the conformance vector limit")
        controls.setdefault(json.dumps(control, sort_keys=True), (name, control))
        submit(name, chosen, values)

    for index, constraint in enumerate(_selected_constraints(target)):
        kind, paths = constraint["kind"], constraint["fields"]
        fields = [field.split(".", 1) for field in paths]
        roles = [name for scope, name in fields if scope == "inputs"]
        if kind == "alpha_valid" and roles:
            role = roles[0]
            option = next((name for scope, name in fields if scope == "parameters"), None)
            spec = target.parameter_schema.get("properties", {}).get(option, {})
            if ("alpha_crop" not in spec.get("enum", [])
                    or "image/png" not in target.input_schema["properties"][role]["x-media-types"]):
                skipped.append(f"{kind}:{index}")
                continue
            values = dict(parameters, **{option: "alpha_crop"})
            representations = set(target.input_schema["properties"][role]["x-representations"])
            flexible_png = bool(representations & {"png", inputs.PNG_TRUECOLOR})
            control = (dict(valid, **{role: available[role]}), values)
            if "rgb" in representations or flexible_png:
                submit_constraint(
                    f"alpha_valid:rgb:{role}",
                    dict(valid, **{role: [*available[role][:-1],
                                         run.upload(host, "rgb", "image/png")[0]]}), values, control)
            if "rgba" in representations or flexible_png:
                transparent = run.upload(host, "rgba", "image/png", alpha="transparent")[0]
                submit_constraint(f"alpha_valid:transparent:{role}",
                                  dict(valid, **{role: [*available[role][:-1], transparent]}),
                                  values, control)
            if not (flexible_png or representations & {"rgb", "rgba"}):
                skipped.append(f"{kind}:{index}")
        elif kind == "alignment" and len(roles) >= 2:
            role = roles[-1]
            media, representation = plan[role]
            input_id, _ = run.upload(host, representation, media, size=inputs.MISALIGNED_SIZE)
            submit_constraint(f"alignment:{role}",
                              dict(valid, **{role: [*available[role][:-1], input_id]}), parameters,
                              (valid, parameters))
        else:
            vectors = inputs.constraint_vectors(
                kind, paths, available, valid, parameters, target.parameter_schema,
                target.input_schema.get("required", []), companions=True)
            before = len(outcomes)
            for name, chosen, values, control in vectors:
                submit_constraint(f"{kind}:{index}:{name}", chosen, values, control)
            if before == len(outcomes):
                skipped.append(f"{kind}:{index}")
    jobs_created = host.job_count() - jobs_before
    companion_results = []
    for number, (name, (chosen, values)) in enumerate(controls.values()):
        status, body = host.submit(target, chosen, values, f"conformance-valid-control-{number}")
        companion_results.append((name, status))
        if status == 201:
            host.wait(body["job_id"])  # Leave no worker running for later checks.
    return {"vectors": outcomes, "skipped": skipped, "jobs_created": jobs_created,
            "malformed_errors": malformed_errors, "companions": companion_results}


def _error_code(body):
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        return body["error"].get("code")
    return None


def admission_rejection(run):
    check = "admission_rejection"
    if run.nominal.get("error"):
        return result(check, False, [f"harness: {run.nominal['error']}"])
    admission = run.nominal.get("admission")
    if admission is None:
        return result(check, False, ["admission vectors did not run"])
    problems = [f"{name} returned {status}, not a 4xx rejection"
                for name, status in admission["vectors"] if not 400 <= (status or 0) < 500]
    problems.extend(admission.get("malformed_errors", []))
    problems.extend(f"{name} valid companion returned {status}"
                    for name, status in admission.get("companions", []) if status != 201)
    if admission["jobs_created"] != 0:
        problems.append(f"rejected submissions created {admission['jobs_created']} jobs")
    if run.nominal.get("submit_status") != 201:
        problems.append("the valid control request was not accepted")
    if admission["skipped"]:
        problems.append(f"constraint kinds without generated vectors: {admission['skipped']}")
    details = problems or [f"{len(admission['vectors'])} vectors rejected before acceptance"]
    return result(check, not problems, details, {
        "vectors": [{"name": n, "status": s} for n, s in admission["vectors"]],
        "jobs_created": admission["jobs_created"]})


# --------------------------------------------------------------------------
# 4. offline_network_denied and 7. undeclared_fallback_disabled
# --------------------------------------------------------------------------

def offline_network_denied(run):
    check = "offline_network_denied"
    snapshot, failure = _nominal_job(run, check)
    if failure:
        return failure
    target, nominal = run.target, run.nominal
    attempt = {"job_id": snapshot.get("job_id"), "attempt_id": snapshot.get("attempt_id")}
    outcome = _outcome(snapshot)
    del outcome["cleanup"]  # Reported by cancellation_and_cleanup only.
    results = nominal.get("results")
    manifest = _manifest(run)
    validated = (
        manifest is not None and outcome["state"] == "succeeded"
        and [manifest.get("result_id")] == outcome["result_ids"] == results
        and all(manifest.get(key) == value for key, value in attempt.items())
        and bool(manifest["files"])
        and nominal.get("verified_artifacts") == len(manifest["files"]))
    guard = nominal.get("offline")
    if guard is not None and any(guard[key] != value for key, value in attempt.items()):
        guard = None
    environment = {} if guard is None else guard["environment"]
    inactive = [name for name in OFFLINE_ENVIRONMENT if environment.get(name) is not True]
    intercepted = None if guard is None else guard["intercepted"]

    direct, _, _ = _guarded_direct(run)
    problems = [f"guarded direct lifecycle: {problem}" for problem in direct]
    if guard is None:
        problems.append("the attempt left no offline guard observation")
    else:
        if inactive:
            problems.append(f"offline environment was not active: {', '.join(inactive)}")
        if intercepted != 0:
            problems.append(f"{intercepted} Python outbound connection(s) intercepted")
    if outcome["state"] != "succeeded":
        problems.append(f"offline execution ended {outcome['state']} ({outcome['outcome']})")
        if results != [] or outcome["result_ids"]:
            problems.append("a failed offline run published a result")
        if outcome["outcome"] in OFFLINE_OUTCOMES and snapshot["outcome"].get(
                "retryable") is not False:
            problems.append("an offline failure was reported retryable")
    elif not validated:
        problems.append("published result was not downloaded and verified in full")
    details = problems or ["quiet offline run published and every download was verified; "
                           "no Python socket connect was intercepted"]
    return result(check, not problems, details, {
        "evidence_scope": None if guard is None else {
            "kind": "same_attempt", **attempt, "launch_id": guard["launch_id"]},
        "host_identity": {"system": platform.system(), "release": platform.release(),
                          "version": platform.version(), "machine": platform.machine()},
        "runtime_identity": {
            "runtime_ref": target.runtime_ref,
            "runtime_sha256": next((entry["sha256"] for entry, _ in target.documents
                                    if entry["kind"] == "runtime"
                                    and entry["ref"] == target.runtime_ref), None),
            "python": harness.python_identity(run.python_bin, run.deadline)},
        "guard": "--network-denied", "guard_scope": GUARD_SCOPE,
        "validated_download": validated,
        "offline_env_active": guard is not None and not inactive,
        "offline_environment": environment,
        "intercepted_python_connections": intercepted,
        "result_count": None if results is None else len(results),
        "direct_lifecycle_passed": not direct, **outcome})


def undeclared_fallback_disabled(run):
    check = "undeclared_fallback_disabled"
    snapshot, failure = _nominal_job(run, check)
    if failure:
        return failure
    outcome = _outcome(snapshot)
    declared = _effective_fallbacks(run.target.runtime)
    if outcome["outcome"] == "undeclared_cpu_fallback":
        problems = ["adapter attempted an undeclared CPU fallback"]
    elif outcome["state"] != "succeeded" or _manifest(run) is None:
        problems = [f"execution with the fallback guard did not publish: {outcome}"]
    elif _manifest(run)["provenance"].get("declared_cpu_fallbacks") != declared:
        problems = ["provenance does not record exactly the declared CPU fallbacks"]
    else:
        problems = []
    direct, _, _ = _guarded_direct(run)
    problems.extend(f"guarded direct lifecycle: {problem}" for problem in direct)
    details = problems or [f"guard active; declared CPU fallbacks recorded: {declared}"]
    return result(check, not problems, details,
                  {"guard": "--disallow-undeclared-cpu-fallback",
                   "direct_lifecycle_passed": not direct, **outcome})


# --------------------------------------------------------------------------
# 5. cancellation_and_cleanup
# --------------------------------------------------------------------------

def cancellation_and_cleanup(run):
    check = "cancellation_and_cleanup"
    module, problems = run.target.module, []
    _, reports = _direct_session(run, problems, cancel=True)
    cooperative_ack = not problems and bool(reports) and reports[-1].get("kind") == "cancel_ack"
    baseline = harness.adapter_host_processes(module, run.deadline)
    with run.host("cancel_wait", private_evidence=True) as host:
        status, body, _, _ = run.submit_valid(host, "conformance-cancel")
        if status != 201:
            return result(check, False, [f"valid request was not accepted ({status})"])
        job = body["job_id"]
        deadline = min(run.deadline, time.monotonic() + WORKER_START_SECONDS)
        live = set()
        while not live and time.monotonic() < deadline:
            snapshot = host.job(job)
            if snapshot.get("state") in harness.TERMINAL:
                break
            if snapshot.get("progress") is not None:
                live = harness.adapter_host_processes(module, deadline) - baseline
            if not live:
                time.sleep(0.05)
        if not live:
            problems.append("no live adapter host with public progress was observed before cancellation")
        status, _ = host.cancel(job)
        if status not in (200, 202):
            problems.append(f"cancel returned {status}")
        snapshot = host.wait(job)
        outcome = _outcome(snapshot)
        try:
            facts = _cleanup_facts(host, snapshot, job, run.deadline)
        except harness.HarnessError as error:
            problems.append(str(error))
            facts = []
        if facts != [{"kind": "cancel_acknowledged"}, {"kind": "native_cleanup", "confirmed": True}]:
            problems.append("native cancellation lacks a legal acknowledgement followed by confirmed cleanup")
        deadline = min(run.deadline, time.monotonic() + LEAK_SECONDS)
        leaked = harness.adapter_host_processes(module, deadline) - baseline
        while leaked and time.monotonic() < deadline:
            time.sleep(0.05)
            leaked = harness.adapter_host_processes(module, deadline) - baseline
    if outcome["state"] != "canceled":
        problems.append(f"job finished {outcome['state']}, not canceled")
    if outcome["cleanup"] != "confirmed":
        problems.append(f"process-tree cleanup was {outcome['cleanup']}, not confirmed")
    if outcome["result_ids"]:
        problems.append("a canceled job published a result")
    if leaked:
        problems.append(f"{len(leaked)} adapter host process(es) leaked")
    return result(check, not problems, problems,
                  dict(outcome, direct_cancel_ack=cooperative_ack,
                       native_facts=facts, observed_workers=len(live), leaked=len(leaked)))


# --------------------------------------------------------------------------
# 6. part_set_validation
# --------------------------------------------------------------------------

def part_set_validation(run):
    check = "part_set_validation"
    faults = SEGMENTATION_FAULTS if run.target.task_shape == SEGMENTATION else PART_FAULTS
    partial = run.target.output_policy.get("partial_allowed") is True
    problems, observed = [], {}
    for fault in faults:
        omission = fault == "segmentation_omitted_face"
        with run.host(fault, private_evidence=omission) as host:
            status, body, _, _ = run.submit_valid(host, f"conformance-{fault}")
            if status != 201:
                problems.append(f"{fault}: valid request was not accepted ({status})")
                continue
            snapshot = host.wait(body["job_id"])
            if omission:
                try:
                    facts = _cleanup_facts(host, snapshot, body["job_id"], run.deadline)
                    if facts != [{"kind": "native_cleanup", "confirmed": True},
                                 {"kind": "lowest_omitted_face", "index": 3}]:
                        problems.append("segmentation omission lacks the private face 3 witness")
                except harness.HarnessError as error:
                    problems.append(str(error))
        outcome = _outcome(snapshot)
        findings = snapshot.get("validation_findings") or []
        observed[fault] = dict(outcome, finding_matches=sum(
            _matches_part_finding(finding, fault) for finding in findings))
        states = {"failed", "partial"} if partial else {"failed"}
        if outcome["state"] not in states or (
                outcome["state"] == "failed" and outcome["outcome"] != "result_validation_failed"):
            problems.append(f"{fault}: expected result_validation_failed, got {outcome}")
        elif outcome["state"] == "failed" and outcome["result_ids"]:
            problems.append(f"{fault}: a failed validation published a result")
        if not any(_matches_part_finding(f, fault) for f in findings):
            problems.append(f"{fault}: missing {PART_FINDING_CODES[fault]} finding")
    details = problems or [f"{len(faults)} injected defects failed engine validation"]
    if run.target.task_shape == SEGMENTATION:
        details.append("incomplete coverage is reported for the face partition")
    return result(check, not problems, details, {"faults": observed})


def _matches_part_finding(finding, fault):
    if finding.get("severity") != "error" or finding.get("code") != PART_FINDING_CODES[fault]:
        return False
    if fault == "segmentation_omitted_face":
        return "component_id" not in finding and "part_index" not in finding
    index = finding.get("part_index")
    return bool(finding.get("component_id")) or (type(index) is int and index >= 0)


# --------------------------------------------------------------------------
# 8. provenance_completeness
# --------------------------------------------------------------------------

def provenance_completeness(run):
    check = "provenance_completeness"
    snapshot, failure = _nominal_job(run, check)
    if failure:
        return failure
    manifest = _manifest(run)
    if snapshot.get("state") != "succeeded" or manifest is None:
        return result(check, False, [f"no published manifest: {_outcome(snapshot)}"])
    target, problems = run.target, []
    if run.nominal.get("verified_artifacts") != len(manifest["files"]):
        problems.append("committed artifact verification did not complete")
    provenance = manifest.get("provenance", {})
    resolved = provenance.get("resolved", {})
    selection = resolved.get("selection", {})
    expected = {"support_ref": target.support_ref, "runtime_ref": target.runtime_ref,
                "variant": target.variant,
                "task": {"id": target.task_id, "version": target.task_version}}
    if {key: selection.get(key) for key in expected} != expected:
        problems.append("resolved selection is not the exact selection run")
    if (selection.get("adapter") or {}).get("sha256") != target.support["adapter"]["sha256"]:
        problems.append("resolved adapter digest is not the declared adapter")
    support_entry = next(e for e, _ in target.documents
                         if e["kind"] == "support" and e["ref"] == target.support_ref)
    if selection.get("support_sha256") != support_entry["sha256"]:
        problems.append("resolved support digest is not the indexed support document")
    effective = dict(target.default_parameters(), **run.nominal["parameters"])
    if resolved.get("effective_parameters") != effective:
        problems.append("effective parameters are not the submitted values plus defaults")
    captured = [(d.get("sha256"), d.get("byte_length"), d.get("media_type"))
                for d in provenance.get("input_identities", [])]
    uploaded = [(sha256(data), len(data), media)
                for _, members in sorted(run.nominal["uploaded"].items())
                for _, data, media in members]
    if captured != uploaded:
        problems.append("captured input identities are not the uploaded inputs")
    if not isinstance(provenance.get("preprocessing_path"), str) or not provenance.get(
            "preprocessing_path"):
        problems.append("preprocessing path is not recorded")
    if provenance.get("declared_cpu_fallbacks") != _effective_fallbacks(target.runtime):
        problems.append("declared CPU fallbacks are not recorded exactly")
    patches = {f"patch:{p['id']}" for p in target.support.get("code", {}).get("patches", [])}
    modifications = provenance.get("intentional_modifications")
    if not isinstance(modifications, list) or not patches <= set(modifications):
        problems.append("intentional modifications omit a declared patch")
    recorded = [e["conformance_kit_version"] for e in target.conformance_evidence()]
    if provenance.get("conformance_kit_version") != (recorded[0] if recorded else None):
        problems.append("conformance metadata is not the recorded kit version")
    if wire_schema.validate_named(manifest, wire_schema.MANIFEST):
        problems.append("published manifest does not match the pinned schema")
    details = problems or ["published provenance is complete for the run"]
    return result(check, not problems, details, {
        "conformance_kit_version": provenance.get("conformance_kit_version"),
        "intentional_modifications": modifications,
        "preprocessing_path": provenance.get("preprocessing_path")})


CHECKS = {
    "protocol_legality_and_wire_fixtures": protocol_legality,
    "declaration_validity": declaration_validity,
    "admission_rejection": admission_rejection,
    "offline_network_denied": offline_network_denied,
    "cancellation_and_cleanup": cancellation_and_cleanup,
    "part_set_validation": part_set_validation,
    "undeclared_fallback_disabled": undeclared_fallback_disabled,
    "provenance_completeness": provenance_completeness,
}
