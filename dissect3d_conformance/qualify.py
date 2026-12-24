"""Verify attempt-correlated evidence and publish a closed production receipt."""

import argparse
from contextlib import contextmanager, ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from dissect3d_adapter_host.protocol import decode
from . import CHECK_IDS, KIT_VERSION, checks, harness, inputs, wire_schema
from .receipt import (
    ConnectedCheckReport, ReceiptError, build_conformance_receipt, encode_conformance_receipt,
    _validate_observed_at,
)
from .target import _open_regular, _read_bounded, _regular, confined_path, load_installed_catalog, sha256

# Cold preparation includes acquisition, staging and verification. Keep the
# existing ten minutes for other collector work and a separate teardown.
PREPARE_SECONDS = 1_800
QUALIFICATION_SECONDS = PREPARE_SECONDS + 600
DEFAULT_EXECUTION_SECONDS = 120
PARTCRAFTER_EXECUTION_SECONDS = 1_800

NEGATIVE_CHECKS = (
    "offline_failure_settlement_and_zero_publication",
    "offline_dependency_readiness_invalidation",
    "undeclared_fallback_settlement_and_zero_publication",
    "part_set_invalid_candidate_rejection",
)
_NEGATIVE_KEYS = {
    "engine_negative_evidence_version", "source_revision", "source_tree_sha256",
    "engine_binary_sha256", "conformance_kit_version", "host_os", "host_arch",
    "observed_at", "checks", "provenance",
}


def require(condition, message):
    if not condition:
        raise ReceiptError(message)


def _digest(value, digits=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{digits}}}", value) is not None


def validate_negative_evidence(raw, digest, engine_sha256, os_name, arch):
    """Validate the exact bytes from the same-candidate verifier record."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= 65_536, "missing or oversized engine negative evidence")
    require(hashlib.sha256(raw).hexdigest() == digest, "engine negative evidence digest mismatch")
    try:
        record = decode(raw)
    except (ValueError, RecursionError) as error:
        raise ReceiptError("invalid engine negative evidence JSON") from error
    require(isinstance(record, dict) and record.keys() == _NEGATIVE_KEYS,
            "invalid engine negative evidence fields")
    require(record["engine_negative_evidence_version"] == "1.0"
            and record["conformance_kit_version"] == KIT_VERSION
            and _digest(record["source_revision"], 40) and _digest(record["source_tree_sha256"])
            and _digest(engine_sha256) and record["engine_binary_sha256"] == engine_sha256
            and os_name in ("windows", "macos", "linux") and record["host_os"] == os_name
            and arch in ("x86_64", "aarch64") and record["host_arch"] == arch,
            "engine negative evidence belongs to a different candidate or host")
    _validate_observed_at(record["observed_at"])
    require(record["checks"] == dict.fromkeys(NEGATIVE_CHECKS, "pass"),
            "engine negative evidence needs all four passing checks")
    provenance = record["provenance"]
    require(isinstance(provenance, dict)
            and provenance.keys() == {"command", "verifier_host", "test_suite_digests"},
            "invalid engine negative evidence provenance")
    def bounded(value, limit):
        return isinstance(value, str) and bool(value.strip()) and len(value.encode("utf-8")) <= limit
    require(bounded(provenance["command"], 4096) and bounded(provenance["verifier_host"], 512),
            "invalid verifier identity")
    suites = provenance["test_suite_digests"]
    require(isinstance(suites, dict) and 1 <= len(suites) <= 128
            and all(bounded(name, 256) and _digest(value) for name, value in suites.items()),
            "invalid engine negative test suite digests")
    return record


def _observation(context, prefix, state):
    wire = context[prefix + "_observation"]
    require(not wire_schema.validate_named(wire, wire_schema.ATTEMPT_OBSERVATION),
            f"{prefix} observation does not match version 1.0")
    require(wire["available"] is True, f"{prefix} observation is unavailable")
    launch = wire["observation"]
    job = context[prefix + "_job"]
    require(launch["complete"] is True
            and launch["native_cleanup"] == {"confirmed": True, "evidence_kind": "live_termination"}
            and job["cleanup"]["status"] == "confirmed" and job["state"] == state,
            f"{prefix} did not finish with complete observation and confirmed cleanup")
    require(all(launch[key] == context[key] for key in ("installation_id", "instance_id"))
            and all(launch[key] == job[key] for key in ("job_id", "attempt_id")),
            f"{prefix} observations refer to different engine or job identities")
    require(launch["candidate_identity"] == context["expected_candidate"],
            f"{prefix} candidate disagrees with the pinned qualification target")
    return launch, job


def _check_selection(resolved, candidate):
    selected = resolved["selection"]
    require(all(selected[key] == candidate[field] for key, field in (
        ("support_ref", "support_ref"), ("support_sha256", "support_doc_sha256"),
        ("runtime_ref", "runtime_ref"), ("runtime_sha256", "runtime_doc_sha256"),
        ("variant", "variant"),
    )) and selected["task"] == {"id": candidate["task_id"], "version": candidate["task_version"]}
        and all(selected["adapter"][key] == value for key, value in candidate["adapter"].items()),
        "captured selection differs from the qualification target")


def _verify(context):
    nominal, job = _observation(context, "nominal", "succeeded")
    canceled, canceled_job = _observation(context, "cancel", "canceled")
    require(all(nominal[key] != canceled[key] for key in ("job_id", "attempt_id", "launch_id"))
            and canceled["cancel_acknowledged"] is True and canceled_job["result_ids"] == [],
            "cancellation needs a distinct launch with legal acknowledgement and zero results")
    census = context["native_leak_check"]
    require(type(census["observed_workers"]) is int and census["observed_workers"] >= 1
            and type(census["leaked_workers"]) is int and census["leaked_workers"] == 0,
            "native worker census did not establish zero leaks")
    guard = nominal["offline_guard"]
    require(guard is not None and all(value is True for value in guard["environment"].values())
            and guard["intercepted_python_connections"] == 0,
            "quiet launch did not establish application-level offline execution")
    host = nominal["host_scope"]
    require(host is not None and canceled["host_scope"] == host,
            "launches do not share the selected hardware class")
    if "expected_host_scope" in context:
        require(host == context["expected_host_scope"], "launch host differs from the verified hardware class")
    binary_before = context["binaries_before"]
    binaries = {"dissect3d-engine", "dissect3d"}
    if host["os"] != "windows":
        binaries.add("dissect3d-worker-guardian")
    require(binary_before.keys() == binaries and binary_before == context["binaries_after"]
            and all(_digest(value) for value in binary_before.values()), "installed binaries changed")
    validate_negative_evidence(context["engine_negative_evidence_bytes"],
                               context["engine_negative_evidence_sha256"],
                               binary_before["dissect3d-engine"], host["os"], host["arch"])

    manifest = context["nominal_manifest"]
    result_id = manifest["result_id"]
    download = context["download_verification"]
    require(isinstance(result_id, str) and re.fullmatch(r"res_[0-9a-f]{32}", result_id)
            and job["result_ids"] == [result_id] and download["result_id"] == result_id
            and all(manifest[key] == nominal[key] for key in ("job_id", "attempt_id"))
            and manifest["manifest_version"] == "1.0"
            and "result_publication.part-set-1.0" in manifest["required_features"],
            "result manifest is not the published result for the quiet launch")
    files = manifest["files"]
    require(isinstance(files, list) and bool(files) and download["manifest_verified"] is True
            and download["validated_download"] is True
            and type(download["verified_artifact_count"]) is int
            and type(download["expected_artifact_count"]) is int
            and download["verified_artifact_count"] == download["expected_artifact_count"] == len(files),
            "result download does not cover the committed manifest")
    provenance = manifest["provenance"]
    require(provenance["resolved"] == job["resolved"]
            and provenance["declared_cpu_fallbacks"] == context["expected_declared_cpu_fallbacks"]
            and provenance["conformance_kit_version"] == KIT_VERSION
            and isinstance(provenance["preprocessing_path"], str) and bool(provenance["preprocessing_path"]),
            "result provenance differs from the bound job or active kit")
    captured = [entry for role in job["resolved"]["inputs"].values() for entry in role]
    require(sorted(provenance["input_identities"], key=lambda entry: entry["input_id"])
            == sorted(captured, key=lambda entry: entry["input_id"]), "manifest input identity mismatch")
    candidate = nominal["candidate_identity"]
    _check_selection(job["resolved"], candidate)
    _check_selection(canceled_job["resolved"], candidate)
    require(candidate["worker_build_sha256"] == context["direct_worker_build_sha256"],
            "direct host does not match the worker from the observed launches")
    package = {key: value for key, value in candidate.items()
               if key not in {"worker_build_sha256", "catalog_revision"}}
    return build_conformance_receipt(context["report"], package, host, context["observed_at"])


def verify_production_observations(context):
    """Return the closed receipt only after verifying both launch paths."""
    try:
        return _verify(context)
    except ReceiptError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
        raise ReceiptError("malformed qualification observation") from error


def _receipt_bytes(context):
    receipt = verify_production_observations(context)
    package = {key: value for key, value in receipt.items()
               if key not in {"receipt_version", "host_scope", "conformance_kit_version", "required_checks", "observed_at"}}
    return encode_conformance_receipt(context["report"], package, receipt["host_scope"], receipt["observed_at"])


def _rename_new(source, destination):
    """Publish a staged sibling with the OS's atomic exclusive-rename flag."""
    if os.name == "nt":
        os.rename(source, destination)
        return
    import ctypes

    native = ctypes.CDLL(None, use_errno=True)
    old, new = os.fsencode(source), os.fsencode(destination)
    if sys.platform == "linux":
        rename = native.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(-100, old, -100, new, 1)  # AT_FDCWD, RENAME_NOREPLACE.
    elif sys.platform == "darwin":
        rename = native.renamex_np
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(old, new, 4)  # RENAME_EXCL.
    else:
        raise OSError("exclusive file publication is unavailable on this platform")
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def _commit_new_file(output_path, data):
    temporary = None
    try:
        with NamedTemporaryFile(dir=output_path.parent, prefix=".qualification-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            identity = os.fstat(stream.fileno())
        _rename_new(temporary, output_path)
        return identity
    except OSError as error:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise ReceiptError("unable to publish a new qualification file") from error


def _publish_outputs(report, report_bytes, receipt, receipt_bytes):
    """Stage the report before publishing the final no-clobber receipt."""
    identity = _commit_new_file(report, report_bytes)
    try:
        _commit_new_file(receipt, receipt_bytes)
    except (OSError, ReceiptError) as error:
        try:
            if os.path.samestat(identity, report.lstat()):
                report.unlink()
        except FileNotFoundError:
            pass
        raise ReceiptError("unable to publish the verified qualification outputs") from error


def _commit_receipt(output_path, data):
    _commit_new_file(output_path, data)


def emit_production_receipt(context, output_path: Path):
    """Publish only the verified canonical receipt, without replacing any file."""
    data = _receipt_bytes(context)
    _commit_receipt(output_path, data)
    return data


def _file_digest(path, deadline, size_cap, destination=None):
    digest = hashlib.sha256()
    length = 0
    with _open_regular(path, size_cap, deadline) as source:
        while chunk := source.read(65_536):
            length += len(chunk)
            require(length <= size_cap and time.monotonic() < deadline, "file exceeds qualification size or time bound")
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
    return length, digest.hexdigest()


def _binary_paths(engine, cli, os_name):
    suffix = ".exe" if os_name == "windows" else ""
    paths = {"dissect3d-engine": engine, "dissect3d": cli,
             "dissect3d-conformance-admission": cli.with_name(f"dissect3d-conformance-admission{suffix}")}
    if os_name != "windows":
        paths["dissect3d-worker-guardian"] = engine.with_name("dissect3d-worker-guardian")
    return paths


def _stage_deployment(root, originals, catalog, deadline):
    root.mkdir(mode=0o700)
    executables, digests = {}, {}
    for name, source in originals.items():
        staged = root / (name + (".exe" if os.name == "nt" else ""))
        with staged.open("xb") as output:
            _, digests[name] = _file_digest(source, deadline, 512 << 20, output)
        staged.chmod(0o500)
        executables[name] = staged
    for name, data in catalog.files.items():
        output = root.joinpath(*name.split("/"))
        output.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(data)
        output.chmod(0o400)
    return executables, digests


@contextmanager
def _seal_deployment(root):
    """Keep the private launch closure protected through native shutdown."""
    directories = [path for path in root.rglob("*") if path.is_dir()]
    if os.name != "nt":
        for directory in [*directories, root]:
            directory.chmod(0o500)
        try:
            yield
        finally:
            for directory in [root, *directories]:
                directory.chmod(0o700)
        return

    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    with ExitStack() as handles:
        for path in [root, *root.rglob("*")]:
            # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, BACKUP_SEMANTICS.
            # The shared-read handle denies replacement/deletion while the kit
            # holds the staged executable, catalog blob or containing directory.
            handle = open_file(str(path), 0x80000000, 1, None, 3, 0x02000000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            handles.callback(close_handle, handle)
        yield


def _host_names():
    return ({"win32": "windows", "darwin": "macos", "linux": "linux"}.get(sys.platform),
            {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}
            .get(platform.machine().lower()))


def _discover(cli, catalog):
    target = catalog.target
    commands = (
        ("models", "show", target.support_ref, "--task", target.task_id,
         "--task-version", target.task_version, "--runtime", target.runtime_ref, "--variant", target.variant),
        ("runtimes", "show", target.runtime_ref),
        ("tasks", "show", target.task_id, "--task-version", target.task_version,
         "--support", target.support_ref),
    )
    model, runtime, task = [cli.call(*command) for command in commands]
    require(all(item["catalog_revision"] == catalog.revision for item in (model, runtime, task)),
            "ordinary discovery did not use the pinned catalog revision")
    require(model["item"]["declaration"] == target.support and runtime["item"]["declaration"] == target.runtime
            and model["item"]["test_only"] is False and runtime["item"]["test_only"] is False
            and any(binding["binding"] == target.binding and binding["test_only"] is False
                    for binding in task["item"]["bindings"]), "live declarations differ from the pinned catalog")
    return model["item"]["id"]


def _prepared_host(root, model_id, realization_id, target, deadline):
    require(re.fullmatch(r"mdl_[0-9a-f]{64}", model_id) is not None
            and isinstance(realization_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", realization_id) is not None,
            "preparation did not identify a controlled active realization")
    path = confined_path(root, f"installations/models/{model_id}/{realization_id}/hybrid-manifest.json")
    raw = _read_bounded(path, 32 << 20, deadline)
    inventory = decode(raw)
    realization = target.runtime["realization"]
    components = [f'{item["role"]}:{item["filename"]}:{item["sha256"]}:{item["byte_length"]}'
                  for item in realization["components"]]
    require(inventory.keys() == {"version", "components", "interpreter", "libraries", "files"}
            and inventory["version"] == 1 and inventory["components"] == components
            and len(inventory["files"]) <= 50_000, "prepared inventory does not match the pinned runtime")
    windows = os.name == "nt"
    version = realization["python_spec"]["version"].rsplit(".", 1)[0]
    site_name = "runtime/Lib/site-packages" if windows else f"runtime/lib/python{version}/site-packages"
    expected_python = "runtime/python.exe" if windows else "runtime/bin/python3"
    require(inventory["interpreter"] == expected_python, "prepared interpreter does not match native layout")
    rows = {item["path"]: item for item in inventory["files"]}
    require(len(rows) == len(inventory["files"]), "prepared inventory repeats a member")
    names = ("__init__.py", "__main__.py", "context.py", "gate.py", "host.py", "protocol.py")
    adapter_file = f'{site_name}/{target.module.replace(".", "/")}.py'
    worker_digest = hashlib.sha256()
    for member in [expected_python, adapter_file, *(f"{site_name}/dissect3d_adapter_host/{name}" for name in names)]:
        row = rows[member]
        require(row.keys() == {"path", "sha256", "byte_length", "executable"}
                and _digest(row["sha256"]) and type(row["byte_length"]) is int and row["byte_length"] > 0,
                "prepared member identity is incomplete")
        file = confined_path(path.parent, member)
        if member == expected_python:
            require(row["executable"] is True and
                    _file_digest(file, deadline, 128 << 20) == (row["byte_length"], row["sha256"]),
                    "installed interpreter changed")
            continue
        data = _read_bounded(file, 1 << 20, deadline)
        require(len(data) == row["byte_length"] and sha256(data) == row["sha256"],
                "sealed host or adapter bytes differ from the verified inventory")
        if member == adapter_file:
            require(row["sha256"] == target.adapter_sha256, "installed adapter differs from the catalog digest")
        else:
            worker_digest.update(file.name.encode("utf-8") + b"\n" + data + b"\n")
    # The separate engine-owned verification pass checks all other members
    # and their membership. Bind the exact closure used by direct pipes here.
    return (path.parent / expected_python, path.parent / site_name, worker_digest.hexdigest(), sha256(raw))


def _expected_candidate(catalog, digest):
    target = catalog.target
    assets = target.support["assets"]
    closures = [file for asset in assets for file in asset.get("files", [])]
    components = target.runtime["realization"]["components"]
    return {"catalog_revision": catalog.revision, "support_ref": target.support_ref,
            "support_doc_sha256": catalog.document_digests["support", target.support_ref],
            "runtime_ref": target.runtime_ref,
            "runtime_doc_sha256": catalog.document_digests["runtime", target.runtime_ref],
            "variant": target.variant, "task_id": target.task_id, "task_version": target.task_version,
            "adapter": {key: target.support["adapter"][key] for key in ("id", "revision", "sha256", "interface_version")},
            "asset_digests": sorted({asset["sha256"] for asset in (closures or assets)}),
            "runtime_component_digests": sorted({item["sha256"] for item in components}),
            "worker_build_sha256": digest}


def execution_seconds(target):
    if (target.support_ref, target.task_id, target.task_version, target.runtime_ref, target.variant) == (
        "partcrafter.object@1.0", "partcrafter.object", "1.0", "partcrafter.win-cuda@1.0", "cuda-fp16"
    ):
        return PARTCRAFTER_EXECUTION_SECONDS
    return DEFAULT_EXECUTION_SECONDS


def qualification_seconds(target):
    seconds = execution_seconds(target)
    if seconds == DEFAULT_EXECUTION_SECONDS:
        return QUALIFICATION_SECONDS
    # Alpha companion, valid admission control, quiet publication and cancellation.
    return QUALIFICATION_SECONDS + 4 * seconds


def _job_request(root, target, consent):
    from .production_admission import _encode
    available = {role: (media, representation)
                 for role, media, representation in inputs.input_plan(target.input_schema)}
    selected, parameters = checks._request(target, available)
    roles, captured = {}, {}
    for role, (media_type, representation) in selected.items():
        data = inputs.role_bytes(representation)
        identity = (media_type, len(data), sha256(data))
        roles[role] = []
        captured[role] = []
        for index in range(inputs.role_count(target.input_schema, role)):
            path = root / f"input-{len(captured)}-{index}.bin"
            path.write_bytes(data)
            roles[role].append({"path": path.name, "media_type": media_type})
            captured[role].append(identity)
    request = root / "qualification-job.json"
    request.write_bytes(_encode({"cli_request_version": "1.2", "model": target.support_ref,
                                 "task": {"id": target.task_id, "version": target.task_version},
                                 "runtime": target.runtime_ref, "variant": target.variant, "inputs": roles,
                                 "parameters": parameters, "required_features": ["job_execution.we-0.1"],
                                 "evaluation_consent": consent,
                                 "execution": {"timeout_ms": execution_seconds(target) * 1000}}))
    return request, captured, dict(target.default_parameters(), **parameters)


def _check_captured(snapshot, captured, parameters):
    resolved = snapshot["resolved"]
    actual = {role: [(item["media_type"], item["byte_length"], item["sha256"]) for item in members]
              for role, members in resolved["inputs"].items()}
    require(actual == captured and resolved["effective_parameters"] == parameters,
            "engine-captured inputs or effective parameters differ from the deterministic qualification request")


def _prepare_model(cli, support_ref, options):
    return cli.call("models", "prepare", support_ref, *options,
                    "--observe-timeout-ms", str(PREPARE_SECONDS * 1000), cap=PREPARE_SECONDS + 5)


def _activate(cli, engine, helper_path, work, args, catalog, hardware):
    from .production_admission import Admission, AdmissionVectors, PIN_ENV, TERMINAL, collect_download, run_cancellation
    target = catalog.target
    cli.call("config", "set", "connection.data_root", args.data_root)
    cli.call("config", "set", "connection.engine_binary", engine)
    helper = Admission(helper_path, cli.environment, cli.deadline)
    try:
        cli.environment[PIN_ENV] = helper.start()
        cli.call("auth", "setup", "--execution-access")
        authorization = ["--qualification-access"] if args.allow_evaluation else []
        cli.call("auth", "authorize", "--preparation-access", *authorization)
        auth = cli.call("auth", "status")
        info = cli.call("engine", "info")
        require(auth["active"] is True and all(auth[key] == info[key] for key in ("installation_id", "instance_id"))
                and info["attempt_observations"] == {"contract_version": "ao-1.0", "retention_limit": 256}
                and info["job_execution"]["contract_version"] == "we-0.1"
                and info["submission"]["dispatch_enabled"] is True
                and info["adapter_platform"]["contract_version"] == "ap-1.0"
                and target.task_shape in info["adapter_platform"]["supported_task_shapes"],
                "ordinary engine did not negotiate the required qualification surfaces")
        model_id = _discover(cli, catalog)
        options = ["--runtime", target.runtime_ref, "--variant", target.variant]
        if args.allow_evaluation:
            options.append("--allow-evaluation")
        prepared = _prepare_model(cli, target.support_ref, options)
        require(prepared["state"] == "succeeded", "ordinary preparation did not activate the selected model")
        realization = prepared["active_realization_id"]
        interpreter, site, worker, inventory = _prepared_host(args.data_root, model_id, realization, target, cli.deadline)
        selected_target = replace(target, package_dir=site)
        declaration, declaration_facts = checks.inspect_declaration(selected_target)
        require(not declaration, "pinned declarations did not pass the kit declaration checks")
        direct = work / "direct"
        direct.mkdir()
        direct_results, description_controls = checks.qualification_direct_controls(
            interpreter, site, worker, direct, cli.deadline)
        vectors = AdmissionVectors(helper, cli, auth["client_id"], args.allow_evaluation)
        run = checks.Run(selected_target, None, interpreter, deadline=cli.deadline)
        require(not list(vectors.jobs()), "ordinary qualification did not start from an empty creator inventory")
        run.nominal["admission"] = checks._admission_vectors(run, vectors)
        status, control, _, _ = run.submit_valid(vectors, "qualification-valid")
        run.nominal["submit_status"] = status
        require(status == 201, "ordinary admission refused its valid control")
        vectors.wait(control["job_id"])
        admission_result = checks.admission_rejection(run)
        require(admission_result["passed"] and all(job["state"] in TERMINAL for job in vectors.jobs()),
            "admission vectors failed or left active creator jobs")

        request, captured, parameters = _job_request(work, target, args.allow_evaluation)
        quiet = cli.call("jobs", "submit", "--request", request)["job_id"]
        nominal = cli.wait(quiet)
        require(nominal["state"] == "succeeded" and len(nominal["result_ids"]) == 1,
                "quiet attempt did not publish one result")
        _check_captured(nominal, captured, parameters)
        observation = cli.call("jobs", "observation", quiet)
        download_dir = work / "download"
        download_dir.mkdir()
        downloaded = cli.call("results", "download", nominal["result_ids"][0], "--output", download_dir, cap=120)
        manifest, verification = collect_download(download_dir, downloaded, nominal, target, cli.deadline)
        patches = target.support.get("code", {}).get("patches", [])
        require(manifest["provenance"]["intentional_modifications"] == [f'patch:{item["id"]}' for item in patches],
                "result provenance changes the pinned intentional modifications")
        baseline = helper.call("begin_census", interpreter=str(interpreter), module=target.module,
                               **{"class": target.adapter_class})
        require(not any(baseline.values()), "native cancellation baseline was not worker-free")
        job = cli.call("jobs", "submit", "--request", request)["job_id"]
        canceled, canceled_observation, census = run_cancellation(cli, helper, job)
        _check_captured(canceled, captured, parameters)
        require(_prepared_host(args.data_root, model_id, realization, target, cli.deadline)[2:] == (worker, inventory),
                "prepared runtime changed during qualification")
        host_scope = observation["observation"]["host_scope"]
        guard = observation["observation"]["offline_guard"]
        expected_accelerator = target.runtime["realization"]["accelerator_target"]["kind"]
        require(host_scope in hardware and host_scope["accelerator_kind"] == expected_accelerator,
                "observed hardware class is absent from the native target inventory")
        report_details = {
            "protocol_legality_and_wire_fixtures": {"worker_build_sha256": worker, "schemas": wire_schema.PINNED},
            "declaration_validity": {"catalog_revision": catalog.revision, **declaration_facts},
            "offline_network_denied": {
                "direct_controls": [row for row in direct_results if row["outcome"] in checks.OFFLINE_OUTCOMES],
                "evidence_scope": {"kind": "same_attempt", **{
                    key: observation["observation"][key] for key in ("job_id", "attempt_id", "launch_id")}},
                "host_identity": host_scope, "runtime_identity": {
                    "runtime_ref": target.runtime_ref,
                    "runtime_sha256": catalog.document_digests["runtime", target.runtime_ref],
                    "python": target.runtime["realization"]["python_spec"]["version"]},
                "guard_scope": checks.GUARD_SCOPE, "offline_environment": guard["environment"],
                "offline_env_active": all(guard["environment"].values()),
                "intercepted_python_connections": guard["intercepted_python_connections"],
                "validated_download": verification["validated_download"], "result_count": 1,
            },
            "cancellation_and_cleanup": {**census, "direct_cancel": direct_results[-1]},
            "part_set_validation": {"validator": manifest["validation"], "description_controls": description_controls},
            "undeclared_fallback_disabled": {"direct_controls": [row for row in direct_results
                                                                  if row["outcome"] == "undeclared_cpu_fallback"]},
            "provenance_completeness": verification,
        }
        report = tuple(admission_result if check == "admission_rejection" else
                       checks.result(check, True, [], report_details[check]) for check in CHECK_IDS)
        return {
            "report": ConnectedCheckReport(report, KIT_VERSION, False, None),
            "installation_id": auth["installation_id"], "instance_id": auth["instance_id"],
            "nominal_job": nominal, "nominal_observation": observation, "nominal_manifest": manifest,
            "cancel_job": canceled, "cancel_observation": canceled_observation,
            "download_verification": verification, "native_leak_check": census,
            "direct_worker_build_sha256": worker, "expected_candidate": _expected_candidate(catalog, worker),
            "expected_host_scope": host_scope, "expected_declared_cpu_fallbacks": checks._effective_fallbacks(target.runtime),
        }
    finally:
        _teardown(cli, helper)


def _teardown(cli, helper):
    try:
        if helper.pin is not None:
            stopped = cli.call("engine", "stop", cap=20, teardown=True)
            require(stopped["process_exit_confirmed"] is True, "ordinary engine shutdown did not confirm exit")
            helper.deadline = time.monotonic() + 5
            require(helper.call("confirm_exit") == {"exited": True}, "engine teardown was not confirmed")
    finally:
        helper.close()


def _fresh_destinations(args):
    receipt, report = (path.absolute() for path in (args.output_receipt, args.output_report))
    require(receipt.resolve() != report.resolve()
            and not os.path.lexists(receipt) and not os.path.lexists(report),
            "output destinations must be distinct and available")
    require(receipt.parent.is_dir() and report.parent.is_dir(), "qualification output directory is missing")
    for path in (args.data_root, args.config_file, Path(str(args.config_file) + ".state")):
        require(not os.path.lexists(path), "qualification data root and CLI profile must be fresh")
        require(not any(output.resolve().is_relative_to(path.resolve()) for output in (receipt, report)),
                "output destinations must be outside the isolated qualification root and profile")
    return receipt, report


def run_qualification(args, command):
    from .production_admission import OrdinaryCli, _encode

    deadline = time.monotonic() + qualification_seconds(args)
    for schema in wire_schema.PINNED:
        wire_schema.load(schema)
    args.data_root, args.config_file = args.data_root.absolute(), args.config_file.absolute()
    receipt, report = _fresh_destinations(args)
    os_name, arch = _host_names()
    sources = _binary_paths(args.engine_bin.absolute(), args.cli.absolute(), os_name)
    catalog = load_installed_catalog(args.engine_bin, args.catalog_pin, args.support_ref, args.task_id,
                                     args.task_version, args.runtime_ref, args.variant, deadline)
    negative = _read_bounded(args.engine_negative_evidence, 65_536, deadline)
    negative_digest = sha256(negative)
    with TemporaryDirectory(prefix="d3d-qualification-") as folder:
        work = Path(folder).absolute()
        executables, hashes = _stage_deployment(work / "deployment", sources, catalog, deadline)
        validate_negative_evidence(negative, negative_digest, hashes["dissect3d-engine"], os_name, arch)
        helper_path = executables["dissect3d-conformance-admission"]
        cli = OrdinaryCli(executables["dissect3d"], args.config_file, deadline)
        with _seal_deployment(work / "deployment"):
            probe = subprocess.run([str(helper_path), "--hardware"], env=cli.environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, check=True)
            require(len(probe.stdout) <= 65_536, "qualification hardware probe exceeded its output bound")
            hardware = decode(probe.stdout)
            require(hardware["version"] == "1.0" and hardware["classes"],
                    "ordinary qualification requires an eligible native hardware class")
            context = _activate(cli, executables["dissect3d-engine"], helper_path, work, args, catalog, hardware["classes"])
            after = {key: _file_digest(path, deadline, 512 << 20)[1] for key, path in executables.items()}
        original_after = {key: _file_digest(path, deadline, 512 << 20)[1] for key, path in sources.items()}
        require(hashes == after == original_after, "qualification deployment binaries changed")
        keys = hashes.keys() - {"dissect3d-conformance-admission"}
        context.update(binaries_before={key: hashes[key] for key in keys},
                       binaries_after={key: after[key] for key in keys},
                       engine_negative_evidence_bytes=negative, engine_negative_evidence_sha256=negative_digest,
                       observed_at=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"))
        receipt_bytes = _receipt_bytes(context)
        document = checks.build_report({"support_ref": args.support_ref, "task": args.task,
                                       "runtime_ref": args.runtime_ref, "variant": args.variant},
                                      context["report"].checks)
        document.update(command=command, binaries_before=context["binaries_before"],
                        binaries_after=context["binaries_after"], worker_build_sha256=context["direct_worker_build_sha256"],
                        engine_negative_evidence_sha256=negative_digest, receipt_sha256=sha256(receipt_bytes))
        report_bytes = _encode(document) + b"\n"
    _publish_outputs(report, report_bytes, receipt, receipt_bytes)


def main(argv):
    parser = argparse.ArgumentParser(prog="python -m dissect3d_conformance qualify", allow_abbrev=False)
    for name in ("cli", "engine-bin", "data-root", "config-file", "catalog-pin",
                 "engine-negative-evidence", "output-report", "output-receipt"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("support-ref", "task", "runtime-ref", "variant"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--allow-evaluation", action="store_true")
    args = parser.parse_args(argv)
    args.task_id, separator, args.task_version = args.task.rpartition("@")
    if not separator or not args.task_id or not args.task_version:
        parser.error("--task must be TASK_ID@VERSION")
    try:
        run_qualification(args, ["python", "-m", "dissect3d_conformance", "qualify", *argv])
    except (ReceiptError, harness.HarnessError, OSError, ValueError, KeyError, TypeError,
            AttributeError, RecursionError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0
