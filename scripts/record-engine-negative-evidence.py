"""Freeze source and test fixtures, then record engine failure-handling evidence."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time

FIXTURE_ROOT = Path("verifier-fixtures/features")
ADAPTER = Path("adapter-platform")
PREPARATION = Path("managed-preparation-mvp")
ENGINE_TESTS = Path("crates/engine")
CHECKS = {
    "offline_failure_settlement_and_zero_publication": "pass",
    "offline_dependency_readiness_invalidation": "pass",
    "undeclared_fallback_settlement_and_zero_publication": "pass",
    "part_set_invalid_candidate_rejection": "pass",
}
ADAPTER_CASES = (
    "test_s04_part_set_and_segmentation_defect_rejection",
    "test_s07_attempt_cannot_pass_offline_conformance",
    "test_s07_missing_local_dependency_fails_without_network_recovery",
    "test_s07_undeclared_cpu_fallback_is_rejected",
)
OUTCOME_CASES = (
    "test_s07_fresh_linked_retry_refuses_both_offline_outcomes",
    "test_s07_release_interception_after_candidate_has_no_public_result",
)
STORE_CASES = (
    "offline_failures_fail_without_retry_or_publication",
    "an_undeclared_cpu_fallback_fails_without_retry",
    "offline_dependency_missing_finalization_and_readiness_invalidation_are_atomic",
)
CONNECTED_CASES = (
    "s09a_production_prepared_job_downloads_verified_bytes",
    "s09b_assigned_offline_dependency_invalidates_and_refuses_retry",
)
FIXTURE_SUITES = (
    ADAPTER / "tests/test_adapter_platform.py",
    ADAPTER / "tests/test_worker_outcome_boundary.py",
    PREPARATION / "tests/test_managed_preparation_mvp.py",
)
RUST_SUITES = (
    ENGINE_TESTS / "src/store/finalize_tests.rs",
    ENGINE_TESTS / "src/execution/production_source_tests.rs",
    ENGINE_TESTS / "src/publication/part_set_tests.rs",
    ENGINE_TESTS / "tests/qualification_engine_negative.rs",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_hash(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def json_bytes(document):
    return (json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_new(path, document):
    with path.open("xb") as output:
        output.write(json_bytes(document))
        output.flush()
        os.fsync(output.fileno())


def host_scope():
    os_name = {"win32": "windows", "darwin": "macos", "linux": "linux"}.get(sys.platform)
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
        platform.machine().lower())
    require(os_name is not None and arch is not None, "unsupported verifier host")
    return os_name, arch


def require_independent_host():
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    flag = wintypes.BOOL()
    require(kernel.IsProcessInJob(kernel.GetCurrentProcess(), None, ctypes.byref(flag)) and not flag.value,
            "Windows verifier must run in an independent process outside a Job Object")


def tree_hash(files):
    digest = hashlib.sha256(b"dissect3d-source-v1\n")
    for name, sha in sorted(files.items()):
        digest.update(name.encode("utf-8") + b"\0" + sha.encode("ascii") + b"\n")
    return digest.hexdigest()


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, timeout=30)


def freeze(root, destination, fixtures):
    revision = git(root, "rev-parse", "HEAD").strip().decode("ascii")
    require(re.fullmatch("[0-9a-f]{40}", revision), "unexpected source revision format")
    names = sorted(set(git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
                       .decode("utf-8").split("\0")) - {""})
    for suite in FIXTURE_SUITES:
        require((fixtures / suite).is_file(), f"missing verifier suite: {suite}")
    destination.mkdir()
    source = destination / "source"
    source.mkdir()

    def copy(path, input_root, output_path):
        original = input_root / path
        require(original.is_file() and not original.is_symlink()
                and original.resolve().is_relative_to(input_root), f"unusable source member {path}")
        candidate = source / output_path
        candidate.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, candidate)
        sha = file_hash(candidate)
        require(file_hash(original) == sha, f"source changed while freezing {path}")
        return sha

    files = {name: copy(Path(name), root, Path(name)) for name in names if (root / name).is_file()}
    paths = set()
    for feature in (ADAPTER, PREPARATION):
        paths.update(path.relative_to(fixtures) for path in (fixtures / feature / "tests").rglob("*")
                     if path.is_file() and "__pycache__" not in path.parts)
    paths.update(ADAPTER / name for name in ("part-set-description.schema.json", "part-set-manifest.schema.json"))
    fixture_files = {}
    for path in sorted(paths):
        output_path = FIXTURE_ROOT / path
        require(output_path.as_posix() not in files, f"verifier fixture overlaps source: {output_path}")
        fixture_files[output_path.as_posix()] = copy(path, fixtures, output_path)
    missing = [name for name in names if name not in files]
    ledger = {"source_revision": revision, "source_tree_sha256": tree_hash(files), "source_files": files,
              "verifier_fixture_files": fixture_files, "absent_index_paths": missing,
              "index_diff_sha256": hashlib.sha256(git(root, "diff", "--cached", "--binary", "HEAD", "--")).hexdigest()}
    write_new(destination / "source-ledger.json", ledger)
    print(f"Frozen source {ledger['source_tree_sha256']} ({len(files)} files)", flush=True)


def verify_source(source, ledger):
    require(tree_hash(ledger["source_files"]) == ledger["source_tree_sha256"], "invalid source manifest digest")
    all_files = ledger["source_files"] | ledger["verifier_fixture_files"]
    actual = {path.relative_to(source).as_posix() for path in source.rglob("*") if path.is_file()}
    require(actual == all_files.keys(), "frozen source member inventory changed")
    for name, expected in all_files.items():
        path = source / name
        require(path.resolve().is_relative_to(source) and path.is_file() and not path.is_symlink()
                and file_hash(path) == expected, f"frozen source changed: {name}")
    for name in ledger["absent_index_paths"]:
        require(not (source / name).exists(), f"removed source member reappeared: {name}")


def verifier_suites(ledger):
    # Older frozen candidates retain the original fixture paths in their ledgers.
    fixture_files = ledger["verifier_fixture_files"]
    anchor = FIXTURE_SUITES[0].parts
    roots = [Path(*Path(name).parts[:-len(anchor)]) for name in fixture_files
             if Path(name).parts[-len(anchor):] == anchor]
    require(len(roots) == 1, "expected one frozen verifier fixture root")
    suites = tuple(roots[0] / suite for suite in FIXTURE_SUITES)
    require(all(suite.as_posix() in fixture_files for suite in suites), "missing frozen verifier suite")
    return suites


def executable(directory, name):
    return directory / (name + (".exe" if os.name == "nt" else ""))


class Verifier:
    def __init__(self, source, output, args):
        self.source, self.output, self.args = source, output, args
        self.runs = []

    def run(self, name, args, env, cwd=None, timeout=1_800):
        command = list(map(str, args))
        log = self.output / f"{name}.log"
        print(f"Running {name}", flush=True)
        began = time.monotonic()
        with log.open("xb") as transcript:
            process = subprocess.run(command, env=env, cwd=cwd or self.source, stdout=transcript,
                                     stderr=subprocess.STDOUT, timeout=timeout, check=False)
        require(process.returncode == 0, f"{name} returned {process.returncode}; see {log.name}")
        self.runs.append({"name": name, "command": command, "duration_seconds": round(time.monotonic() - began, 2),
                          "log_sha256": file_hash(log), "exit_code": process.returncode})
        return log.read_text(encoding="utf-8", errors="strict")

    def cargo(self, name, env, *arguments):
        return self.run(name, ("cargo", *arguments, "--locked"), env)

    def test_binary(self, suite, env, *, test_support=False):
        if suite == "lib":
            select = ("--lib",)
        else:
            select = ("--test", suite)
        features = ("--features", "test-support") if test_support else ()
        label = f"build-{suite}-test-support" if test_support else f"build-{suite}"
        output = self.cargo(label, env, "test", "-p", "dissect3d-engine", *select, *features,
                            "--no-run", "--message-format", "json-render-diagnostics")
        messages = (json.loads(line) for line in output.splitlines() if line.startswith("{"))
        paths = {Path(item["executable"]) for item in messages if item.get("profile", {}).get("test")
                 and item.get("executable") and item["target"]["name"] == (
                     "dissect3d_engine" if suite == "lib" else suite)}
        require(len(paths) == 1, f"did not identify exactly one verifier binary for {suite}")
        return paths.pop()

    def python_suite(self, name, path, cases, env):
        selections = [part for case in cases for part in ("-k", case)]
        output = self.run(name, (self.args.python, "-B", "-m", "unittest", "-v", path, *selections), env)
        executed = set(re.findall(r"^(test_\w+) \([^\r\n]+\)(?:\n[^\r\n]+)? \.\.\. ok$", output, re.M))
        require(executed == set(cases) and re.search(rf"^Ran {len(cases)} tests? in ", output, re.M)
                and re.search(r"^OK$", output, re.M), f"{name} ran an incomplete or skipped selection")

    def rust_case(self, binary, case, env, configured=False):
        output = self.run(case, (binary, case, "--test-threads=1", *(("--ignored",) if configured else ())),
                          env, cwd=self.source / ENGINE_TESTS)
        require(re.search(rf"^test (?:[\w]+::)*{case} \.\.\. ok$", output, re.M)
                and "1 passed; 0 failed; 0 ignored" in output, f"{case} did not execute and pass exactly once")


def record(args):
    require_independent_host()
    folder = args.candidate.resolve(strict=True)
    source = (folder / "source").resolve(strict=True)
    ledger = json.loads((folder / "source-ledger.json").read_bytes())
    verify_source(source, ledger)
    adapter_suite, outcome_suite, preparation_suite = verifier_suites(ledger)
    args.python = args.python.resolve(strict=True)
    ordinary_target = args.ordinary_target.resolve()
    verifier_target = args.verifier_target.resolve()
    require(ordinary_target != verifier_target and not ordinary_target.is_relative_to(verifier_target)
            and not verifier_target.is_relative_to(ordinary_target), "ordinary and verifier targets must be separate")
    output = args.output.resolve()
    require(not output.exists(), "engine-negative evidence destination must be fresh")
    logs = args.logs.resolve()
    logs.mkdir()
    verifier = Verifier(source, logs, args)
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("DISSECT3D_")}
    env.update(CARGO_INCREMENTAL="0", PYTHONPATH=os.pathsep.join(map(str, (source, source / adapter_suite.parent))))
    ordinary_env = dict(env, CARGO_TARGET_DIR=str(ordinary_target))
    fixture_env = dict(env, CARGO_TARGET_DIR=str(verifier_target))
    verifier.cargo("ordinary-build", ordinary_env, "build", "-p", "dissect3d-engine", "-p", "dissect3d-cli",
                   "-p", "dissect3d-platform", "--bins")
    verifier.cargo("ordinary-kit-bridge-build", ordinary_env, "build", "-p", "dissect3d-cli",
                   "--example", "qualification_admission")
    verifier.cargo("verifier-tools-build", fixture_env, "build", "-p", "dissect3d-engine",
                   "--features", "test-support", "--example", "execution_test_host",
                   "--example", "execution_fixture_tool", "--example", "execution_fixture_worker")
    verifier.cargo("verifier-cli-build", fixture_env, "build", "-p", "dissect3d-cli", "-p", "dissect3d-platform", "--bins")
    lib_test = verifier.test_binary("lib", fixture_env)
    store_test = verifier.test_binary("lib", fixture_env, test_support=True)
    settlement = verifier.test_binary("qualification_engine_negative", fixture_env)
    ordinary_debug, fixture_debug = ordinary_target / "debug", verifier_target / "debug"
    ordinary = {name: executable(ordinary_debug, name) for name in ("dissect3d", "dissect3d-engine")}
    ordinary["dissect3d-conformance-admission"] = executable(ordinary_debug / "examples", "qualification_admission")
    fixture = {name: executable(fixture_debug / "examples", name)
               for name in ("execution_test_host", "execution_fixture_tool", "execution_fixture_worker")}
    fixture.update(cli=executable(fixture_debug, "dissect3d"), lib_test=lib_test,
                   store_test=store_test, settlement=settlement)
    if os.name != "nt":
        ordinary["dissect3d-worker-guardian"] = executable(ordinary_debug, "dissect3d-worker-guardian")
        fixture["guardian"] = executable(fixture_debug, "dissect3d-worker-guardian")
        # The controlled production provider runs inside the lib test binary
        # and resolves its guardian adjacent to that executable.
        provider_guardian = lib_test.with_name("dissect3d-worker-guardian")
        shutil.copy2(fixture["guardian"], provider_guardian)
        fixture["provider_guardian"] = provider_guardian
    identities = {scope: {name: {"path": str(path), "sha256": file_hash(path)} for name, path in binaries.items()}
                  for scope, binaries in (("ordinary", ordinary), ("verifier", fixture))}
    fixture_env.update(DISSECT3D_D03_VERIFIER_TARGET=str(verifier_target), DISSECT3D_D03_PYTHON=str(args.python),
                       DISSECT3D_S09_PYTHON_ARCHIVE=str(args.s09_archive.resolve(strict=True)),
                       DISSECT3D_S09_PYTHON_VERSION=args.s09_version,
                       DISSECT3D_TEST_PREPARATION_WITNESS=str(lib_test),
                       DISSECT3D_TEST_CLI=str(fixture["cli"]))
    if os.name != "nt":
        fixture_env["DISSECT3D_TEST_GUARDIAN"] = str(fixture["guardian"])
    verifier.python_suite("adapter-platform", adapter_suite, ADAPTER_CASES, fixture_env)
    verifier.python_suite("worker-outcome", outcome_suite, OUTCOME_CASES, fixture_env)
    verifier.python_suite("managed-offline-launch", preparation_suite, ("test_s09_production_offline_launch_boundary",), fixture_env)
    for case in STORE_CASES:
        verifier.rust_case(store_test, case, fixture_env)
    for case in CONNECTED_CASES:
        verifier.rust_case(lib_test, case, fixture_env, configured=True)
    verifier.rust_case(settlement, "fallback_fails_without_retry_or_publication", fixture_env, configured=True)
    verify_source(source, ledger)
    for scope in identities.values():
        for record in scope.values():
            require(file_hash(Path(record["path"])) == record["sha256"], "verifier or candidate binary drift")
    os_name, arch = host_scope()
    host = f"{platform.node()} {platform.platform()} ({arch})"
    command = shlex.join(sys.orig_argv)
    suite_hashes = {path.as_posix(): file_hash(source / path)
                    for path in (adapter_suite, outcome_suite, preparation_suite, *RUST_SUITES)}
    sys.path.insert(0, str(source))
    from dissect3d_conformance import KIT_VERSION
    from dissect3d_conformance.qualify import validate_negative_evidence
    evidence = {
        "engine_negative_evidence_version": "1.0", "source_revision": ledger["source_revision"],
        "source_tree_sha256": ledger["source_tree_sha256"], "engine_binary_sha256": identities["ordinary"]["dissect3d-engine"]["sha256"],
        "conformance_kit_version": KIT_VERSION, "host_os": os_name, "host_arch": arch,
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "checks": CHECKS, "provenance": {"command": command, "verifier_host": host, "test_suite_digests": suite_hashes},
    }
    raw = json_bytes(evidence)
    digest = hashlib.sha256(raw).hexdigest()
    validate_negative_evidence(raw, digest, evidence["engine_binary_sha256"], os_name, arch)
    write_new(logs / "build-ledger.json", {
        "source_revision": ledger["source_revision"], "source_tree_sha256": ledger["source_tree_sha256"],
        "source_ledger_sha256": file_hash(folder / "source-ledger.json"), "host": host,
        "s09_archive_sha256": file_hash(args.s09_archive), "s09_python_version": args.s09_version,
        "binaries": identities, "runs": verifier.runs, "engine_negative_evidence_sha256": digest,
    })
    write_new(output, evidence)
    print(f"Engine negative evidence SHA-256 {digest}", flush=True)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="mode", required=True)
    freeze_parser = commands.add_parser("freeze")
    freeze_parser.add_argument("--repo", type=Path, required=True)
    freeze_parser.add_argument("--candidate", type=Path, required=True)
    freeze_parser.add_argument("--verifier-fixtures", type=Path, required=True,
                               help="directory containing the adapter-platform and managed-preparation-mvp fixture suites")
    record_parser = commands.add_parser("record")
    for name in ("candidate", "ordinary-target", "verifier-target", "python", "s09-archive", "logs", "output"):
        record_parser.add_argument(f"--{name}", type=Path, required=True)
    record_parser.add_argument("--s09-version", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "freeze":
            freeze(args.repo.resolve(strict=True), args.candidate.resolve(), args.verifier_fixtures.resolve(strict=True))
        else:
            record(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
