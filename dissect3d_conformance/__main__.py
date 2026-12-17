"""Command line for the conformance kit.

Run::

    python -m dissect3d_conformance --engine-host PATH --python-bin PATH
        --package-dir DIR --support-ref REF --task ID@VERSION --runtime-ref REF
        --variant VARIANT --output-report JSON [--only-check ID]...
        [--inject-adapter-fault NAME]

Evidence validity::

    python -m dissect3d_conformance evaluate-evidence
        --recorded-kit-version MAJOR.MINOR --active-kit-version MAJOR.MINOR

Exit status: 0 all selected checks passed, 1 a check failed, 2 usage error,
3 a required package or engine build was rejected.
"""

import argparse
import json
import os
import re
import sys
from tempfile import NamedTemporaryFile
import time
from pathlib import Path

from . import CHECK_IDS, KIT_VERSION, checks, evidence, harness

FAULT = re.compile(r"[a-z0-9_]{1,64}")
SELECTOR = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
FIXTURE_SCOPE = (
    "Dissect3D fixture checks use execution_test_host for engine-backed tests. "
    "Production qualification requires testing the production binaries "
    "with the exact execution profile."
)


def _fault(value):
    if not FAULT.fullmatch(value):
        raise argparse.ArgumentTypeError("fault names match [a-z0-9_]{1,64}")
    return value


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="python -m dissect3d_conformance",
                                     description=f"Dissect3D model conformance kit {KIT_VERSION}. "
                                                 f"{FIXTURE_SCOPE}")
    for name in ("--engine-host", "--python-bin", "--package-dir", "--output-report"):
        parser.add_argument(name, required=True, type=Path)
    for name in ("--support-ref", "--task", "--runtime-ref", "--variant"):
        parser.add_argument(name, required=True)
    parser.add_argument("--only-check", action="append", choices=CHECK_IDS)
    parser.add_argument("--inject-adapter-fault", type=_fault)
    args = parser.parse_args(argv)
    task_id, separator, task_version = args.task.rpartition("@")
    if not separator or not task_id or not task_version:
        parser.error("--task must be TASK_ID@VERSION")
    args.task_id, args.task_version = task_id, task_version
    return args


def _evaluate(argv):
    parser = argparse.ArgumentParser(prog="python -m dissect3d_conformance evaluate-evidence")
    parser.add_argument("--recorded-kit-version", required=True)
    parser.add_argument("--active-kit-version", required=True)
    args = parser.parse_args(argv)
    try:
        payload = evidence.evidence_effect(args.recorded_kit_version, args.active_kit_version)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(payload))
    return 0


def _report(output, report):
    partial = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                dir=output.parent, prefix=".conformance-", delete=False) as stream:
            partial = Path(stream.name)
            json.dump(report, stream, indent=2)
            stream.write("\n")
        os.replace(partial, output)
    finally:
        if partial is not None:
            partial.unlink(missing_ok=True)


def _rejected_package(output, summary, selected):
    declared = "declaration_validity"
    rows = [checks.result(check, False, [
        "package declaration is invalid or unavailable" if check == declared
        else "blocked by the rejected package declaration"
    ]) for check in CHECK_IDS]
    _report(output, checks.build_report(summary, rows, selected))
    print("error: package declaration rejected", file=sys.stderr)
    return 3


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["evaluate-evidence"]:
        return _evaluate(argv[1:])
    if argv[:1] == ["qualify"]:
        from . import qualify
        return qualify.main(argv[1:])
    args = parse_arguments(argv)
    deadline = time.monotonic() + harness.INVOCATION_SECONDS
    selected = list(dict.fromkeys(args.only_check or CHECK_IDS))
    summary = {name: value if SELECTOR.fullmatch(value) else "[REDACTED]"
               for name in ("support_ref", "task", "runtime_ref", "variant")
               for value in (getattr(args, name),)}
    if "[REDACTED]" in summary.values():
        return _rejected_package(args.output_report, summary, selected)
    try:
        target = checks.load_target(args.package_dir, args.support_ref, args.task_id,
                                    args.task_version, args.runtime_ref, args.variant, deadline=deadline)
        problems, _ = checks.inspect_declaration(target)
    except (OSError, AttributeError, KeyError, TypeError, ValueError, RecursionError, StopIteration):
        return _rejected_package(args.output_report, summary, selected)
    if problems:
        return _rejected_package(args.output_report, summary, selected)
    try:
        binaries = harness.Binaries(Path(os.path.abspath(args.engine_host)))
        binaries.check()
    except harness.HarnessError as error:
        print(f"error: {error}", file=sys.stderr)
        return 3
    run = checks.Run(target, binaries, os.path.abspath(args.python_bin),
                     args.inject_adapter_fault, deadline=deadline)
    report = checks.build_report(target.summary(), checks.run_checks(run, selected))
    _report(args.output_report, report)
    for item in report["checks"]:
        if item["status"] != "not_selected":
            print(f"{item['status'].upper():6} {item['id']}: {'; '.join(item['details'])[:300]}")
    selected_passed = all(row["passed"] for row in report["checks"] if row["id"] in selected)
    scope = "overall" if len(selected) == len(CHECK_IDS) else "selected checks"
    print(FIXTURE_SCOPE)
    print(f"{scope}: {'PASS' if selected_passed else 'FAIL'}")
    return 0 if selected_passed else 1


if __name__ == "__main__":
    sys.exit(main())
