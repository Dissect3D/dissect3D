"""Check how the conformance CLI describes fixture evidence."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dissect3d_conformance import CHECK_IDS, checks, harness
from dissect3d_conformance.__main__ import main


class CliScopeTests(unittest.TestCase):
    def assert_fixture_scope(self, output):
        output = " ".join(output.lower().split())
        self.assertIn("dissect3d", output)
        self.assertIn("fixture checks", output)
        self.assertIn("execution_test_host", output)
        self.assertIn(
            "production qualification requires testing the production binaries with the exact execution profile",
            output,
        )

    def test_help_describes_fixture_scope(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
            main(["--help"])
        self.assertEqual(exit_status.exception.code, 0)
        self.assert_fixture_scope(output.getvalue())

    def test_completed_run_describes_fixture_scope_and_preserves_verdict(self):
        target = {"support_ref": "ref.x@1.0", "task": "ref.t@1.0",
                  "runtime_ref": "test.python-cpu@1.0", "variant": "cpu-ref"}
        cases = (
            (CHECK_IDS, True, 0, "overall: PASS"),
            (("declaration_validity",), True, 0, "selected checks: PASS"),
            (("declaration_validity",), False, 1, "selected checks: FAIL"),
        )
        for selected, passed, expected_exit, expected_summary in cases:
            with self.subTest(summary=expected_summary), tempfile.TemporaryDirectory() as root:
                report_path = Path(root) / "report.json"
                args = ["--engine-host", "fixture-host", "--python-bin", "python",
                        "--package-dir", "fixture-package", "--output-report", str(report_path)]
                for key, value in target.items():
                    args.extend(["--" + key.replace("_", "-"), value])
                if selected != CHECK_IDS:
                    args.extend(["--only-check", selected[0]])
                rows = [checks.result(check, passed, ["fixture detail"]) for check in selected]
                output = io.StringIO()
                with (
                    patch.object(harness, "Binaries"),
                    patch.object(checks, "load_target", return_value=SimpleNamespace(summary=lambda: target)),
                    patch.object(checks, "inspect_declaration", return_value=([], {})),
                    patch.object(checks, "run_checks", return_value=rows) as run_checks,
                    redirect_stdout(output),
                ):
                    self.assertEqual(main(args), expected_exit)
                self.assertEqual(run_checks.call_args.args[1], list(selected))
                expected_report = checks.build_report(target, rows)
                self.assertEqual(report_path.read_bytes(), (json.dumps(expected_report, indent=2) + "\n").encode())
                self.assertEqual(output.getvalue().splitlines()[-1], expected_summary)
                self.assert_fixture_scope(output.getvalue())

    def test_evidence_evaluator_prints_only_its_existing_json(self):
        output = io.StringIO()
        with redirect_stdout(output):
            status = main(["evaluate-evidence", "--recorded-kit-version", "1.2",
                           "--active-kit-version", "1.3"])
        self.assertEqual(status, 0)
        self.assertEqual(output.getvalue(), json.dumps({
            "recorded_kit_version": "1.2",
            "active_kit_version": "1.3",
            "conformance_validity_effect": "revalidation_required",
        }) + "\n")
