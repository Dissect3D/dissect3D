"""Regression tests for catalog fallback policy in the conformance kit."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dissect3d_conformance import checks, harness


PACKAGE = Path(__file__).resolve().parents[2] / "adapters/reference/image-part-count"
USED_FALLBACK = "reference.undeclared_op"
FALLBACKS = ["reference.unused_op", USED_FALLBACK, "reference.unused_op"]


class FallbackPolicyTests(unittest.TestCase):
    def setUp(self):
        self.target = checks.load_target(
            PACKAGE, "ref.image-part-count@1.0", "ref.image-to-parts-count", "1.0",
            "test.python-cpu@1.0", "cpu-ref",
        )

    def test_direct_guard_uses_the_exact_nested_policy(self):
        self.target.runtime.pop("declared_cpu_fallbacks")
        self.target.runtime["realization"] = {"declared_cpu_fallbacks": FALLBACKS}
        run = checks.Run(self.target, None, sys.executable, "undeclared_cpu_fallback")
        resolutions = []
        send = harness.DirectHost.send

        def capture_resolution(host, frame):
            if frame["kind"] == "configure":
                data = Path(frame["payload"]["resolution_handle"]).read_bytes()
                resolutions.append(json.loads(data)["declared_cpu_fallbacks"])
            send(host, frame)

        with patch.object(harness.DirectHost, "send", capture_resolution):
            problems, _, received = checks._guarded_direct(run)
        self.assertEqual(resolutions, [FALLBACKS])
        self.assertEqual(problems, [])
        self.assertIn("candidate", [frame["kind"] for frame in received])

    def test_direct_guard_denies_an_operation_outside_the_nested_list(self):
        self.target.runtime["realization"] = {"declared_cpu_fallbacks": ["reference.other_op"]}
        run = checks.Run(self.target, None, sys.executable, "undeclared_cpu_fallback")
        problems, _, received = checks._guarded_direct(run)
        failures = [frame["payload"]["code"] for frame in received
                    if frame["kind"] == "execution_failed"]
        self.assertEqual(failures, ["undeclared_cpu_fallback"])
        self.assertTrue(problems)

    def test_both_checks_compare_the_full_effective_list_in_manifest_order(self):
        run = checks.Run(self.target, None, sys.executable)
        run.direct = ([], [], [])
        support_entry = next(entry for entry, _ in self.target.documents
                             if entry["kind"] == "support")
        selection = {
            "support_ref": self.target.support_ref, "runtime_ref": self.target.runtime_ref,
            "variant": self.target.variant,
            "task": {"id": self.target.task_id, "version": self.target.task_version},
            "adapter": {"sha256": self.target.adapter_sha256},
            "support_sha256": support_entry["sha256"],
        }
        provenance = {
            "resolved": {"selection": selection,
                         "effective_parameters": self.target.default_parameters()},
            "preprocessing_path": "direct", "intentional_modifications": [],
            "conformance_kit_version": "1.0",
        }
        run.nominal.update(submit_status=201, snapshot={"state": "succeeded"},
                           manifest_status=200, verified_artifacts=1, uploaded={}, parameters={},
                           manifest={"files": [{}], "provenance": provenance})
        # Isolate the provenance comparisons from the wire fixture and direct process.
        nested = {"realization": {"declared_cpu_fallbacks": FALLBACKS}}
        cases = (
            ("nested only", nested, FALLBACKS),
            ("empty top", dict(nested, declared_cpu_fallbacks=[]), FALLBACKS),
            ("equal lists", dict(nested, declared_cpu_fallbacks=FALLBACKS), FALLBACKS),
            ("empty nested", {"declared_cpu_fallbacks": FALLBACKS,
                              "realization": {"declared_cpu_fallbacks": []}}, FALLBACKS),
            ("legacy", {"declared_cpu_fallbacks": [USED_FALLBACK]}, [USED_FALLBACK]),
            ("both omitted", {}, []),
        )
        with patch.object(checks.wire_schema, "validate_named", return_value=[]):
            for label, fields, expected in cases:
                self.target.runtime = fields
                for check in (checks.undeclared_fallback_disabled, checks.provenance_completeness):
                    with self.subTest(case=label, check=check.__name__):
                        provenance["declared_cpu_fallbacks"] = expected
                        result = check(run)
                        self.assertTrue(result["passed"], result["details"])
                        for wrong in (expected + ["other"], expected[1:] + expected[:1],
                                      list(dict.fromkeys(expected))):
                            if wrong != expected:
                                provenance["declared_cpu_fallbacks"] = wrong
                                self.assertFalse(check(run)["passed"])

    def test_preflight_rejects_bad_sources_even_if_the_other_list_is_valid(self):
        malformed = (None, {}, "op", [True], [""], ["op"] * 65, ["\ud800"])
        cases = [
            {"declared_cpu_fallbacks": bad, "realization": {"declared_cpu_fallbacks": ["op"]}}
            for bad in (*malformed, ["\u00e9" * 2049])
        ] + [
            {"declared_cpu_fallbacks": ["op"], "realization": {"declared_cpu_fallbacks": bad}}
            for bad in (*malformed, ["\u00e9" * 129], ["op\u0085"])
        ] + [
            {"realization": None},
            {"realization": []},
            {"declared_cpu_fallbacks": ["first", "second"],
             "realization": {"declared_cpu_fallbacks": ["second", "first"]}},
            {"declared_cpu_fallbacks": ["op"], "realization": {"declared_cpu_fallbacks": ["op", "op"]}},
        ]
        for index, runtime in enumerate(cases):
            with self.subTest(case=index):
                self.target.runtime = runtime
                problems, _ = checks.inspect_declaration(self.target)
                self.assertTrue(problems)

    def test_preflight_preserves_source_specific_bounds(self):
        legacy = ["\u00e9" * 2047 + "\r\n"] + ["another"] * 63
        nested = ["\u00e9" * 128] + ["another"] * 63
        for fields in ({"declared_cpu_fallbacks": legacy},
                       {"realization": {"declared_cpu_fallbacks": nested}}):
            with self.subTest(source=next(iter(fields))):
                self.target.runtime.update(fields)
                problems, _ = checks.inspect_declaration(self.target)
                self.assertEqual(problems, [])
                for field in fields:
                    self.target.runtime.pop(field)
