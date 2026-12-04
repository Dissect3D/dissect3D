"""Unit tests for the Dissect3D model conformance kit (FEAT-15 T-09).

These run without an engine build. The outside-in runs over the real engine are
the FEAT-15 acceptance scenarios S-06..S-08.
"""

import hashlib
import json
from contextlib import nullcontext
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dissect3d_conformance import CHECK_IDS, KIT_VERSION, REPORT_VERSION
from dissect3d_conformance import checks, evidence, inputs, wire_schema
from dissect3d_conformance.__main__ import main, parse_arguments

REPO = Path(__file__).resolve().parents[2]
REFERENCE = REPO / "adapters" / "reference"


class EvidenceTests(unittest.TestCase):
    def test_validity_effect_follows_the_kit_version_rule(self):
        cases = {
            ("1.0", "1.0"): "valid",
            ("1.0", "1.1"): "revalidation_required",
            ("1.3", "1.0"): "revalidation_required",
            ("1.0", "2.0"): "invalidated",
            ("2.1", "1.9"): "invalidated",
        }
        for (recorded, active), effect in cases.items():
            with self.subTest(recorded=recorded, active=active):
                self.assertEqual(evidence.evaluate_evidence(recorded, active), effect)
                self.assertEqual(
                    evidence.evidence_effect(recorded, active),
                    {"recorded_kit_version": recorded, "active_kit_version": active,
                     "conformance_validity_effect": effect},
                )

    def test_malformed_versions_are_rejected(self):
        for bad in ("", "1", "1.0.0", "01.0", "1.01", "v1.0", " 1.0", "1.0 ", "1.x",
                    "1234567890.0", None, 1.0):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    evidence.evaluate_evidence(bad, "1.0")
                with self.assertRaises(ValueError):
                    evidence.evaluate_evidence("1.0", bad)

    def test_evaluate_evidence_command_prints_one_json_object(self):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "dissect3d_conformance", "evaluate-evidence",
             "--recorded-kit-version", "1.0", "--active-kit-version", "2.0"],
            cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "recorded_kit_version": "1.0", "active_kit_version": "2.0",
            "conformance_validity_effect": "invalidated"})
        bad = subprocess.run(
            [sys.executable, "-B", "-m", "dissect3d_conformance", "evaluate-evidence",
             "--recorded-kit-version", "1", "--active-kit-version", "2.0"],
            cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, "")


class ReportTests(unittest.TestCase):
    TARGET = {"support_ref": "ref.x@1.0", "task": "ref.t@1.0",
              "runtime_ref": "test.python-cpu@1.0", "variant": "cpu-ref"}

    def test_report_names_all_eight_checks_in_order(self):
        self.assertEqual(CHECK_IDS, (
            "protocol_legality_and_wire_fixtures", "declaration_validity",
            "admission_rejection", "offline_network_denied", "cancellation_and_cleanup",
            "part_set_validation", "undeclared_fallback_disabled", "provenance_completeness"))
        results = [checks.result(check, True, []) for check in CHECK_IDS]
        report = checks.build_report(self.TARGET, results)
        self.assertEqual(report["conformance_report_version"], REPORT_VERSION)
        self.assertEqual(report["conformance_kit_version"], KIT_VERSION)
        self.assertEqual((KIT_VERSION, REPORT_VERSION), ("1.0", "1.0"))
        for key, value in self.TARGET.items():
            self.assertEqual(report[key], value)
        self.assertEqual([c["id"] for c in report["checks"]], list(CHECK_IDS))
        self.assertTrue(report["overall_passed"])

    def test_overall_passed_is_the_conjunction_and_skips_are_explicit(self):
        results = [checks.result(check, check != "admission_rejection", ["detail"])
                   for check in CHECK_IDS]
        report = checks.build_report(self.TARGET, results)
        self.assertFalse(report["overall_passed"])
        self.assertEqual(report["overall_passed"], all(c["passed"] for c in report["checks"]))
        # A partial selection lists unselected checks as not run, never as passed.
        partial = checks.build_report(self.TARGET, [checks.result("declaration_validity", True, [])])
        self.assertEqual([c["id"] for c in partial["checks"]], list(CHECK_IDS))
        skipped = [c for c in partial["checks"] if c["id"] != "declaration_validity"]
        self.assertTrue(all(c["status"] == "not_selected" and c["passed"] is False
                            for c in skipped))
        self.assertEqual(partial["selected_checks"], ["declaration_validity"])
        self.assertFalse(partial["overall_passed"])
        self.assertEqual(partial["overall_passed"], all(c["passed"] for c in partial["checks"]))
        with self.assertRaises(ValueError):
            checks.build_report(self.TARGET, [])
        with self.assertRaises(ValueError):
            checks.build_report(self.TARGET, [checks.result("unknown_check", True, [])])

    def test_subset_cli_passes_selected_checks_but_not_full_conformance(self):
        selected = "declaration_validity"
        with tempfile.TemporaryDirectory() as temp, \
                patch("dissect3d_conformance.harness.Binaries"), \
                patch("dissect3d_conformance.checks.Run"), \
                patch("dissect3d_conformance.checks.load_target",
                      return_value=SimpleNamespace(summary=lambda: self.TARGET)), \
                patch("dissect3d_conformance.checks.run_checks",
                      return_value=[checks.result(selected, True, [])]):
            output = Path(temp) / "report.json"
            args = ArgumentTests.BASE[:]
            args[args.index("--output-report") + 1] = str(output)
            self.assertEqual(main(args + ["--only-check", selected]), 0)
            report = json.loads(output.read_bytes())
            self.assertFalse(report["overall_passed"])
            self.assertEqual(report["selected_checks"], [selected])


class ArgumentTests(unittest.TestCase):
    BASE = ["--engine-host", "/x/execution_test_host", "--python-bin", "/x/python",
            "--package-dir", "/x/pkg", "--support-ref", "ref.x@1.0", "--task", "ref.t@1.0",
            "--runtime-ref", "test.python-cpu@1.0", "--variant", "cpu-ref",
            "--output-report", "/x/report.json"]

    def test_run_arguments_select_checks_and_one_fault(self):
        args = parse_arguments(self.BASE + ["--only-check", "admission_rejection",
                                            "--only-check", "declaration_validity",
                                            "--inject-adapter-fault", "cancel_wait"])
        self.assertEqual(args.only_check, ["admission_rejection", "declaration_validity"])
        self.assertEqual(args.inject_adapter_fault, "cancel_wait")
        self.assertEqual((args.task_id, args.task_version), ("ref.t", "1.0"))

    def test_invalid_arguments_exit_with_usage_errors(self):
        for extra in (["--only-check", "unknown"], ["--inject-adapter-fault", "Bad Fault"],
                      ["--task", "no-version"]):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as stop:
                    parse_arguments(self.BASE + extra)
                self.assertEqual(stop.exception.code, 2)
        with self.assertRaises(SystemExit):
            parse_arguments(self.BASE[2:])


class WireSchemaTests(unittest.TestCase):
    def test_vendored_schemas_match_their_pinned_digests(self):
        for name, digest in wire_schema.PINNED.items():
            with self.subTest(name=name):
                data = (wire_schema.SCHEMA_DIR / name).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                self.assertNotIn(b"\r\n", data)
        self.assertEqual(len(wire_schema.PINNED), 4)

    def test_every_keyword_in_the_vendored_schemas_is_implemented(self):
        used = set()

        def walk(node, names=False):
            if isinstance(node, dict):
                for key, value in node.items():
                    if not names:
                        used.add(key)
                    walk(value, key in ("properties", "$defs"))
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        for name in wire_schema.PINNED:
            walk(json.loads((wire_schema.SCHEMA_DIR / name).read_bytes()))
        self.assertEqual(used - wire_schema.SUPPORTED_KEYWORDS, set())

    def test_validator_accepts_and_rejects_by_keyword(self):
        schema = {
            "type": "object", "additionalProperties": False, "required": ["a"],
            "properties": {
                "a": {"type": "integer", "minimum": 1, "maximum": 3},
                "b": {"type": "array", "items": {"type": "string", "pattern": "^x"},
                      "minItems": 1, "maxItems": 2, "uniqueItems": True},
                "c": {"anyOf": [{"type": "null"}, {"const": "k"}]},
                "d": {"oneOf": [{"type": "integer"}, {"type": "number", "minimum": 0.5}]},
            },
        }
        validate = lambda value: wire_schema.validate(value, schema)  # noqa: E731
        self.assertEqual(validate({"a": 2, "b": ["xa"], "c": None, "d": 0.75}), [])
        for bad in ({}, {"a": 0}, {"a": True}, {"a": 1, "z": 1}, {"a": 1, "b": []},
                    {"a": 1, "b": ["xa", "xa"]}, {"a": 1, "b": ["y"]}, {"a": 1, "c": "j"},
                    {"a": 1, "d": 2}, {"a": 1.0}):
            with self.subTest(bad=bad):
                self.assertNotEqual(validate(bad), [])

    def test_worker_and_description_schemas_resolve_real_frames(self):
        hello = {"protocol_version": "d3d-worker/1", "kind": "hello",
                 "session_id": "ses_" + "a" * 32, "message_id": "msg_" + "b" * 32,
                 "payload": {"adapter_id": "ref.x.adapter", "adapter_revision": "1.0",
                             "features": ["cooperative_cancel"],
                             "worker_build_sha256": "c" * 64}}
        self.assertEqual(wire_schema.validate_named(hello, wire_schema.WORKER), [])
        hello["payload"]["unexpected"] = 1
        self.assertNotEqual(wire_schema.validate_named(hello, wire_schema.WORKER), [])
        with self.assertRaises(ValueError):
            wire_schema.validate({}, {"$ref": "../../outside.json"},
                                 wire_schema.SCHEMA_DIR / wire_schema.MANIFEST)


class InputTests(unittest.TestCase):
    def test_dotted_module_path_comes_from_the_selected_package(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0",
                                    "test.python-cpu@1.0", "cpu-ref")
        with tempfile.TemporaryDirectory() as temporary:
            target.package_dir = Path(temporary)
            target.support["adapter"]["entrypoint"]["module"] = "sample.entrypoint"
            path = target.package_dir / "sample" / "entrypoint.py"
            path.parent.mkdir()
            path.write_bytes(b"VALUE = 'adapter'\n")
            self.assertEqual(target.module_path, path)
            target.support["adapter"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(target.verified_module_path(), path)
            target.support["adapter"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(checks.TargetError, "adapter.sha256"):
                target.verified_module_path()
            target.support["adapter"]["entrypoint"]["module"] = "sample..entrypoint"
            with self.assertRaises(checks.TargetError):
                _ = target.module_path

    def test_admission_check_fails_when_a_declared_constraint_was_not_exercised(self):
        run = SimpleNamespace(nominal={
            "admission": {"vectors": [("missing_role", 422)], "skipped": ["requires"],
                          "jobs_created": 0},
            "submit_status": 201,
        })
        self.assertFalse(checks.admission_rejection(run)["passed"])

    def test_direct_cancel_observes_cooperative_ack(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0",
                                    "test.python-cpu@1.0", "cpu-ref")
        problems = []
        run = SimpleNamespace(target=target, python_bin=sys.executable)
        _, received = checks._direct_session(run, problems, cancel=True)
        self.assertEqual(problems, [])
        self.assertEqual([frame["kind"] for frame in received][-2:], ["progress", "cancel_ack"])

    def test_offline_and_fallback_reuse_guarded_direct_lifecycle(self):
        target = SimpleNamespace(runtime={"declared_cpu_fallbacks": []})
        run = checks.Run(target, None, sys.executable, "outbound_network_connect")
        run.nominal.update(submit_status=201, snapshot={"state": "succeeded"},
                           manifest_status=200, manifest={
                               "provenance": {"declared_cpu_fallbacks": []},
                           })

        def no_shutdown(_run, problems, **_kwargs):
            problems.append("expected shutdown_ack, got None")
            return [], []

        with patch("dissect3d_conformance.checks._direct_session",
                   side_effect=no_shutdown) as direct:
            self.assertFalse(checks.offline_network_denied(run)["passed"])
            self.assertFalse(checks.undeclared_fallback_disabled(run)["passed"])
        self.assertEqual(direct.call_count, 1)
        self.assertEqual(direct.call_args.kwargs, {"fault": "outbound_network_connect"})

    def test_part_findings_require_the_expected_reason_and_component_identity(self):
        finding = {"severity": "error", "code": "overlapping_face_assignment"}
        self.assertFalse(checks._matches_part_finding(finding, "segmentation_overlap"))
        self.assertTrue(checks._matches_part_finding(
            dict(finding, component_id="part_1"), "segmentation_overlap"))
        self.assertFalse(checks._matches_part_finding(
            dict(finding, part_index=1), "segmentation_oob_face"))
        self.assertTrue(checks._matches_part_finding(
            dict(finding, code="segmentation_incomplete_face_coverage"),
            "segmentation_omitted_face"))

    def test_constraint_vectors_isolate_relations_between_declared_fields(self):
        schema = {"properties": {
            "lower": {"type": "integer", "minimum": 1, "maximum": 10},
            "upper": {"type": "integer", "minimum": 1, "maximum": 10},
            "switch": {"type": "boolean"},
        }}
        available = {"image": "image-input", "mask": "mask-input"}
        fields = [
            ("requires", ("inputs.image", "inputs.mask", "parameters.switch")),
            ("mutually_exclusive", ("inputs.image", "inputs.mask", "parameters.switch")),
            ("range_relation", ("parameters.lower", "parameters.upper")),
        ]
        vectors = [list(inputs.constraint_vectors(kind, paths, available, {}, {}, schema))
                   for kind, paths in fields]
        self.assertEqual(vectors, [
            [("missing:inputs.mask", {"image": "image-input"}, {"switch": False}),
             ("missing:parameters.switch", available, {})],
            [("pair:inputs.image,inputs.mask", available, {}),
             ("pair:inputs.image,parameters.switch", {"image": "image-input"}, {"switch": False}),
             ("pair:inputs.mask,parameters.switch", {"mask": "mask-input"}, {"switch": False})],
            [("reversed_bounds", {}, {"lower": 10, "upper": 1})],
        ])
        names = [f"inputs.role_{number}" for number in range(17)]
        with self.assertRaisesRegex(ValueError, "vector limit"):
            list(inputs.constraint_vectors("mutually_exclusive", names, {}, {}, {}, schema))

    def test_malformed_binding_produces_failed_check_evidence(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0",
                                    "test.python-cpu@1.0", "cpu-ref")
        del target.binding["output_schema"]
        run = SimpleNamespace(target=target, nominal={}, fault=None,
                              host=lambda _: nullcontext())
        with patch("dissect3d_conformance.checks._nominal"):
            result, = checks.run_checks(run, ["declaration_validity"])
        self.assertFalse(result["passed"])
        self.assertIn("output_schema", result["details"][0])

    def test_package_preprocessing_enforces_document_count_and_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp)
            (package / "index.json").write_text('{"documents":[]}', encoding="utf-8")
            for index in range(65):
                (package / f"document-{index}.json").write_bytes(b"{}")
            with self.assertRaisesRegex(checks.TargetError, "document count"):
                checks.load_target(package, "support", "task", "1.0", "runtime", "variant")
            (package / "index.json").write_bytes(b" " * (262_144 + 1))
            with self.assertRaisesRegex(checks.TargetError, "size limit"):
                checks.load_target(package, "support", "task", "1.0", "runtime", "variant")

    def test_generated_images_and_masks_have_the_declared_dimensions(self):
        png = inputs.png(48, 32, alpha="foreground")
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        width, height, depth, color = struct.unpack(">IIBB", png[16:26])
        self.assertEqual((width, height, depth, color), (48, 32, 8, 6))
        self.assertEqual(zlib.crc32(png[12:29]) & 0xFFFFFFFF, struct.unpack(">I", png[29:33])[0])
        self.assertEqual(struct.unpack(">IIBB", inputs.png(8, 8)[16:26])[3], 2)
        exr = inputs.exr(48, 32)
        self.assertEqual(struct.unpack("<I", exr[:4])[0], 20000630)
        self.assertIn(struct.pack("<iiii", 0, 0, 47, 31), exr)
        self.assertEqual(inputs.TETRAHEDRON_OBJ.count(b"\nf "), 4)

    def test_valid_requests_come_from_the_declaration(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0",
                                    "test.python-cpu@1.0", "cpu-ref")
        self.assertEqual(target.task_shape, "image_part_count")
        self.assertEqual(target.module, "ref_image_part_count")
        self.assertEqual(inputs.valid_parameters(target.parameter_schema), {"num_parts": 3})
        plan = inputs.input_plan(target.input_schema)
        self.assertEqual([(role, media) for role, media, _ in plan], [("image", "image/png")])
        with self.assertRaises(checks.TargetError):
            checks.load_target(REFERENCE / "image-part-count", "ref.other@1.0",
                               "ref.image-to-parts-count", "1.0",
                               "test.python-cpu@1.0", "cpu-ref")

    def test_rejection_vectors_cover_every_declared_bound(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0",
                                    "test.python-cpu@1.0", "cpu-ref")
        vectors = {name: params for name, params in
                   inputs.parameter_vectors(target.parameter_schema)}
        self.assertEqual(vectors["missing:num_parts"], {})
        self.assertEqual(vectors["below_minimum:num_parts"]["num_parts"], 0)
        self.assertEqual(vectors["above_maximum:num_parts"]["num_parts"], 17)
        # In range, so non-integrality is the only defect.
        self.assertEqual(vectors["not_integer:num_parts"]["num_parts"], 3.5)
        self.assertEqual(vectors["not_in_enum:image_preparation"]["image_preparation"],
                         "__conformance_undeclared__")
        self.assertIn("__conformance_undeclared__", vectors["undeclared_parameter"])


if __name__ == "__main__":
    unittest.main()
