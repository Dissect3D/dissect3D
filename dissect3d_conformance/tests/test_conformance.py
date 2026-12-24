"""Unit tests for the Dissect3D model conformance kit.

These tests run without an engine build. They check the kit in isolation
and do not establish that an adapter works with a running engine.
"""

import hashlib
import io
import queue
import json
from contextlib import nullcontext
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import venv
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dissect3d_conformance import CHECK_IDS, KIT_VERSION, REPORT_VERSION
from dissect3d_conformance import checks, evidence, harness, inputs, wire_schema
from dissect3d_conformance.__main__ import main, parse_arguments

REPO = Path(__file__).resolve().parents[2]
REFERENCE = REPO / "adapters" / "reference"


class EvidenceTests(unittest.TestCase):
    def test_validity_effect_follows_the_kit_version_rule(self):
        cases = {
            ("1.0", "1.0"): "valid",
            ("1.0", "1.1"): "revalidation_required",
            ("1.0", KIT_VERSION): "revalidation_required",
            ("1.1", KIT_VERSION): "revalidation_required",
            ("1.2", KIT_VERSION): "revalidation_required",
            ("1.3", KIT_VERSION): "revalidation_required",
            (KIT_VERSION, KIT_VERSION): "valid",
            (KIT_VERSION, "2.0"): "invalidated",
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
        self.assertEqual((KIT_VERSION, REPORT_VERSION), ("1.4", "1.0"))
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
                patch("dissect3d_conformance.checks.inspect_declaration", return_value=([], {})), \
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

    def test_cli_writes_complete_redacted_failure_report_for_rejected_packages(self):
        for defect in ("missing", "malformed", "oversized", "digest", "schema", "selection",
                       "index-type", "nonfinite"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                package = root / "do-not-copy-private-path"
                output = root / "report.json"
                if defect != "missing":
                    shutil.copytree(REFERENCE / "image-part-count", package)
                    index = package / "index.json"
                    if defect == "malformed":
                        index.write_bytes(b"{")
                    elif defect == "oversized":
                        index.write_bytes(b" " * (262_144 + 1))
                    elif defect == "digest":
                        with (package / "support.json").open("ab") as stream:
                            stream.write(b" ")
                    elif defect == "schema":
                        self._malform_indexed_schema(package)
                    elif defect == "index-type":
                        contents = json.loads(index.read_bytes())
                        row = contents["documents"][0]
                        row["byte_length"] = float(row["byte_length"])
                        index.write_text(json.dumps(contents), encoding="utf-8")
                    elif defect == "nonfinite":
                        data = index.read_bytes()
                        index.write_bytes(data.replace(b"{", b'{"untrusted":NaN,', 1))
                variant = "absent" if defect == "selection" else "cpu-ref"
                run = subprocess.run(
                    [sys.executable, "-B", "-m", "dissect3d_conformance",
                     "--engine-host", str(root / "do-not-launch"),
                     "--python-bin", sys.executable, "--package-dir", str(package),
                     "--support-ref", "ref.image-part-count@1.0",
                     "--task", "ref.image-to-parts-count@1.0",
                     "--runtime-ref", "test.python-cpu@1.0", "--variant", variant,
                     "--output-report", str(output), "--only-check", "admission_rejection"],
                    cwd=REPO, capture_output=True, timeout=5, check=False,
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertTrue(output.is_file(), "missing failed report")
                data = output.read_bytes()
                self.assertLess(len(data), 16_384)
                self.assertNotIn(b"do-not-copy-private-path", data + run.stderr)
                report = json.loads(data)
                self.assertFalse(report["overall_passed"])
                self.assertEqual(report["selected_checks"], ["admission_rejection"])
                self.assertEqual(report["variant"], variant)
                rows = report["checks"]
                self.assertEqual([row["id"] for row in rows], list(CHECK_IDS))
                self.assertTrue(all(not row["passed"] for row in rows))
                self.assertEqual(rows[1]["status"], "failed")

    def _malform_indexed_schema(self, package):
        schema = package / "schemas" / "input.json"
        index_path = package / "index.json"
        doc = json.loads(schema.read_bytes())
        doc["schema"] = {"type": "string"}
        changed = json.dumps(doc).encode()
        schema.write_bytes(changed)
        index = json.loads(index_path.read_bytes())
        entry = next(row for row in index["documents"] if row["ref"] == "ref.image-part-count.input@1.0")
        entry.update(byte_length=len(changed), sha256=hashlib.sha256(changed).hexdigest())
        support_path = package / "support.json"
        support = json.loads(support_path.read_bytes())
        support["tasks"][0]["input_schema"]["sha256"] = entry["sha256"]
        support_data = json.dumps(support).encode()
        support_path.write_bytes(support_data)
        support_entry = next(row for row in index["documents"] if row["kind"] == "support")
        support_entry.update(byte_length=len(support_data), sha256=hashlib.sha256(support_data).hexdigest())
        index_path.write_text(json.dumps(index), encoding="utf-8")


class NativeEvidenceTests(unittest.TestCase):
    def test_mismatched_lost_or_malformed_evidence_cannot_complete(self):
        job = "job_" + "1" * 32
        attempt = "att_" + "2" * 32
        def row(ordinal, fact, launch="a" * 64):
            return json.dumps({"version": "1.0", "job_id": job, "attempt_id": attempt,
                               "launch_id": launch, "ordinal": ordinal, "fact": fact}).encode() + b"\n"
        ack = row(1, {"kind": "cancel_acknowledged"})
        clean = row(2, {"kind": "native_cleanup", "confirmed": True})
        end = row(3, {"kind": "end", "complete": True})
        self.assertEqual(harness.PrivateEvidenceReader(io.BytesIO(ack + clean + end)).collect(job, attempt),
                         [{"kind": "cancel_acknowledged"}, {"kind": "native_cleanup", "confirmed": True}])
        duplicate_job = ack.replace(b'{', b'{"job_id":"injected",', 1)
        for body in (ack + clean, ack + clean + end[:-1], duplicate_job + clean + end,
                     ack + clean + row(3, {"kind": "end", "complete": False}),
                     ack + row(2, {"kind": "native_cleanup", "confirmed": True}, launch="b" * 64) + end,
                     ack + row(2, {"kind": "native_cleanup", "confirmed": 1}) + end):
            with self.subTest(size=len(body)):
                with self.assertRaises(harness.HarnessError):
                    harness.PrivateEvidenceReader(io.BytesIO(body)).collect(job, attempt, timeout=0.2)


    def test_guard_observation_is_closed_and_bound_to_the_launch(self):
        job, attempt = "job_" + "1" * 32, "att_" + "2" * 32
        guard = {"kind": "offline_guard", "intercepted": 2,
                 "environment": {"HF_HUB_OFFLINE": True, "TRANSFORMERS_OFFLINE": True,
                                 "DISSECT3D_OFFLINE_MODE": False, "DISSECT3D_NETWORK_DENIED": True}}

        def stream(*facts):
            return io.BytesIO(b"".join(json.dumps({
                "version": "1.0", "job_id": job, "attempt_id": attempt, "launch_id": "a" * 64,
                "ordinal": ordinal, "fact": fact}).encode() + b"\n"
                for ordinal, fact in enumerate((*facts, {"kind": "end", "complete": True}), 1)))

        clean = {"kind": "native_cleanup", "confirmed": True}
        reader = harness.PrivateEvidenceReader(stream(clean, guard))
        self.assertIsNone(reader.launch_id)
        self.assertEqual(reader.collect(job, attempt), [clean, guard])
        self.assertEqual(reader.launch_id, "a" * 64)
        environment = guard["environment"]
        for bad in (dict(guard, intercepted=-1), dict(guard, intercepted=True),
                    dict(guard, extra=1), {"kind": "offline_guard", "intercepted": 0},
                    dict(guard, environment=dict(environment, HF_HUB_OFFLINE=1)),
                    dict(guard, environment={"HF_HUB_OFFLINE": True}),
                    dict(guard, environment=dict(environment, OTHER=True))):
            with self.subTest(bad=bad), self.assertRaises(harness.HarnessError):
                harness.PrivateEvidenceReader(stream(clean, bad)).collect(job, attempt, timeout=0.2)


class HarnessBoundsTests(unittest.TestCase):
    def test_cli_waits_for_a_durable_enrollment_within_the_request_budget(self):
        # The CLI default of 1 s can expire while the engine commits under load.
        with patch.dict(os.environ, {"DISSECT3D_CONNECT_TIMEOUT_MS": "100"}):
            environment = harness._cli_environment(Path("cli.json"))
        self.assertEqual(environment["DISSECT3D_CONNECT_TIMEOUT_MS"],
                         str(int(harness.REQUEST_SECONDS * 1000)))

    def test_direct_host_teardown_closes_a_descendants_inherited_pipes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            python = sys.executable
            if sys.platform == "win32":
                environment = root / "venv"
                venv.EnvBuilder(with_pip=False).create(environment)
                python = str(environment / "Scripts" / "python.exe")
            probe = root / "descendant_probe.py"
            probe.write_text(
                "import subprocess, sys, time\n"
                "from pathlib import Path\n"
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4)'], "
                "stdin=0, stdout=1)\n"
                "Path('ready').touch()\n"
                "if Path('stall').exists():\n"
                "    time.sleep(4)\n",
                encoding="utf-8",
            )
            target = SimpleNamespace(package_dir=root, module="unused", adapter_class="Unused",
                                     adapter_sha256="unused", verified_module_path=lambda _: probe)
            for stalled in (False, True):
                with self.subTest(stalled=stalled), patch.object(harness, "ADAPTER_HOST_MODULE",
                                                                probe.stem), patch.object(
                    sys, "path", [str(root), *sys.path]
                ):
                    (root / "ready").unlink(missing_ok=True)
                    if stalled:
                        (root / "stall").touch()
                    host = harness.DirectHost(python, target, "unused", root)
                    try:
                        deadline = time.monotonic() + 2
                        while not (root / "ready").exists():
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.01)
                        if not stalled:
                            self.assertEqual(host.finish(), 0)
                        host.close()
                        self.assertFalse(host._reader.is_alive())
                        self.assertIsNotNone(host.process.returncode)
                    finally:
                        host.close()

    def test_direct_host_reaps_and_closes_pipes_if_reader_start_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = SimpleNamespace(package_dir=root, module="unused", adapter_class="Unused",
                                     adapter_sha256="unused", verified_module_path=lambda _: root)
            scopes = []
            original = harness.DirectProcess

            def capture_scope(*args, **kwargs):
                scope = original(*args, **kwargs)
                scopes.append(scope)
                return scope

            with patch.object(harness, "DirectProcess", side_effect=capture_scope), patch.object(
                threading.Thread, "start", side_effect=RuntimeError("reader unavailable")
            ):
                with self.assertRaisesRegex(RuntimeError, "reader unavailable"):
                    harness.DirectHost(sys.executable, target, "unused", root)
            self.assertEqual(len(scopes), 1)
            process = scopes[0].process
            try:
                self.assertIsNotNone(process.returncode)
                self.assertTrue(process.stdin.closed)
                self.assertTrue(process.stdout.closed)
            finally:
                scopes[0].terminate(time.monotonic() + 1)
                process.stdin.close()
                process.stdout.close()

    def test_staged_candidate_description_requires_strict_worker_json(self):
        with tempfile.TemporaryDirectory() as temp:
            staging = Path(temp)
            description = staging / "description.json"
            target = SimpleNamespace(task_shape="image_part_count")
            for malformed in (b'{"task_shape":"wrong","task_shape":"image_part_count"}',
                              '{"task_shape":"image_part_count"}'.encode("utf-16")):
                description.write_bytes(malformed)
                with self.assertRaises(ValueError):
                    checks._check_candidate(target, staging, {"description_handle": description.name},
                                            [], time.monotonic() + 1)

    def test_direct_reader_refuses_duplicate_fields_and_nonfinite_payloads(self):
        host = harness.DirectHost.__new__(harness.DirectHost)
        host._deadline = time.monotonic() + 1
        host._lines = queue.Queue()
        host.received = []
        host._lines.put(b'{"kind":"candidate","kind":"progress","payload":{"p":NaN}}\n')
        with self.assertRaises(ValueError):
            host.read()

    def test_subprocess_output_overflow_and_stall_fail_within_bounds(self):
        with self.assertRaisesRegex(harness.HarnessError, "output"):
            harness._run([sys.executable, "-c", "import sys; sys.stderr.buffer.write(b'x' * 1048577)"],
                         timeout=3)
        began = time.monotonic()
        with self.assertRaisesRegex(harness.HarnessError, "deadline"):
            harness._run([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.1)
        self.assertLess(time.monotonic() - began, 2)

    def test_https_control_reads_reject_oversize_truncation_and_drip(self):
        interrupted = threading.Event()
        for length, chunks, delay, expected in [
            (harness.CONTROL_BYTES_MAX + 1, [], False, "byte limit"),
            (3, [b"a", b""], False, "truncated"),
            (None, [], True, "deadline"),
        ]:
            with self.subTest(length=length, delay=delay):
                interrupted.clear()
                iterator = iter(chunks)
                def read(_):
                    if delay:
                        self.assertTrue(interrupted.wait(timeout=0.5))
                        return b""
                    return next(iterator)
                response = SimpleNamespace(length=length, status=200, read1=read, close=lambda: None)
                host = harness.EngineHost(None, sys.executable, [], deadline=time.monotonic() + 0.1)
                host.host, host.port, host.context, host.token = "127.0.0.1", 9, None, "test"
                with patch("dissect3d_conformance.harness.http.client.HTTPSConnection") as constructor:
                    connection = constructor.return_value
                    connection.sock.shutdown.side_effect = lambda _: interrupted.set()
                    connection.getresponse.return_value = response
                    with self.assertRaisesRegex(harness.HarnessError, expected):
                        host.request("GET", "/v1/results")

    def test_artifact_digest_and_truncation_are_checked_while_streaming(self):
        expected = hashlib.sha256(b"abc").hexdigest()
        descriptor = {"artifact_id": "art_" + "a" * 32, "byte_length": 3, "sha256": expected}
        host = harness.EngineHost(None, sys.executable, [])
        host.host, host.port, host.context, host.token = "127.0.0.1", 9, None, "test"
        for data, error in [(b"abc", None), (b"abd", "digest"), (b"ab", "truncated")]:
            with self.subTest(data=data):
                chunks = io.BytesIO(data)
                response = SimpleNamespace(length=3, status=200, read1=chunks.read,
                                           getheader=lambda _: expected, close=lambda: None)
                with patch("dissect3d_conformance.harness.http.client.HTTPSConnection") as constructor:
                    constructor.return_value.getresponse.return_value = response
                    with self.assertRaisesRegex(harness.HarnessError, error) if error else nullcontext():
                        host.verify_artifact(descriptor)


    def test_manifest_bytes_must_match_their_declared_digest_and_length(self):
        body = b'{"files": []}'
        good = hashlib.sha256(body).hexdigest()
        host = harness.EngineHost(None, sys.executable, [])
        host.host, host.port, host.context, host.token = "127.0.0.1", 9, None, "test"
        for digest, length, ok in [(good, len(body), True), ("0" * 64, len(body), False),
                                   (None, len(body), False), (good, None, False)]:
            with self.subTest(digest=digest, length=length):
                response = SimpleNamespace(length=length, status=200,
                                           read1=io.BytesIO(body).read,
                                           getheader=lambda _, digest=digest: digest,
                                           close=lambda: None)
                with patch("dissect3d_conformance.harness.http.client.HTTPSConnection") as constructor:
                    constructor.return_value.getresponse.return_value = response
                    if ok:
                        self.assertEqual(host.manifest("res_1"), (200, {"files": []}))
                    else:
                        with self.assertRaisesRegex(harness.HarnessError, "manifest"):
                            host.manifest("res_1")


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
    def test_attempt_observation_schema_matches_rust_vectors(self):
        root = Path(__file__).resolve().parents[2]
        vectors = json.loads((root / "crates/api/tests/fixtures/attempt-observation-vectors.json").read_bytes())
        for outcome, cases in vectors.items():
            for name, wire in cases.items():
                with self.subTest(outcome=outcome, name=name):
                    errors = wire_schema.validate_named(wire, wire_schema.ATTEMPT_OBSERVATION)
                    self.assertEqual(not errors, outcome == "valid", errors)

    def test_vendored_schemas_match_their_pinned_digests(self):
        for name, digest in wire_schema.PINNED.items():
            with self.subTest(name=name):
                data = (wire_schema.SCHEMA_DIR / name).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                self.assertNotIn(b"\r\n", data)
        self.assertEqual(set(wire_schema.PINNED), {
            wire_schema.WORKER, wire_schema.DESCRIPTION, wire_schema.MANIFEST,
            wire_schema.WIRE, "adapter-platform/attempt-observation.schema.json",
        })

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

    def test_worker_schema_accepts_optional_device_grant_and_rejects_invalid(self):
        load_base = {
            "protocol_version": "d3d-worker/1", "kind": "load",
            "session_id": "ses_" + "a" * 32, "message_id": "msg_" + "b" * 32,
            "command_id": "cmd_" + "e" * 32, "job_id": "job_" + "c" * 32,
            "attempt_id": "att_" + "d" * 32,
            "payload": {"resolution_handle": "resolution.json", "grant_id": "grt_" + "f" * 32},
        }
        exec_base = {
            "protocol_version": "d3d-worker/1", "kind": "execute",
            "session_id": "ses_" + "a" * 32, "message_id": "msg_" + "b" * 32,
            "command_id": "cmd_" + "e" * 32, "job_id": "job_" + "c" * 32,
            "attempt_id": "att_" + "d" * 32,
            "payload": {
                "grant_id": "grt_" + "f" * 32,
                "inputs": [{"role": "mesh", "handle": "in-0", "sha256": "a" * 64, "byte_length": 4}],
                "output_staging_handle": "staging", "effective_parameters_handle": "params.json",
            },
        }
        cuda_grant = {"device_id": "cuda:0", "accelerator_kind": "cuda", "memory_budget_bytes": 4096}
        mps_grant = {"device_id": "mps:0", "accelerator_kind": "mps", "memory_budget_bytes": None}
        self.assertEqual(wire_schema.validate_named(load_base, wire_schema.WORKER), [])
        self.assertEqual(wire_schema.validate_named(exec_base, wire_schema.WORKER), [])
        for base in (load_base, exec_base):
            for grant in (cuda_grant, mps_grant):
                frame = dict(base, payload=dict(base["payload"], device_grant=grant))
                self.assertEqual(wire_schema.validate_named(frame, wire_schema.WORKER), [])
            for bad in (
                dict(cuda_grant, extra=1),
                {"device_id": "cuda:0", "accelerator_kind": "cuda"},
                dict(cuda_grant, accelerator_kind="cpu"),
                dict(cuda_grant, memory_budget_bytes=-1),
                dict(cuda_grant, memory_budget_bytes=1.5),
                dict(cuda_grant, device_id=""),
            ):
                frame = dict(base, payload=dict(base["payload"], device_grant=bad))
                self.assertNotEqual(wire_schema.validate_named(frame, wire_schema.WORKER), [])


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
        target = SimpleNamespace(runtime={"declared_cpu_fallbacks": []}, runtime_ref="rt@1.0",
                                 documents=[])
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

    JOB, ATTEMPT = "job_" + "1" * 32, "att_" + "2" * 32

    def _offline_run(self):
        """A quiet run with complete same-attempt evidence."""
        target = SimpleNamespace(runtime={"declared_cpu_fallbacks": []}, runtime_ref="rt@1.0",
                                 documents=[({"kind": "runtime", "ref": "rt@1.0",
                                              "sha256": "c" * 64}, {})])
        run = checks.Run(target, None, sys.executable, None)
        run.direct = [], [], []
        run.nominal.update(
            submit_status=201,
            snapshot={"job_id": self.JOB, "attempt_id": self.ATTEMPT, "state": "succeeded",
                      "outcome": None, "result_ids": ["res_1"]},
            manifest_status=200, verified_artifacts=2,
            manifest={"result_id": "res_1", "job_id": self.JOB, "attempt_id": self.ATTEMPT,
                      "files": [{}, {}]},
            results=["res_1"],
            offline={"job_id": self.JOB, "attempt_id": self.ATTEMPT, "launch_id": "a" * 64,
                     "environment": dict.fromkeys(checks.OFFLINE_ENVIRONMENT, True),
                     "intercepted": 0})
        return run

    def test_offline_check_passes_only_on_complete_same_attempt_evidence(self):
        row = checks.offline_network_denied(self._offline_run())
        self.assertTrue(row["passed"], row)
        seen = row["observations"]
        self.assertIs(seen["validated_download"], True)
        self.assertIs(seen["offline_env_active"], True)
        self.assertEqual((seen["intercepted_python_connections"], seen["result_count"]), (0, 1))
        self.assertEqual(seen["evidence_scope"], {
            "kind": "same_attempt", "job_id": self.JOB, "attempt_id": self.ATTEMPT,
            "launch_id": "a" * 64})
        self.assertEqual(seen["runtime_identity"]["runtime_sha256"], "c" * 64)
        self.assertEqual(seen["guard_scope"], "in_process_python_socket_connect")
        self.assertNotIn("cleanup", seen)

        def without_variable(nominal, name):
            nominal["offline"]["environment"][name] = False

        breaks = {
            "artifacts not downloaded": lambda n: n.pop("verified_artifacts"),
            "one artifact skipped": lambda n: n.update(verified_artifacts=1),
            "manifest of another attempt": lambda n: n["manifest"].update(attempt_id="att_other"),
            "guard evidence absent": lambda n: n.update(offline=None),
            "guard evidence from another attempt":
                lambda n: n["offline"].update(attempt_id="att_" + "3" * 32),
            "connection intercepted": lambda n: n["offline"].update(intercepted=1),
            "result absent from the live list": lambda n: n.update(results=[]),
            "unexpected second result": lambda n: n.update(results=["res_1", "res_2"]),
            **{f"{name} inactive": lambda n, name=name: without_variable(n, name)
               for name in checks.OFFLINE_ENVIRONMENT},
        }
        self.assertEqual(len(checks.OFFLINE_ENVIRONMENT), 4)
        for name, change in breaks.items():
            with self.subTest(broken=name):
                run = self._offline_run()
                change(run.nominal)
                row = checks.offline_network_denied(run)
                self.assertFalse(row["passed"], row)
                self.assertTrue(row["details"])

    def test_offline_faults_keep_their_outcome_and_prove_zero_publication(self):
        for code, intercepted in (("network_denied", 1), ("offline_dependency_missing", 0)):
            with self.subTest(code=code):
                run = self._offline_run()
                run.nominal["snapshot"].update(state="failed", result_ids=[],
                                               outcome={"code": code, "retryable": False})
                for key in ("manifest", "manifest_status", "verified_artifacts"):
                    del run.nominal[key]
                run.nominal["results"] = []
                run.nominal["offline"]["intercepted"] = intercepted
                row = checks.offline_network_denied(run)
                self.assertFalse(row["passed"])
                seen = row["observations"]
                self.assertEqual((seen["outcome"], seen["result_count"]), (code, 0))
                self.assertEqual(seen["intercepted_python_connections"], intercepted)
                self.assertIs(seen["validated_download"], False)
                self.assertFalse(any("published" in problem for problem in row["details"]))
                run.nominal["results"] = ["res_leak"]
                row = checks.offline_network_denied(run)
                self.assertEqual(row["observations"]["result_count"], 1)
                self.assertTrue(any("published" in problem for problem in row["details"]))
                run.nominal["snapshot"]["outcome"]["retryable"] = True
                row = checks.offline_network_denied(run)
                self.assertTrue(any("retryable" in problem for problem in row["details"]))

    def test_nominal_job_runs_first_and_collects_live_evidence(self):
        calls = []
        guard = {"kind": "offline_guard", "intercepted": 0,
                 "environment": dict.fromkeys(checks.OFFLINE_ENVIRONMENT, True)}

        class Evidence:
            launch_id = "a" * 64

            def collect(self, job, attempt, timeout):
                calls.append("evidence")
                return [{"kind": "native_cleanup", "confirmed": True}, guard]

        host = SimpleNamespace(
            evidence=Evidence(), request=lambda *_: (200, {}),
            wait=lambda job: {"state": "succeeded", "job_id": job, "attempt_id": self.ATTEMPT,
                              "result_ids": ["res_1"]},
            manifest=lambda result_id: (200, {"files": [{"n": 1}, {"n": 2}]}),
            verify_artifact=lambda entry: calls.append(entry["n"]),
            results=lambda: ["res_1"])
        run = checks.Run(SimpleNamespace(support_ref="s"), None, sys.executable)
        with patch.object(checks.Run, "submit_valid",
                          return_value=(201, {"job_id": self.JOB}, {}, {})), \
                patch("dissect3d_conformance.checks._admission_vectors",
                      side_effect=lambda *_: calls.append("admission")):
            checks._nominal(run, host, ["offline_network_denied", "admission_rejection"])
        self.assertEqual(calls, [1, 2, "evidence", "admission"])
        self.assertEqual(run.nominal["verified_artifacts"], 2)
        self.assertEqual(run.nominal["results"], ["res_1"])
        self.assertEqual(run.nominal["offline"], {
            "job_id": self.JOB, "attempt_id": self.ATTEMPT, "launch_id": "a" * 64,
            "environment": guard["environment"], "intercepted": 0})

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

    def test_kit_versioned_package_evidence_must_name_a_declared_runtime(self):
        target = checks.load_target(REFERENCE / "image-part-count", "ref.image-part-count@1.0",
                                    "ref.image-to-parts-count", "1.0", "test.python-cpu@1.0", "cpu-ref")
        del target.support["evidence"][0]["runtime_ref"]
        problems, _ = checks.inspect_declaration(target)
        self.assertIn("kit-versioned evidence does not identify a declared runtime", problems)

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
