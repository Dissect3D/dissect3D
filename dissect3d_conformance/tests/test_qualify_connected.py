import json
from copy import deepcopy
from hashlib import sha256 as hashlib_sha256
import tempfile
import time
import unittest
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from dissect3d_adapter_host.host import compute_host_build_sha256
from dissect3d_conformance.checks import qualification_direct_controls
from dissect3d_conformance.qualify import _check_captured, _commit_receipt, _job_request, _publish_outputs, _teardown
from dissect3d_conformance.receipt import ReceiptError
from dissect3d_conformance.production_admission import collect_download, run_cancellation, verify_download_rows
from dissect3d_conformance.target import TargetError, load_installed_catalog, load_target, sha256


SUPPORT = "example.curated-model@1.0"
RUNTIME = "example.curated-runtime@1.0"
TASK = "dissect3d.test.mesh-copy"
FIXTURES = Path(__file__).resolve().parents[2] / "crates/engine/tests/fixtures"


class TypedQualificationRequestTests(unittest.TestCase):
    def test_request_carries_selected_media_for_each_occurrence(self):
        package = Path(__file__).resolve().parents[2] / "adapters/reference/image-part-count"
        target = load_target(package, "ref.image-part-count@1.0", "ref.image-to-parts-count", "1.0",
                             "test.python-cpu@1.0", "cpu-ref")
        target.input_schema.update({
            "required": ["image", "mesh"],
            "properties": {
                "image": {"x-media-types": ["application/octet-stream", "image/png"],
                          "x-representations": ["rgb"], "minItems": 2, "maxItems": 2},
                "mesh": {"x-media-types": ["application/vnd.example.mesh"], "x-representations": ["obj"],
                         "minItems": 1, "maxItems": 1},
                "optional": {"x-media-types": ["image/png"], "x-representations": ["rgb"],
                             "minItems": 0, "maxItems": 1},
            },
        })
        target.parameter_schema.update({
            "required": ["parts"],
            "properties": {"parts": {"enum": [4, 6]}, "seed": {"type": "integer", "default": 5}},
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request, captured, parameters = _job_request(root, target, True)
            self.assertEqual(json.loads(request.read_bytes()), {
                "cli_request_version": "1.2",
                "model": "ref.image-part-count@1.0",
                "task": {"id": "ref.image-to-parts-count", "version": "1.0"},
                "runtime": "test.python-cpu@1.0",
                "variant": "cpu-ref",
                "inputs": {
                    "image": [{"path": "input-1-0.bin", "media_type": "image/png"},
                              {"path": "input-1-1.bin", "media_type": "image/png"}],
                    "mesh": [{"path": "input-2-0.bin", "media_type": "application/vnd.example.mesh"}],
                },
                "parameters": {"parts": 4},
                "required_features": ["job_execution.we-0.1"],
                "evaluation_consent": True,
                "execution": {"timeout_ms": 120_000},
            })
            png = (root / "input-1-0.bin").read_bytes()
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual((root / "input-1-1.bin").read_bytes(), png)
            mesh = (root / "input-2-0.bin").read_bytes()
            self.assertTrue(mesh.startswith(b"v 0.0 0.0 0.0\n"))
            self.assertEqual(captured, {
                "image": [("image/png", len(png), hashlib_sha256(png).hexdigest())] * 2,
                "mesh": [("application/vnd.example.mesh", len(mesh), hashlib_sha256(mesh).hexdigest())],
            })
            self.assertEqual(parameters, {"parts": 4, "seed": 5})

    def test_captured_inputs_are_compared_by_role_and_order(self):
        expected = {"image": [("image/png", 3, "a" * 64), ("image/png", 3, "b" * 64)],
                    "mesh": [("model/obj", 4, "c" * 64)]}
        parameters = {"parts": 4}
        retained = {
            "image": [{"media_type": "image/png", "byte_length": 3, "sha256": "a" * 64},
                      {"media_type": "image/png", "byte_length": 3, "sha256": "b" * 64}],
            "mesh": [{"media_type": "model/obj", "byte_length": 4, "sha256": "c" * 64}],
        }

        def check(members, effective):
            _check_captured({"resolved": {"inputs": members, "effective_parameters": effective}},
                            expected, parameters)

        wrong_media = dict(retained, mesh=[dict(retained["mesh"][0], media_type="image/png")])
        wrong_size = dict(retained, mesh=[dict(retained["mesh"][0], byte_length=3)])
        wrong_digest = dict(retained, mesh=[dict(retained["mesh"][0], sha256="d" * 64)])
        wrong_role = {"image": retained["image"], "other": retained["mesh"]}
        wrong_order = dict(retained, image=list(reversed(retained["image"])))
        for name, members, effective in (
            ("media", wrong_media, parameters),
            ("size", wrong_size, parameters),
            ("digest", wrong_digest, parameters),
            ("role", wrong_role, parameters),
            ("order", wrong_order, parameters),
            ("parameters", retained, {"parts": 6}),
        ):
            with self.subTest(name=name), self.assertRaises(ReceiptError):
                check(members, effective)
        try:
            check(retained, parameters)
        except ReceiptError as error:
            self.fail(f"exact retained inputs were refused: {error}")


def install_catalog(root, attach=False):
    """Same curated declaration shape tested by the Rust startup catalog intake."""
    directory = root / "releases/catalog"
    blobs = directory / "blobs/sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    source = "https://example.invalid/curated"
    digest = "1" * 64

    def encode(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    def fixture(name):
        return json.loads((FIXTURES / "support-discovery" / name).read_bytes())

    def rights(component):
        return {"id": "mit", "component_ids": [component], "license": "MIT", "source": source,
                "notices": [], "access_prerequisites": [], "distribution": "allowed", "unresolved": []}

    index = {"schema_version": "1.0", "required_features": [], "documents": [],
             "aliases": [{"kind": "model", "name": "current", "target": SUPPORT}]}

    def add(kind, reference, raw):
        digest = sha256(raw)
        (blobs / digest).write_bytes(raw)
        index["documents"].append({"kind": kind, "ref": reference, "sha256": digest,
                                   "byte_length": len(raw)})
        return digest

    for reference, file in (("test.mesh@1.0", "schema-0.json"),
                            ("test.parameters@1.0", "schema-3.json"),
                            ("test.output@1.0", "schema-4.json")):
        add("schema", reference, (FIXTURES / "support-discovery" / file).read_bytes())
    runtime = fixture("runtime-6.json")
    runtime.update(runtime_ref=RUNTIME, description="Unprepared managed runtime", test_only=False,
                   execution_kind="managed_python", interpreter={"version": "3.11.13", "sha256": digest},
                   dependencies=[{"id": "adapter-host", "version": "1.0", "build": "fixture",
                                  "source": source, "sha256": digest, "rights_id": "mit"}],
                   rights=[rights("adapter-host")])
    runtime_sha = add("runtime", RUNTIME, encode(runtime))
    support = fixture("support-7.json")
    support.update(support_ref=SUPPORT, description="Unprepared curated model", test_only=False,
                   assets=[{"id": "weights", "kind": "weights", "source": source, "revision": "fixture",
                            "sha256": digest, "byte_length": 1, "prerequisites": [], "rights_id": "mit"}],
                   rights=[rights("weights")], runtime_refs=[RUNTIME], default_runtime_ref=RUNTIME)
    support["code"].update(upstream_repository=source, executed_repository=source)
    support["variants"][0]["runtime_refs"] = [RUNTIME]
    support_sha = add("support", SUPPORT, encode(support))
    if attach:
        receipt = json.loads((FIXTURES / "evidence_attachment_v1.json").read_bytes())
        receipt.update(support_ref=SUPPORT, support_doc_sha256=support_sha,
                       runtime_ref=RUNTIME, runtime_doc_sha256=runtime_sha,
                       asset_digests=[digest], runtime_component_digests=[digest],
                       host_scope={"accelerator_kind": "apple_mps", "arch": "aarch64", "os": "macos",
                                   "os_build": "24G830", "soc_model": "Apple M1"})
        add("evidence_attachment", "receipt@1.0", encode(receipt))
    raw_index = encode(index)
    (directory / "index.json").write_bytes(raw_index)
    pin = root / "catalog-pin.json"
    pin.write_bytes(encode({"schema_version": "1.0", "required_features": [],
                            "catalog_dir": "releases/catalog",
                            "index": {"sha256": sha256(raw_index), "byte_length": len(raw_index)}}))
    return index


def installed_catalog(root):
    return load_installed_catalog(root / "dissect3d-engine", root / "catalog-pin.json",
                                  SUPPORT, TASK, "1.0", RUNTIME, "fixture", time.monotonic() + 5)


class InstalledCatalogTests(unittest.TestCase):
    def test_attachment_changes_revision_without_changing_the_selected_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install_catalog(root)
            bare = installed_catalog(root)
            old_pin = (root / "catalog-pin.json").read_bytes()
            revised = install_catalog(root, attach=True)
            bound = installed_catalog(root)
            self.assertNotEqual(bare.revision, bound.revision)
            self.assertEqual(bare.target.support, bound.target.support)
            self.assertEqual(bare.target.runtime, bound.target.runtime)
            self.assertEqual(revised["documents"][-1]["sha256"],
                             bound.document_digests["evidence_attachment", "receipt@1.0"])
            attachment = next(root.glob("releases/catalog/blobs/sha256/" + revised["documents"][-1]["sha256"]))
            attachment.write_bytes(b"{}\n")
            with self.assertRaises(TargetError):
                installed_catalog(root)
            (root / "catalog-pin.json").write_bytes(old_pin)
            with self.assertRaises(TargetError):
                installed_catalog(root)

    def test_catalog_pin_rejects_an_escaping_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install_catalog(root)
            pin = root / "catalog-pin.json"
            value = json.loads(pin.read_bytes())
            value["catalog_dir"] = "../catalog"
            pin.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaises(TargetError):
                installed_catalog(root)


class CancellationTests(unittest.TestCase):
    def setUp(self):
        vectors = Path(__file__).resolve().parents[2] / "crates/api/tests/fixtures/attempt-observation-vectors.json"
        self.observation = json.loads(vectors.read_bytes())["valid"]["cuda"]
        launch = self.observation["observation"]
        launch["cancel_acknowledged"] = True
        self.job = launch["job_id"]
        self.snapshot = {"job_id": self.job, "attempt_id": launch["attempt_id"],
                         "state": "canceled", "cleanup": {"status": "confirmed"}, "result_ids": []}
        self.cli = Mock(deadline=time.monotonic() + 2)
        self.cli.wait.return_value = self.snapshot
        self.helper = Mock()

    def test_uses_live_executing_worker_then_checks_bound_ack_and_zero_survivors(self):
        self.cli.call.side_effect = [{"state": "running", "phase": "configuring"},
                                     {"state": "running", "phase": "executing"}, {}, self.observation]
        self.helper.call.side_effect = [{"matching_workers": 1, "observed_workers": 1, "surviving_descendants": 1},
                                        {"matching_workers": 0, "observed_workers": 1, "surviving_descendants": 0}]
        _, observed, census = run_cancellation(self.cli, self.helper, self.job)
        self.assertEqual(observed, self.observation)
        self.assertEqual(census, {"observed_workers": 1, "leaked_workers": 0})
        self.assertEqual([call.args[:2] for call in self.cli.call.call_args_list],
                         [("jobs", "show"), ("jobs", "show"), ("jobs", "cancel"), ("jobs", "observation")])

    def test_refuses_early_handshake_and_expired_execution_window(self):
        for phase in ("configuring", "executing"):
            with self.subTest(phase=phase):
                self.cli.reset_mock()
                self.helper.reset_mock()
                self.cli.deadline = time.monotonic() - 1
                self.cli.call.return_value = {"state": "running", "phase": phase}
                self.helper.call.return_value = {"matching_workers": 0, "observed_workers": 0}
                with self.assertRaises(ReceiptError):
                    run_cancellation(self.cli, self.helper, self.job)
                self.cli.call.assert_called_once_with("jobs", "show", self.job)
                if phase == "configuring":
                    self.helper.call.assert_not_called()

    def test_refuses_forced_termination_without_legal_acknowledgement(self):
        self.observation["observation"]["cancel_acknowledged"] = False
        self.cli.call.side_effect = [{"state": "running", "phase": "executing"}, {}, self.observation]
        self.helper.call.return_value = {"matching_workers": 1, "observed_workers": 1}
        with self.assertRaisesRegex(ReceiptError, "legal acknowledgement"):
            run_cancellation(self.cli, self.helper, self.job)


class DownloadEvidenceTests(unittest.TestCase):
    def test_failed_teardown_refuses_and_retires_the_kit_helper(self):
        cli = Mock()
        cli.call.return_value = {"process_exit_confirmed": False}
        helper = Mock(pin="1" * 64)
        with self.assertRaisesRegex(ReceiptError, "did not confirm exit"):
            _teardown(cli, helper)
        helper.call.assert_not_called()
        helper.close.assert_called_once_with()

    def test_live_collector_requires_full_validator_and_preprocessing_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            blob = b"mesh bytes"
            (root / "mesh.obj").write_bytes(blob)
            file_row = {"artifact_id": "art_" + "1" * 32, "filename": "mesh.obj", "byte_length": len(blob),
                        "sha256": sha256(blob)}
            identity = {"result_id": "res_" + "2" * 32, "job_id": "job_" + "3" * 32,
                        "attempt_id": "att_" + "4" * 32, "publication_id": "pub_" + "5" * 32}
            captured = {"input_id": "inp_" + "6" * 32, "media_type": "model/obj",
                        "byte_length": len(blob), "sha256": sha256(blob)}
            support = json.loads((FIXTURES / "support-discovery/support-7.json").read_bytes())
            resolved = {
                "selection": {"support_id": "mdl_" + "7" * 64, "support_ref": SUPPORT, "support_sha256": "8" * 64,
                              "runtime_id": "rtp_" + "9" * 64, "runtime_ref": RUNTIME, "runtime_sha256": "a" * 64,
                              "task_binding_id": "tsk_" + "b" * 64, "task": {"id": TASK, "version": "1.0"},
                              "variant": "fixture", "code": support["code"], "adapter": support["adapter"],
                              "assets": [], "schemas": []},
                "effective_parameters": {}, "inputs": {"mesh": [captured]},
                "readiness": {"check_id": "controlled", "fingerprint": "c" * 64,
                              "runtime_realization": "controlled", "integrity_sha256": "d" * 64},
                "validation": [{"validator_id": "controlled", "revision": "1", "status": "passed"}],
                "evidence_scope": "controlled",
            }
            manifest = {"manifest_version": "1.0", "required_features": ["result_publication.part-set-1.0"],
                        **identity, "published_at_ms": 1,
                        "files": [dict(file_row, role="part_mesh", format="obj", media_type="model/obj",
                                       mandatory=True, availability="available", fidelity="generated_part")],
                        "components": [{"component_id": "part_0", "part_index": 0, "parent_id": None,
                                        "status": "valid", "failure_reason": None,
                                        "local_transform": [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
                                        "artifact_ids": [file_row["artifact_id"]]}],
                        "assembly": {"matrix_storage": "column_major", "vectors": "column",
                                     "composition": "parent_world_times_local"},
                        "coordinates": {"axes": "unknown", "handedness": "unknown",
                                        "units": "unknown", "scale_assumption": "unknown"},
                        "materials": {"status": "none", "artifact_ids": []},
                        "provenance": {"resolved": resolved, "input_identities": [captured], "effective_seed": None,
                                       "preprocessing_path": "input-as-provided", "declared_cpu_fallbacks": [],
                                       "intentional_modifications": [], "conformance_kit_version": "1.3",
                                       "transformations": [], "reproducibility_limits": []},
                        "validation": {"validator_id": "dissect3d.part_set.validator", "validator_revision": "1",
                                       "policy": "part-set-declaration-v1", "geometry_valid": True,
                                       "part_count_valid": True, "segmentation_valid": None,
                                       "partial": False, "missing_components": [], "findings": []}}
            snapshot = dict(identity, result_ids=[identity["result_id"]])
            target = SimpleNamespace(task_shape="image_part_count")

            def collect(value):
                raw = json.dumps(value, separators=(",", ":")).encode()
                (root / "manifest.json").write_bytes(raw)
                report = dict(identity, complete=True, files=[
                    file_row, {"filename": "manifest.json", "byte_length": len(raw), "sha256": sha256(raw)}])
                return collect_download(root, report, snapshot, target, time.monotonic() + 2)

            self.assertTrue(collect(manifest)[1]["validated_download"])
            for section, field, bad in (("provenance", "preprocessing_path", None),
                                        ("provenance", "preprocessing_path", "   "),
                                        ("validation", "geometry_valid", False),
                                        ("validation", "policy", "other"),
                                        ("validation", "segmentation_valid", False)):
                with self.subTest(field=field, bad=bad):
                    changed = deepcopy(manifest)
                    changed[section][field] = bad
                    with self.assertRaises(ReceiptError):
                        collect(changed)
            missing = deepcopy(manifest)
            del missing["validation"]
            with self.assertRaisesRegex(ReceiptError, "full part-set schema"):
                collect(missing)
    def test_exact_manifest_row_and_artifact_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_bytes = b'{"canonical":"bytes"}\n'
            artifact_bytes = b"mesh bytes"
            (root / "manifest.json").write_bytes(manifest_bytes)
            (root / "mesh.obj").write_bytes(artifact_bytes)
            file_row = {"artifact_id": "art_" + "1" * 32, "filename": "mesh.obj",
                        "byte_length": len(artifact_bytes), "sha256": sha256(artifact_bytes)}
            manifest_row = {"filename": "manifest.json", "byte_length": len(manifest_bytes),
                            "sha256": sha256(manifest_bytes)}
            deadline = time.monotonic() + 1
            self.assertEqual(verify_download_rows(root, [manifest_row, file_row], [file_row],
                                                 manifest_bytes, deadline), 1)
            for rows in ([file_row], [manifest_row], [manifest_row, file_row, file_row],
                         [dict(manifest_row, sha256="0" * 64), file_row],
                         [dict(manifest_row, artifact_id=None), file_row],
                         [manifest_row, dict(file_row, filename="../mesh.obj")]):
                with self.subTest(rows=rows), self.assertRaises(ReceiptError):
                    verify_download_rows(root, rows, [file_row], manifest_bytes, deadline)
            (root / "mesh.obj").write_bytes(b"wrong")
            with self.assertRaises(ReceiptError):
                verify_download_rows(root, [manifest_row, file_row], [file_row],
                                     manifest_bytes, deadline)

    def test_receipt_never_replaces_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = root / "receipt.json"
            receipt.write_bytes(b"existing")
            with self.assertRaises(ReceiptError):
                _commit_receipt(receipt, b"new")
            self.assertEqual(receipt.read_bytes(), b"existing")
            self.assertEqual(list(root.iterdir()), [receipt])

    def test_receipt_collision_rolls_back_our_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt, report = root / "receipt.json", root / "report.json"
            receipt.write_bytes(b"another process won")
            with self.assertRaises(ReceiptError):
                _publish_outputs(report, b"new report", receipt, b"new receipt")
            self.assertEqual(receipt.read_bytes(), b"another process won")
            self.assertEqual(list(root.iterdir()), [receipt])

    def test_success_does_not_depend_on_cleanup_after_receipt_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt, report = root / "receipt.json", root / "report.json"
            with patch.object(Path, "unlink", side_effect=PermissionError("injected unlink failure")):
                _publish_outputs(report, b"report", receipt, b"receipt")
            self.assertEqual(receipt.read_bytes(), b"receipt")
            self.assertEqual(report.read_bytes(), b"report")
            self.assertCountEqual(root.iterdir(), [receipt, report])

    def test_all_eight_direct_controls_use_the_verified_worker_build(self):
        with tempfile.TemporaryDirectory() as directory:
            phases, descriptions = qualification_direct_controls(
                Path(sys.executable).resolve(), Path(__file__).resolve().parents[2],
                compute_host_build_sha256(), Path(directory), time.monotonic() + 20,
            )
        self.assertEqual([(row["phase"], row["outcome"]) for row in phases], [
            ("load", "network_denied"), ("execute", "network_denied"),
            ("load", "offline_dependency_missing"), ("execute", "offline_dependency_missing"),
            ("load", "undeclared_cpu_fallback"), ("execute", "undeclared_cpu_fallback"),
            ("release", "network_denied"), ("cancel", "cancel_ack"),
        ])
        self.assertEqual([row["id"] for row in descriptions], [
            "missing_part", "placeholder_single_vertex", "zero_area_triangle", "worker_failed_part",
            "segmentation_overlap", "segmentation_oob_face", "segmentation_omitted_face",
        ])
        self.assertEqual([row["id"] for row in descriptions if row["wire_rejected"]], ["missing_part"])
