"""Conformance controls for any declaration opting into truecolor PNG."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from dissect3d_conformance import checks, inputs
from dissect3d_conformance.qualify import _job_request


REFERENCE = Path(__file__).resolve().parents[2] / "adapters/reference/image-part-count"


class AdmissionBoundary:
    """Captures the kit's commands at the provider interface."""

    def __init__(self):
        self.inputs = {}
        self.controls = []

    def request(self, method, path, data, media):
        return 415, {"error": {"code": "unsupported_media_type"}}

    def job_count(self):
        return 0

    def upload(self, data, media):
        input_id = str(len(self.inputs))
        self.inputs[input_id] = (data, media)
        return 201, input_id

    def submit(self, target, chosen, parameters, key):
        if key.startswith("conformance-valid-control-"):
            self.controls.append((self.inputs[chosen["image"][0]], parameters))
            return 201, {"job_id": "control"}
        return 422, {"error": {"code": "invalid_input"}}

    def wait(self, job_id):
        pass


class PngTruecolorTests(unittest.TestCase):
    def setUp(self):
        self.target = checks.load_target(
            REFERENCE, "ref.image-part-count@1.0", "ref.image-to-parts-count", "1.0",
            "test.python-cpu@1.0", "cpu-ref",
        )
        self.role = self.target.input_schema["properties"]["image"]
        self.role["x-representations"] = ["png_truecolor"]

    def test_installed_collector_generates_the_declared_truecolor_input(self):
        self.role["x-representations"].insert(0, "rgb")
        problems, _ = checks.inspect_declaration(self.target)
        self.assertEqual(problems, [])
        self.assertEqual(inputs.input_plan(self.target.input_schema),
                         [("image", "image/png", "png_truecolor")])
        with TemporaryDirectory() as root:
            path, capture, _ = _job_request(Path(root), self.target, False)
            role = json.loads(path.read_bytes())["inputs"]["image"][0]
            data = (path.parent / role["path"]).read_bytes()
            self.assertEqual(role["media_type"], "image/png")
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(data[25], 6)
            self.assertEqual(capture["image"][0][:2], ("image/png", len(data)))

    def test_opt_in_preserves_both_alpha_vectors_and_the_same_target_control(self):
        host = AdmissionBoundary()
        run = checks.Run(self.target, None, sys.executable, "undeclared_cpu_fallback")
        evidence = checks._admission_vectors(run, host)
        self.assertIn(("alpha_valid:rgb:image", 422), evidence["vectors"])
        self.assertIn(("alpha_valid:transparent:image", 422), evidence["vectors"])
        self.assertEqual(evidence["skipped"], [])
        ((data, media), parameters), = host.controls
        self.assertEqual((data[25], media, parameters["image_preparation"]),
                         (6, "image/png", "alpha_crop"))
