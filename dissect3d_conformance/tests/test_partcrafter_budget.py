"""Bound the PartCrafter collector without changing unrelated selections."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dissect3d_conformance import qualify
from dissect3d_conformance.production_admission import AdmissionVectors


class QualificationBudgetTests(unittest.TestCase):
    def setUp(self):
        self.target = SimpleNamespace(
            support_ref="partcrafter.object@1.0", task_id="partcrafter.object", task_version="1.0",
            runtime_ref="partcrafter.win-cuda@1.0", variant="cuda-fp16",
            input_schema={}, default_parameters=dict,
        )

    def test_cli_and_api_jobs_use_the_same_partcrafter_budget(self):
        vectors = AdmissionVectors(None, None, "creator", True)
        with patch.object(vectors, "request") as request:
            vectors.submit(self.target, {}, {}, "qualification-valid")
            api = json.loads(request.call_args.args[2])
        with TemporaryDirectory() as directory, patch.object(qualify.inputs, "input_plan", return_value=[]), \
                patch.object(qualify.checks, "_request", return_value=({}, {})):
            path, _, _ = qualify._job_request(Path(directory), self.target, True)
            cli = json.loads(path.read_bytes())
        self.assertEqual(cli["execution"], {"timeout_ms": 1_800_000})
        self.assertEqual(api["execution"], cli["execution"])

    def test_whole_run_covers_preparation_four_jobs_and_overhead(self):
        self.assertEqual(qualify.qualification_seconds(self.target), 1_800 + 4 * 1_800 + 600)

    def test_other_selections_keep_the_original_limits(self):
        for field in ("support_ref", "task_id", "task_version", "runtime_ref", "variant"):
            with self.subTest(field=field), patch.object(self.target, field, "other"):
                self.assertEqual(qualify.execution_seconds(self.target), 120)
                self.assertEqual(qualify.qualification_seconds(self.target), 2_400)
