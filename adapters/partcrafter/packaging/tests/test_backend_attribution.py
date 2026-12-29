"""Verify the notices delivered with the copied inference modules."""
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile

PACKAGING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGING))
from build_bundle import SITE_PACKAGES, write_overlay


class BackendAttribution(unittest.TestCase):
    def test_overlay_keeps_diffusers_credits(self):
        with tempfile.TemporaryDirectory() as temp:
            path = write_overlay(
                Path(temp), PACKAGING.parent, PACKAGING / "bytes_only/dissect3d_adapter_host",
                {"msvcp140.dll": b"fixture", "vcomp140.dll": b"fixture"}, {},
            )
            with ZipFile(path) as overlay:
                prefix = SITE_PACKAGES + "partcrafter_object/"
                notice = overlay.read(prefix + "NOTICE").decode()
                self.assertIn(prefix + "LICENSE-Apache-2.0", overlay.namelist())
                for credit in ("Stability AI, Katherine Crowson", "TSAIL Team",
                               "Copyright 2024 The HuggingFace Team", "HunyuanDiT Authors"):
                    self.assertIn(credit, notice)
