"""Keep project notices separate from inherited adapter terms."""
from email.parser import BytesParser
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile

PACKAGING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGING))
from build_bundle import PROJECT_ROOT, SITE_PACKAGES, write_overlay, write_wheel


class LicensePayload(unittest.TestCase):
    def test_project_and_inherited_notices(self):
        source = PACKAGING.parent
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            host = PACKAGING / "bytes_only/dissect3d_adapter_host"
            crt = {"msvcp140.dll": b"fixture", "vcomp140.dll": b"fixture"}
            with ZipFile(write_wheel(out, source)) as wheel, ZipFile(write_overlay(out, source, host, crt, {})) as overlay:
                metadata = next(p for p in wheel.namelist() if p.endswith(".dist-info/METADATA"))
                fields = BytesParser().parsebytes(wheel.read(metadata))
                self.assertEqual(fields["License-Expression"], "Apache-2.0")
                self.assertEqual(fields.get_all("License-File"), ["LICENSE", "NOTICE"])
                for name in ("LICENSE", "NOTICE"):
                    expected = (PROJECT_ROOT / name).read_bytes()
                    self.assertEqual(wheel.read(metadata.replace("METADATA", "licenses/" + name)), expected)
                    self.assertEqual(overlay.read("dissect3d-notices/" + name), expected)
                    self.assertEqual((PROJECT_ROOT / "dissect3d_client" / name).read_bytes(), expected)
                self.assertIn(b"MIT License", overlay.read("dissect3d-notices/NOTICE"))
                self.assertIn(b"MIT License", overlay.read(SITE_PACKAGES + "partcrafter_object/LICENSE"))
