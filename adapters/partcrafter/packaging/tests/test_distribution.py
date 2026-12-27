"""Inspect archives built from the real adapter and sealed host sources."""

from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile


PACKAGING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGING))


class DistributionTests(unittest.TestCase):
    def test_backend_notices_and_excluded_decoder(self):
        from build_bundle import DLLS, SITE_PACKAGES, write_overlay, write_wheel

        source = PACKAGING.parent
        host = PACKAGING / "bytes_only/dissect3d_adapter_host"
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            overlay = write_overlay(output, source, host, dict.fromkeys(DLLS, b"fixture"), {})
            with ZipFile(overlay) as archive:
                for name in ("LICENSE", "LICENSE-TripoSG", "LICENSE-Apache-2.0", "NOTICE", "PROVENANCE.md"):
                    contents = (source / "partcrafter_object" / name).read_text(encoding="utf-8")
                    self.assertTrue(contents.strip())
                    self.assertEqual(archive.read(SITE_PACKAGES + "partcrafter_object/" + name),
                                     contents.encode())
            for path in (overlay, write_wheel(output, source)):
                with ZipFile(path) as archive:
                    for name in archive.namelist():
                        self.assertNotIn("flashvdm", name.lower())
                        if name.endswith(".py"):
                            code = archive.read(name)
                            self.assertNotIn(b"FlashTripo2AttnProcessor2_0", code)
                            self.assertNotIn(b"set_flash_decoder", code)
