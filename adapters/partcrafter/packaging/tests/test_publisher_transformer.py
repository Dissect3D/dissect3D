from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


PACKAGING = Path(__file__).resolve().parents[1]
ADAPTER = PACKAGING.parent
BACKEND_PATH = "partcrafter_object/models/transformers/partcrafter_transformer.py"
MODULE = "partcrafter_object.models.transformers.partcrafter_transformer"
REVISION = "3d773bf02fad51c7ab31a5615573fec93b287b30"
DIGEST = "34f383d87380a32e5b7e4c54662ca307ae5950af1ed8f3dc6374b4ff8dc493c8"
PUBLISHER_URI = (
    f"https://raw.githubusercontent.com/wgsxm/PartCrafter/{REVISION}"
    "/src/models/transformers/partcrafter_transformer.py"
)
sys.path.insert(0, str(PACKAGING))


class PublisherTransformerTests(unittest.TestCase):
    def test_disputed_source_is_excluded_even_if_present_in_bundle_input(self):
        from build_bundle import write_overlay, write_wheel

        self.assertFalse((ADAPTER / BACKEND_PATH).exists(), "publisher source is in the checkout")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            backend = source / "partcrafter_object"
            sentinel = source / BACKEND_PATH
            sentinel.parent.mkdir(parents=True)
            sentinel.write_text("PUBLISHER_BYTES_MUST_STAY_LOCAL = True\n", encoding="utf-8")
            sentinel.with_name("PARTCRAFTER_TRANSFORMER.py").write_bytes(b"same Windows path")
            (source / "partcrafter_adapter.py").write_text("class Adapter: pass\n", encoding="utf-8")
            (backend / "__init__.py").write_bytes(b"")
            for name in ("LICENSE", "LICENSE-TripoSG", "LICENSE-Apache-2.0", "NOTICE", "PROVENANCE.md"):
                (backend / name).write_bytes(b"fixture")
            host = PACKAGING / "bytes_only" / "dissect3d_adapter_host"
            crt = {"msvcp140.dll": b"CRT", "vcomp140.dll": b"OpenMP"}
            for archive_path in (write_wheel(root, source), write_overlay(root, source, host, crt, {})):
                with ZipFile(archive_path) as archive:
                    self.assertFalse(any(name.lower().endswith("/partcrafter_transformer.py")
                                         for name in archive.namelist()))

    def test_catalog_declares_raw_publisher_component_separately_from_maintainer_archives(self):
        from build_bundle import assemble_catalog, identify

        lock = json.loads((PACKAGING / "runtime-lock.json").read_bytes())
        assets = json.loads((PACKAGING / "assets-lock.json").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive_dir = root / "archives"
            archive_dir.mkdir()
            for artifact in lock["local_package"]["artifacts"]:
                path = archive_dir / artifact["filename"]
                path.write_bytes(b"maintainer fixture")
                artifact.update(identify(path))
            catalog = root / "deployment"
            assemble_catalog(catalog, ADAPTER / "catalog", lock, assets, archive_dir,
                             "https://example.invalid")
            index = json.loads((catalog / "catalog/index.json").read_bytes())
            runtime_entry = next(row for row in index["documents"] if row["kind"] == "runtime")
            runtime = json.loads((catalog / "catalog/blobs/sha256" / runtime_entry["sha256"]).read_bytes())
            component, = [row for row in runtime["realization"]["components"]
                          if row["role"] == "python_module"]
            self.assertEqual(component["name"], MODULE)
            self.assertEqual(component["filename"], "partcrafter_transformer.py")
            self.assertEqual(component["version"], REVISION)
            self.assertEqual(component["byte_length"], 45_772)
            self.assertEqual(component["sha256"], DIGEST)
            self.assertEqual(component["source_uri"], PUBLISHER_URI)
            right, = [row for row in runtime["rights"] if row["id"] == component["license_id"]]
            self.assertEqual(right["component_ids"], [MODULE])
            self.assertEqual(right["distribution"], "unknown")
            self.assertIn("Tencent Hunyuan Community License Agreement", right["license"])
            self.assertTrue(right["access_prerequisites"])
            self.assertTrue(right["notices"])

    def test_maintainer_url_verification_checks_only_maintainer_archives(self):
        from build_bundle import digest, verify_published_inputs

        lock = json.loads((PACKAGING / "runtime-lock.json").read_bytes())
        manifest = lock["local_package"]
        archive_bytes = b"maintainer fixture"
        for artifact in manifest["artifacts"]:
            artifact.update(byte_length=len(archive_bytes), sha256=digest(archive_bytes))

        origin = "https://example.invalid"
        checked = []

        def get_archive(url, timeout):
            checked.append(url)
            stream = BytesIO(archive_bytes)
            stream.geturl = lambda: url
            return stream

        with patch("build_bundle.urlopen", side_effect=get_archive):
            verify_published_inputs(origin, manifest)
        self.assertEqual(checked, [origin + "/" + row["filename"] for row in manifest["artifacts"]])
        self.assertNotIn(PUBLISHER_URI, checked)
