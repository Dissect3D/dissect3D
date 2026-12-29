"""Exercise both generated PartCrafter declarations through release review."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

PACKAGING = Path(__file__).resolve().parents[1]
MODEL = PACKAGING.parent / "adapters/partcrafter/packaging"
sys.path[:0] = [str(PACKAGING), str(MODEL)]
from build_bundle import assemble_catalog, identify
from review import check_partcrafter_notice
from release import add_integration_notices


class LicenseConsent(unittest.TestCase):
    def test_only_partcrafter_delivery_adds_legal_text_once(self):
        with tempfile.TemporaryDirectory() as directory:
            notices = Path(directory)
            for name in ("NOTICE", "THIRD_PARTY_NOTICES"):
                (notices / name).write_bytes(b"original")
            add_integration_notices(notices, [{"ref": "another.model@1.0"}])
            self.assertEqual((notices / "NOTICE").read_bytes(), b"original")
            self.assertEqual((notices / "THIRD_PARTY_NOTICES").read_bytes(), b"original")
            add_integration_notices(notices, [{"ref": "partcrafter.object@1.0"},
                                              {"ref": "partcrafter.win-cuda@1.0"}])
            notice = (MODEL / "terms/Notice").read_bytes().strip()
            agreement = (MODEL / "terms/LICENSE-Tencent-Hunyuan.txt").read_bytes()
            self.assertIn(notice, agreement)
            package = json.loads((MODEL / "runtime-lock.json").read_bytes())["local_package"]
            provenance = (notices / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
            for item in [package["redist_evidence"], *package["app_local_crt"]]:
                self.assertIn(f'{item["sha256"]}  {item["filename"]}', provenance)
            self.assertIn(b"ACCEPTABLE USE POLICY", agreement)
            self.assertEqual((notices / "NOTICE").read_bytes().count(notice), 1)
            self.assertEqual((notices / "THIRD_PARTY_NOTICES").read_bytes().count(agreement), 1)

    def test_generated_notices_and_stale_catalog(self):
        lock = json.loads((MODEL / "runtime-lock.json").read_bytes())
        assets = json.loads((MODEL / "assets-lock.json").read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for artifact in lock["local_package"]["artifacts"]:
                file = root / artifact["filename"]
                file.write_bytes(b"test archive")
                artifact.update(identify(file))
            assemble_catalog(root / "deployment", MODEL.parent / "catalog", lock,
                             assets, root, "https://example.invalid")
            catalog = root / "deployment/catalog"
            index = json.loads((catalog / "index.json").read_bytes())
            covered = set()
            for doc in index["documents"]:
                if doc["kind"] not in ("support", "runtime"):
                    continue
                covered.add(doc["kind"])
                data = json.loads((catalog / "blobs/sha256" / doc["sha256"]).read_bytes())
                check_partcrafter_notice(data["rights"])
                text, = [s for r in data["rights"] for s in r["access_prerequisites"]
                         if s.startswith("Accept license: ")]
                for term in ("Tencent", "European Union", "outputs", "Commercial", "https://"):
                    self.assertIn(term, text)
            self.assertEqual(covered, {"support", "runtime"})
        for stale in ([], ["Accept license: older terms"]):
            with self.assertRaisesRegex(ValueError, "license notice"):
                check_partcrafter_notice([{"access_prerequisites": stale}])
