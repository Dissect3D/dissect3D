import base64
import csv
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile


PACKAGING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGING))


class BundleTests(unittest.TestCase):
    def test_wheel_and_overlay_are_reproducible_and_disjoint(self):
        self.assertTrue((PACKAGING / "build_bundle.py").is_file())
        from build_bundle import write_overlay, write_wheel

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, host = root / "source", root / "host"
            source.mkdir()
            host.mkdir()
            (source / "partcrafter_object").mkdir()
            (source / "partcrafter_object/__init__.py").write_bytes(b"")
            for name in ("LICENSE", "LICENSE-TripoSG", "LICENSE-Apache-2.0", "NOTICE", "PROVENANCE.md"):
                (source / "partcrafter_object" / name).write_bytes(name.encode())
            (source / "partcrafter_adapter.py").write_bytes(b"class Adapter: pass\r\n")
            for name in ("__init__.py", "__main__.py", "context.py", "gate.py", "host.py", "protocol.py"):
                (host / name).write_bytes(name.encode())
            crt = {"msvcp140.dll": b"CRT", "vcomp140.dll": b"OpenMP"}
            notices = {"vc-redist.txt": b"Microsoft redistribution source evidence"}
            artifacts = []
            for repeat in ("one", "two"):
                directory = root / repeat
                directory.mkdir()
                wheel = write_wheel(directory, source)
                overlay = write_overlay(directory, source, host, crt, notices)
                artifacts.append([wheel.read_bytes(), overlay.read_bytes()])
            self.assertEqual(*artifacts)

            with ZipFile(wheel) as archive:
                self.assertEqual(archive.read("partcrafter_adapter.py"), b"class Adapter: pass\n")
                record = next(name for name in archive.namelist() if name.endswith(".dist-info/RECORD"))
                for name, digest, length in csv.reader(archive.read(record).decode().splitlines()):
                    if name == record:
                        self.assertEqual((digest, length), ("", ""))
                    else:
                        content = archive.read(name)
                        expected = base64.urlsafe_b64encode(sha256(content).digest()).rstrip(b"=")
                        self.assertEqual(digest, "sha256=" + expected.decode())
                        self.assertEqual(int(length), len(content))
                self.assertNotIn("partcrafter_object/__init__.py", archive.namelist())
            with ZipFile(overlay) as archive:
                self.assertEqual(archive.read("msvcp140.dll"), b"CRT")
                self.assertEqual(archive.read("vcomp140.dll"), b"OpenMP")
                prefix = "Lib/site-packages/"
                self.assertIn(prefix + "partcrafter_object/__init__.py", archive.namelist())
                self.assertIn(prefix + "dissect3d_adapter_host/host.py", archive.namelist())
                self.assertNotIn(prefix + "partcrafter_adapter.py", archive.namelist())

    def test_catalog_bytes_bind_the_exact_closure_and_legacy_output_validator(self):
        from build_bundle import assemble_catalog, CONFIG, identify

        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            archives = root / "archives"
            archives.mkdir()
            wheel = archives / "dissect3d_partcrafter-1.0-py3-none-any.whl"
            overlay = archives / "partcrafter-overlay-win-amd64.zip"
            wheel.write_bytes(b"adapter input")
            overlay.write_bytes(b"overlay input")
            catalogue = PACKAGING.parent / "catalog"
            lock = json.loads((PACKAGING / "runtime-lock.json").read_bytes())
            assets = json.loads((PACKAGING / "assets-lock.json").read_bytes())
            lock["local_package"] = {
                "host_closure_sha256": CONFIG["host-closure-sha256"],
                "adapter_sha256": "a" * 64,
                "artifacts": [identify(wheel), identify(overlay)],
            }
            for output in (root / "one", root / "two"):
                assemble_catalog(output, catalogue, lock, assets, archives, "https://example.invalid")
            self.assertEqual((root / "one/catalog-pin.json").read_bytes(),
                             (root / "two/catalog-pin.json").read_bytes())
            deployed = root / "one"
            pin = json.loads((deployed / "catalog-pin.json").read_bytes())
            data = (deployed / "catalog/index.json").read_bytes()
            self.assertEqual(pin["index"], {"sha256": sha256(data).hexdigest(), "byte_length": len(data)})
            for document in json.loads(data)["documents"]:
                blob = (deployed / "catalog/blobs/sha256" / document["sha256"]).read_bytes()
                self.assertEqual(sha256(blob).hexdigest(), document["sha256"])
                self.assertEqual(len(blob), document["byte_length"])
                if document["kind"] == "support":
                    task, = json.loads(blob)["tasks"]
                    self.assertEqual(task["validator"]["id"], "dissect3d.part_set.validator")
                    self.assertEqual(task["constraints"][0]["validator"],
                                     {"id": "dissect3d.png-alpha.opencv-4-11", "revision": "1"})
            with self.assertRaisesRegex(ValueError, "credential-free HTTPS"):
                assemble_catalog(root / "invalid", catalogue, lock, assets, archives,
                                 "https://example.invalid?token=value")
            wheel.unlink()
            with self.assertRaises(FileNotFoundError):
                assemble_catalog(root / "invalid", catalogue, lock, assets, archives,
                                 "https://example.invalid")
            wheel.write_bytes(b"changed adapter input")
            with self.assertRaisesRegex(ValueError, "artifact bytes do not match"):
                assemble_catalog(root / "invalid", catalogue, lock, assets, archives,
                                 "https://example.invalid")
            lock["interpreter"]["sha256"] = "b" * 64
            with self.assertRaisesRegex(ValueError, "interpreter archive and Python identity disagree"):
                assemble_catalog(root / "invalid", catalogue, lock, assets, archives,
                                 "https://example.invalid")
            lock["interpreter"]["sha256"] = lock["python_spec"]["sha256"]
            lock["runtime_wheels"][0]["role"] = "overlay"
            with self.assertRaisesRegex(ValueError, "evaluation closure must contain decode-only wheels"):
                assemble_catalog(root / "invalid", catalogue, lock, assets, archives,
                                 "https://example.invalid")
