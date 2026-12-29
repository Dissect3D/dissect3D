"""Inspect independent clean-host observations against a downloaded draft."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release import ROOT, add_integration_notices, compatible_previews, write_unix_lifecycle


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate observation key")
    return dict(items)


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


class ReleaseStaging(unittest.TestCase):
    def test_preview_allowlist_is_bound_to_exact_stable_release(self):
        self.assertEqual(compatible_previews("0.1.0-rc.1", []), "")
        for version, previews in (
                ("0.1.0-rc.1", ["0.1.0-rc.1"]),
                ("0.1.0", ["0.0.9-rc.1"]),
                ("0.1.0", ["0.1.0-rc.01"]),
                ("0.1.0", ["0.1.0-rc.1", "0.1.0-rc.1"]),
                ("0.1.0", ["0.1.0-rc.1\nother=value"]),
                ("0.1.0", "0.1.0-rc.1")):
            with self.subTest(version=version, previews=previews), self.assertRaises(ValueError):
                compatible_previews(version, previews)
        with tempfile.TemporaryDirectory() as work:
            lifecycle = Path(work) / "uninstall.sh"
            write_unix_lifecycle(lifecycle, "0.1.0", "0.1.0-rc.1,0.1.0-rc.2")
            self.assertIn("compatible_previews='0.1.0-rc.1,0.1.0-rc.2'", lifecycle.read_text(encoding="utf-8"))
            self.assertNotIn("@COMPATIBLE_PREVIEW_VERSIONS@", lifecycle.read_text(encoding="utf-8"))

    def test_partcrafter_notice_records_exact_overlay_redistribution_provenance(self):
        package = read(ROOT / "adapters/partcrafter/packaging/runtime-lock.json")["local_package"]
        with tempfile.TemporaryDirectory() as work:
            notices = Path(work)
            add_integration_notices(notices, [{"ref": "other@1.0"}])
            self.assertFalse(list(notices.iterdir()))
            add_integration_notices(notices, [{"ref": "partcrafter.win-cuda@1.0"}])
            third_party = (notices / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
            for item in [package["redist_evidence"], *package["app_local_crt"]]:
                self.assertIn(f'{item["sha256"]}  {item["filename"]}', third_party.splitlines())


class NativePackage(unittest.TestCase):
    def setUp(self):
        directory = os.environ.get("D3D_TEST_STABLE_DIR")
        observations = os.environ.get("D3D_11A_OBSERVATIONS")
        if not directory and not observations:
            self.skipTest("qualification requires a downloaded draft and independent native observations")
        self.assertTrue(directory and observations, "incomplete native qualification inputs")
        self.root = Path(directory)
        self.obs = read(Path(observations))
        self.host = self.obs["host"]
        self.target = {"windows": "windows-x86_64", "hyper-v": "windows-x86_64",
                       "macos": "macos-arm64", "linux": "linux-x86_64"}[self.host]
        self.manifest = read(self.root / "release-manifest.json")
        self.version = self.manifest["version"]
        self.assertEqual(self.manifest["channel"], "stable")
        self.assertRegex(self.version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertRegex(self.obs["revision"], r"^[0-9a-f]{40}$")
        self.assertTrue(self.obs["os_build"])
        self.assertIs(self.obs["provenance_verified"], True)

    def test_final_bytes_and_native_layout(self):
        windows = self.target.startswith("windows")
        linux = self.host == "linux"
        entry = self.manifest["artifacts"][self.target]["archive" if linux else "installer"]
        name = (f"Dissect3DSetup-{self.version}-x86_64.exe" if windows else
                f"dissect3d-{self.version}-{self.target}." + ("tar.gz" if linux else "pkg"))
        self.assertEqual(entry["url"], "https://github.com/Dissect3D/dissect3D/releases/download/"
                         f"v{self.version}/{name}")
        self.assertEqual(entry["sha256"], self.obs["artifact"])
        self.assertEqual(sha(self.root / name), self.obs["artifact"])
        if self.host == "macos":
            self.assertIs(self.obs["notarized"], True)
        expected = {"catalog-pin.json", "catalog/index.json", "notices/LICENSE", "notices/NOTICE",
                    "notices/THIRD_PARTY_NOTICES"}
        binaries = {"dissect3d", "dissect3d-engine", "dissect3d-maintenance"}
        expected |= ({name + ".exe" for name in binaries} if windows else
                     binaries | {"dissect3d-worker-guardian"})
        staged = self.obs["staged_bin"]
        self.assertTrue(expected <= staged.keys())
        for key, value in staged.items():
            self.assertRegex(value, r"^[0-9a-f]{64}$")
            if key not in expected:
                self.assertEqual(key, "catalog/blobs/sha256/" + value)
        for route in (["script"] if linux else ["gui", "script"]):
            row = self.obs["cases"][route + ".install"]
            self.assertEqual(row["installed_bin"], staged)
            self.assertEqual(row["artifact"], entry["sha256"])
            self.assertIs(row["publisher_verified"], True)
            self.assertEqual(row["receipt"]["version"], self.version)
            self.assertEqual(row["offline_version"], self.version)
            self.assertEqual(row["discovered_bin"], row["relative_bin"])
            self.assertEqual((row["exit"], row["verify_exit"]), (0, 0))
            self.assertIs(row["elevated"], False)

    def test_no_mutation_on_invalid_input_and_exact_retry(self):
        for name in ("traversal", "foreign_collision", "damaged_payload"):
            row = self.obs["cases"][name]
            self.assertNotEqual(row["exit"], 0)
            for key in ("data", "profile", "foreign", "payload"):
                self.assertRegex(row["before"][key], r"^[0-9a-f]{64}$")
                self.assertEqual(row["before"][key], row["after"][key])
        for point in ("payload", "receipt"):
            row = self.obs["cases"]["interrupt." + point]
            self.assertNotEqual(row["exit"], 0)
            self.assertIs(row["startup_blocked"], True)
            self.assertEqual(row["retry_artifact"], self.obs["artifact"])
            self.assertEqual(row["retry_exit"], 0)
            self.assertEqual(row["installed_bin"], self.obs["staged_bin"])
            self.assertIs(row["pending_after_retry"], False)
