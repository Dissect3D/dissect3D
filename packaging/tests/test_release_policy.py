"""Offline controls. No credentials or externally supplied approval are used."""
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release import HOSTS, WINDOWS, artifacts, assemble, eligible, inventory, read


class Policy(unittest.TestCase):
    def test_scope_cannot_expand_or_change_after_approval(self):
        for targets in (WINDOWS, WINDOWS[:1], WINDOWS[1:], HOSTS[1:2], HOSTS[2:]):
            name = next(iter(artifacts("0.1.0", [HOSTS[0] if targets[0] in WINDOWS else targets[0]]).values()))
            approved = dict(targets=targets, rights_verified=True, shared_store_passed=True,
                            native_ubuntu_verified=True, os_build_verified=True, omitted_routes_blocked=True,
                            isolation="verified", release_id=3, revision="a"*40, evidence_sha256="b"*64,
                            windows_10_sha256="c"*64, windows_11_sha256="c"*64,
                            assets={name: {"id": 4, "sha256": "c"*64}})
            self.assertEqual(eligible(approved, deepcopy(approved)), targets)
            for field, value in approved.items():
                altered = deepcopy(approved)
                altered[field] = False if value is True else None
                self.assertEqual(eligible(approved, altered), [], field)
            for key in ("id", "sha256"):
                altered = deepcopy(approved)
                altered["assets"][name][key] = "unapproved"
                self.assertEqual(eligible(approved, altered), [])
            for field in ("rights_verified", "shared_store_passed",
                          *(["native_ubuntu_verified"] if HOSTS[2] in targets else []),
                          *(["omitted_routes_blocked", "os_build_verified"] if targets[0] in WINDOWS else [])):
                failed = {**approved, field: False}
                self.assertEqual(eligible(failed, failed), [])

    def test_final_bytes_and_omitted_targets(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts = [HOSTS[2]]
            name = artifacts("0.1.0", hosts)[hosts[0]]
            (root / name).write_bytes(b"linux fixture")
            (root / "sbom.cdx.json").write_text(json.dumps({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "fixture"}]}))
            assemble(root, "0.1.0", hosts)
            self.assertEqual(set(read(root / "release-manifest.json")["artifacts"]), set(hosts))
            self.assertFalse((root / "install.ps1").exists())
            sums = inventory(root, "0.1.0", hosts)
            self.assertEqual(sums.encode(), (root / "SHA256SUMS").read_bytes())
            (root / "install.sh").write_bytes(b"modified")
            self.assertNotEqual(inventory(root, "0.1.0", hosts), sums)
            (root / "other").touch()
            with self.assertRaises(ValueError):
                inventory(root, "0.1.0", hosts)
            (root / "other").unlink()
            (root / name).write_bytes(b"modified")
            with self.assertRaises(ValueError):
                inventory(root, "0.1.0", hosts)

    def test_version_constraints(self):
        for version in ("0.1.0-dev", "01.0.0", "1.2", "0.1.0-rc.0", "0.1.0+other"):
            with self.assertRaises(ValueError):
                artifacts(version, HOSTS)
        self.assertEqual(len(artifacts("0.1.0-rc.1", HOSTS)), 3)
