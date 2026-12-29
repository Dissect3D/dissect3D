"""Exercise promotion offline. Only GitHub I/O and the checkout version are simulated."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import promote
from release import HOSTS, REPO, artifacts, assemble, digest


class Draft(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.version, self.revision = "0.1.0", "a"*40
        self.host = HOSTS[2]
        self.name = artifacts(self.version, [self.host])[self.host]
        (root / self.name).write_bytes(b"fixture")
        (root / "sbom.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "fixture"}]}))
        assemble(root, self.version, [self.host])
        self.files = {i: p for i, p in enumerate(root.iterdir(), start=1)}
        assets = {p.name: {"id": i, "sha256": digest(p)} for i, p in self.files.items()}
        self.draft = {"id": 42, "draft": True, "tag_name": "v0.1.0", "prerelease": False,
                      "assets": [{"state": "uploaded", "name": name, "id": a["id"],
                                  "digest": "sha256:" + a["sha256"]} for name, a in assets.items()]}
        evidence = dict(release_id=42, revision=self.revision, assets=assets, targets=[self.host],
                        rights_verified=True, shared_store_passed=True, isolation="verified",
                        native_ubuntu_verified=True, publishers_verified=True,
                        provenance_verified=True, scans_passed=True, origins_verified=True,
                        consumer_workflows_verified=True, clean_hosts_verified=True)
        raw = json.dumps(evidence)
        sha = hashlib.sha256(raw.encode()).hexdigest()
        self.env = dict(GITHUB_REPOSITORY=REPO, GITHUB_SHA=self.revision,
                        GITHUB_REF="refs/tags/v0.1.0", DRAFT_ID="42", DRY_RUN="true",
                        VERIFIED_EVIDENCE=raw, EXPECTED_EVIDENCE_SHA256=sha,
                        APPROVED_PACKET=json.dumps({**evidence, "evidence_sha256": sha}))
        self.verified, self.patches = [], []
        self.corrupt = False
        self.reject_provenance = False

    def gh(self, cmd, **kwargs):
        self.assertTrue(kwargs["check"])
        if cmd[1] == "attestation":
            self.assertIn(self.revision, cmd)
            self.assertIn(f"{REPO}/.github/workflows/release.yml", cmd)
            if self.reject_provenance:
                raise subprocess.CalledProcessError(1, cmd)
            self.verified.append(Path(cmd[3]).name)
        elif "PATCH" in cmd:
            self.patches.append(cmd)
        else:
            file = self.files[int(cmd[-1].split("/")[-1])]
            kwargs["stdout"].write(b"changed" if self.corrupt else file.read_bytes())

    def invoke(self):
        with patch.dict(os.environ, self.env), patch.object(promote.tomllib, "loads", return_value={
                "workspace": {"package": {"version": self.version}}}), patch.object(
                promote, "api", side_effect=lambda key: self.draft if key == "releases/42" else {"sha": self.revision}
        ), patch.object(promote.subprocess, "run", side_effect=self.gh):
            promote.main()

    def test_verifies_every_asset_without_publishing(self):
        self.invoke()
        self.assertCountEqual(self.verified, [p.name for p in self.files.values()])
        self.assertFalse(self.patches)

    def test_changed_asset_or_failed_provenance_never_publishes(self):
        self.env["DRY_RUN"] = "false"
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, "download mismatch"):
            self.invoke()
        self.corrupt, self.reject_provenance = False, True
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke()
        self.assertFalse(self.patches)

    def test_replaced_id_wrong_evidence_and_moved_tag_fail_closed(self):
        self.env["DRY_RUN"] = "false"
        self.draft["assets"][0]["id"] += 100
        with self.assertRaisesRegex(ValueError, "asset set changed"):
            self.invoke()
        self.draft["tag_name"] = "v0.2.0"
        with self.assertRaisesRegex(ValueError, "wrong release"):
            self.invoke()
        self.env["VERIFIED_EVIDENCE"] += " "
        with self.assertRaisesRegex(ValueError, "wrong qualification evidence"):
            self.invoke()
        self.assertFalse(self.patches)
