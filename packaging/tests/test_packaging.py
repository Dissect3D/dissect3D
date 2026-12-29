"""Static and structural checks for Dissect3D per-user packaging and release workflow."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


class PackagingContractTests(unittest.TestCase):
    def test_inno_setup_enforces_per_user_non_disruptive_lock(self):
        iss = (ROOT / "packaging/windows/dissect3d.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequired=lowest", iss)
        self.assertIn("DefaultDirName={localappdata}\\Dissect3D", iss)
        self.assertIn("CloseApplications=no", iss)
        self.assertIn("RestartApplications=no", iss)
        self.assertIn("SignedUninstaller=yes", iss)
        self.assertIn(".maintenance.lock", iss)
        self.assertIn("LockFileEx", iss)
        self.assertIn("install.json", iss)

    def test_windows_install_script_verifies_hash_signature_and_deployment(self):
        ps1 = (ROOT / "packaging/scripts/install.ps1").read_text(encoding="utf-8")
        self.assertIn("https://dissect3d.com/releases/stable/release-manifest.json", ps1)
        self.assertIn("Get-FileHash", ps1)
        self.assertIn("Get-AuthenticodeSignature", ps1)
        self.assertIn("/INSTALLSOURCE=install_script", ps1)
        self.assertIn("Assert-Dissect3DSigner $setupPath", ps1)
        self.assertIn("--verify-packaged-deployment", (ROOT / "packaging/windows/dissect3d.iss").read_text())

    def test_unix_install_and_uninstall_scripts_are_per_user_and_lock_aware(self):
        install_sh = (ROOT / "packaging/scripts/install.sh").read_text(encoding="utf-8")
        uninstall_sh = (ROOT / "packaging/scripts/uninstall.sh").read_text(encoding="utf-8")
        self.assertIn("https://dissect3d.com/releases/stable/release-manifest.json", install_sh)
        self.assertIn("--install-staged", install_sh)
        self.assertIn("--verify-packaged-deployment", uninstall_sh)
        self.assertNotIn("sudo ", install_sh)
        self.assertIn(".maintenance.lock", uninstall_sh)
        self.assertIn("--purge-data", uninstall_sh)
        self.assertNotIn("sudo ", uninstall_sh)

    def test_macos_pkg_builder_uses_user_domain_only(self):
        pkg_sh = (ROOT / "packaging/macos/build_pkg.sh").read_text(encoding="utf-8")
        self.assertIn('enable_anywhere="false"', pkg_sh)
        self.assertIn('enable_currentUserHome="true"', pkg_sh)
        self.assertIn('enable_localSystem="false"', pkg_sh)
        self.assertIn("--install-staged", pkg_sh)
        lifecycle = (ROOT / "packaging/scripts/uninstall.sh").read_text(encoding="utf-8")
        self.assertIn(".maintenance.lock", lifecycle)
        self.assertIn('zsystem flock -t 0.1 -f lockfd "$lock"', lifecycle)

    def test_release_workflow_uses_sha_pinned_actions_and_draft_promote_split(self):
        wf = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("permissions:\n  contents: read", wf)
        self.assertIn("persist-credentials: false", wf)
        self.assertIn("--draft", wf)
        self.assertIn("promote:", wf)
        self.assertIn("actions/attest-build-provenance@", wf)
        for match in re.finditer(r"uses:\s+([^@\s]+)@([^\s#]+)", wf):
            ref = match.group(2)
            self.assertRegex(ref, r"^[0-9a-f]{40}$", f"action not SHA-pinned: {match.group(0)}")


if __name__ == "__main__":
    unittest.main()
