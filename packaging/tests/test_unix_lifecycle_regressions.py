"""Exercise the Unix lifecycle with private staged deployments and no Store access."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


LIFECYCLE = Path(__file__).resolve().parents[1] / "scripts/uninstall.sh"


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux required")
class UnixLifecycleRegressions(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.root = self.work / "data/dissect3d"
        self.env = {**os.environ, "HOME": str(self.work), "XDG_DATA_HOME": str(self.work / "data"),
                    "DISSECT3D_ADD_TO_PATH": "1"}
        self.env.pop("DISSECT3D_UPGRADE_FROM", None)

    def stage(self, version, compatible_previews="", managed=False):
        stage = self.work / version
        (stage / "bin").mkdir(parents=True)
        lifecycle = LIFECYCLE.read_text().replace("@COMPATIBLE_PREVIEW_VERSIONS@", compatible_previews)
        (stage / "uninstall.sh").write_text(lifecycle)
        for name in ("dissect3d", "dissect3d-engine", "dissect3d-worker-guardian", "dissect3d-maintenance"):
            binary = stage / "bin" / name
            managed_removal = ""
            if managed and name in ("dissect3d-engine", "dissect3d-maintenance"):
                mode = "default" if name == "dissect3d-engine" else "full"
                managed_removal = f"""
    --uninstall-data)
        [ "$2" = {mode} ] && [ "$4" = --yes ] || exit 1
        root=${{0%/bin/*}}
        inventory=$(sha256sum < "$root/.payload.inventory")
        identity=$(stat -c '%d:%i' "$3")
        echo "$2|$3" >> "$HOME/helper-calls"
        printf 'settled|%s|{version}|%s|%s' "$2" "${{inventory%% *}}" "$identity" > "$root/.maintenance.pending"
        ;;
"""
            binary.write_text(f"""#!/bin/sh
case "$1" in
    --version) echo '{name} {version}' ;;
    --verify-packaged-deployment) test -f "${{0%/*}}/catalog-pin.json" ;;
    {managed_removal}
    *) exit 1 ;;
esac
""")
            binary.chmod(0o755)
        (stage / "bin/catalog-pin.json").write_text("fixture")
        return stage

    def invoke(self, script, *args, succeeds=True, env=None):
        result = subprocess.run(["sh", script, *args], env=self.env if env is None else env,
                                capture_output=True, text=True, timeout=40)
        self.assertEqual(result.returncode == 0, succeeds, result.stderr)
        return result

    def install(self, stage, **kwargs):
        return self.invoke(stage / "uninstall.sh", "--install-staged", stage, stage.name, "install_script", **kwargs)

    def test_repair_replaces_damaged_owned_file_and_preserves_unknown_file(self):
        stage = self.stage("0.1.0")
        self.install(stage)
        owned = self.root / "bin/dissect3d"
        owned.write_text("damaged")
        unknown = self.root / "bin/other"
        unknown.write_text("preserve")
        result = self.install(stage, succeeds=False)
        self.assertIn("bin/other", result.stderr)
        self.assertEqual(unknown.read_text(), "preserve")
        self.assertEqual(owned.read_text(), "damaged")
        unknown.unlink()
        self.install(stage)
        self.assertEqual(owned.read_bytes(), (stage / "bin/dissect3d").read_bytes())

    def test_interrupted_removal_resumes_before_and_after_helper_removal(self):
        stage = self.stage("0.1.0")
        self.install(stage)
        helper = self.root / "uninstall.sh"
        pending = self.root / ".maintenance.pending"
        inventory = self.root / ".payload.inventory"
        path = self.work / "rm"
        real_rm = shutil.which("rm")
        path.write_text(f"""#!/bin/sh
if [ "${{2:-}}" = "$INTERRUPT_PATH" ]; then
    kill -TERM "$PPID"
    exit 1
fi
exec '{real_rm}' "$@"
""")
        path.chmod(0o755)
        env = {**self.env, "PATH": f"{self.work}:{self.env['PATH']}"}
        self.invoke(helper, succeeds=False, env={**env, "INTERRUPT_PATH": str(helper)})
        self.assertTrue(helper.exists())
        self.assertTrue(pending.read_text().startswith("uninstall-complete|"))
        self.assertFalse((self.root / "install.json").exists())
        self.invoke(helper, succeeds=False, env={**env, "INTERRUPT_PATH": str(pending)})
        self.assertFalse(helper.exists())
        self.assertFalse(inventory.exists())
        self.assertTrue(pending.exists())
        self.install(stage)
        self.assertFalse(pending.exists())
        original_dir = self.root / "bin/unrelated"
        original_dir.mkdir()
        self.invoke(helper)
        self.assertTrue(original_dir.exists())
        self.assertFalse(helper.exists())

    def test_preview_upgrade_requires_explicit_source_and_approved_compatibility(self):
        preview = self.stage("0.1.0-rc.2")
        stable = self.stage("0.1.0", compatible_previews="0.1.0-rc.1,0.1.0-rc.2")
        unapproved = self.stage("0.2.0")
        self.install(preview)
        self.install(stable, succeeds=False)
        wrong = {**self.env, "DISSECT3D_UPGRADE_FROM": "0.1.0-rc.1"}
        self.install(stable, succeeds=False, env=wrong)
        explicit = {**self.env, "DISSECT3D_UPGRADE_FROM": preview.name}
        self.install(unapproved, succeeds=False, env=explicit)
        retained = self.root / "engine/result"
        retained.parent.mkdir()
        retained.write_text("preserve")
        self.install(stable, env=explicit)
        self.assertEqual(retained.read_text(), "preserve")
        newer_preview = self.stage("0.2.0-rc.1")
        self.install(newer_preview, succeeds=False)
        self.assertIn('"version": "0.1.0"', (self.root / "install.json").read_text())

    def test_managed_removal_verifies_helper_and_resumes_settled_handoff(self):
        stage = self.stage("0.1.0", managed=True)
        self.install(stage)
        helper = self.root / "uninstall.sh"
        data = self.work / "selected-data"
        other_data = self.work / "other-data"
        data.mkdir(mode=0o700)
        other_data.mkdir(mode=0o700)
        engine = self.root / "bin/dissect3d-engine"
        engine.write_text("damaged")
        self.invoke(helper, "--reclaim", data, "--yes", succeeds=False)
        self.assertFalse((self.work / "helper-calls").exists())
        self.install(stage)
        cli = self.root / "bin/dissect3d"
        cli.unlink()
        self.invoke(helper, "--reclaim", data, "--yes", succeeds=False)
        self.assertFalse((self.work / "helper-calls").exists())
        self.install(stage)
        subprocess.run([engine, "--uninstall-data", "default", data, "--yes"],
                       env=self.env, check=True, timeout=40)
        engine.unlink()
        pending = self.root / ".maintenance.pending"
        marker = pending.read_text()
        pending.write_text(marker + "\n")
        self.invoke(helper, "--reclaim", data, "--yes", succeeds=False)
        pending.write_text(marker)
        self.invoke(helper, "--reclaim", other_data, "--yes", succeeds=False)
        self.invoke(helper, "--purge", data, "--confirm-full", succeeds=False)
        self.invoke(helper, succeeds=False)
        self.assertTrue(helper.exists())
        self.invoke(helper, "--reclaim", data, "--yes")
        self.assertFalse(helper.exists())
        self.assertEqual((self.work / "helper-calls").read_text().splitlines(), [f"default|{data}"])

    def test_full_removal_uses_independent_helper_with_a_damaged_engine(self):
        stage = self.stage("0.1.0", managed=True)
        self.install(stage)
        data = self.work / "selected-data"
        data.mkdir(mode=0o700)
        (self.root / "bin/dissect3d-engine").write_text("damaged")
        self.invoke(self.root / "uninstall.sh", "--purge", data, "--confirm-full")
        self.assertEqual((self.work / "helper-calls").read_text().splitlines(), [f"full|{data}"])
        self.assertFalse((self.root / ".maintenance.pending").exists())

    def test_unrecognized_inventory_path_and_writable_directories_are_refused(self):
        stage = self.stage("0.1.0")
        self.install(stage)
        helper = self.root / "uninstall.sh"
        inventory = self.root / ".payload.inventory"
        original = inventory.read_text()
        inventory.write_text(original + "0" * 64 + " bin/../other\n")
        self.assertIn("unrecognized payload inventory", self.invoke(helper, succeeds=False).stderr)
        inventory.write_text(original)
        (self.root / "bin").chmod(0o1777)
        self.assertIn("directory must not be writable", self.invoke(helper, succeeds=False).stderr)
        self.assertTrue((self.root / "install.json").exists())
