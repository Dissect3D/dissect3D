"""Complete Unix removal from the original helper after the installed copy is gone."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

LIFECYCLE = Path(__file__).resolve().parents[1] / "scripts/uninstall.sh"


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux required")
class UnixTerminalUninstallRecovery(unittest.TestCase):
    def test_original_helper_finishes_interrupted_removal_without_reinstall(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            root = work / "data/dissect3d"
            root.mkdir(parents=True)
            retained = root / "engine"
            retained.mkdir()
            lock = root / ".maintenance.lock"
            lock.touch(mode=0o600)
            marker = root / ".maintenance.pending"
            trusted = shutil.copyfile(LIFECYCLE, work / "uninstall.sh")
            unrelated = work / "different-uninstall.sh"
            unrelated.write_bytes(trusted.read_bytes() + b"\n# different package\n")
            identity = retained.stat()
            root_identity = f"{identity.st_dev}:{identity.st_ino}"
            digest = hashlib.sha256(trusted.read_bytes()).hexdigest()
            marker.write_text(f"uninstall-complete|default|{root_identity}|{'0' * 64}|{digest}\n")
            env = {**os.environ, "HOME": temp, "XDG_DATA_HOME": str(root.parent)}
            arguments = ["--reclaim", retained, "--yes"]

            wrong_scope = subprocess.run(
                ["sh", trusted], env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(wrong_scope.returncode, 0)
            self.assertTrue(marker.exists())
            wrong_helper = subprocess.run(
                ["sh", unrelated, *arguments], env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(wrong_helper.returncode, 0)
            self.assertIn("same verified package", wrong_helper.stderr)
            self.assertTrue(marker.exists())

            result = subprocess.run(
                ["sh", trusted, *arguments], env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())
            self.assertEqual(set(root.iterdir()), {retained, lock})
