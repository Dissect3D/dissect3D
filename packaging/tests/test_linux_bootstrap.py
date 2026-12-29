"""Run the actual bootstrap and archive lifecycle using local transport and fixture binaries."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64")
class LinuxBootstrap(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "data/dissect3d"
        self.env = {**os.environ, "HOME": str(self.work), "XDG_DATA_HOME": str(self.work / "data"),
                    "PATH": f"{self.work}:{os.environ['PATH']}", "DISSECT3D_ADD_TO_PATH": "1",
                    "DISSECT3D_VERSION": "0.1.0"}
        transport = self.work / "curl"
        transport.write_text("""#!/bin/sh
set -eu
while [ "$#" -gt 3 ]; do shift; done
[ "$2" = -o ]
cp "$HOME/${1##*/}" "$3"
""")
        transport.chmod(0o700)
        self.stage = self.work / "stage"
        binary = self.stage / "bin"
        binary.mkdir(parents=True)
        shutil.copy2(SCRIPTS / "uninstall.sh", self.stage)
        for name in ("dissect3d", "dissect3d-engine", "dissect3d-worker-guardian", "dissect3d-maintenance"):
            path = binary / name
            path.write_text(f"""#!/bin/sh
case "$1" in
    --version) echo '{name} 0.1.0' ;;
    --verify-packaged-deployment) test -f "${{0%/*}}/catalog-pin.json" ;;
    *) exit 1 ;;
esac
""")
            path.chmod(0o755)
        (binary / "catalog-pin.json").write_text("fixture")

    def publish_fixture(self, extra=None):
        archive = self.work / "dissect3d-0.1.0-linux-x86_64.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name in ("bin", "uninstall.sh"):
                tar.add(self.stage / name, arcname=name)
            if extra:
                tar.addfile(extra, io.BytesIO())
        entry = {"sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                 "url": "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.0/" + archive.name}
        doc = {"version": "0.1.0", "manifest_version": "1.0", "channel": "stable",
               "artifacts": {"linux-x86_64": {"archive": entry}}}
        (self.work / "release-manifest.json").write_text(json.dumps(doc))
        return archive

    def invoke(self, *args, success=False):
        result = subprocess.run(["sh", *args], env=self.env, capture_output=True, timeout=40)
        self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_install_repair_and_remove(self):
        import fcntl
        self.publish_fixture()
        install = SCRIPTS / "install.sh"
        remove = self.root / "uninstall.sh"
        self.invoke(install, success=True)
        self.assertTrue((self.work / ".local/bin/dissect3d").is_symlink())
        lock = self.root / ".maintenance.lock"
        with lock.open() as stream:
            fcntl.flock(stream, fcntl.LOCK_SH)
            self.invoke(install)
            self.invoke(remove)
        (self.root / "bin/dissect3d").unlink()
        self.invoke(install, success=True)
        self.assertTrue((self.root / "bin/dissect3d").is_file())
        foreign = self.root / "bin/other"
        foreign.write_text("preserve")
        self.invoke(remove)
        self.assertEqual(foreign.read_text(), "preserve")
        foreign.unlink()
        self.invoke(remove, "--purge-data")
        retained = self.root / "engine/data"
        retained.parent.mkdir()
        retained.write_text("preserve")
        self.invoke(remove, success=True)
        self.assertEqual(retained.read_text(), "preserve")
        self.assertTrue(lock.exists())
        self.assertFalse((self.root / "install.json").exists())
        self.assertFalse((self.work / ".local/bin/dissect3d").is_symlink())

    def test_invalid_archive_fails_before_installation(self):
        archive = self.publish_fixture()
        archive.write_bytes(b"changed")
        self.invoke(SCRIPTS / "install.sh")
        link = tarfile.TarInfo("bin/linked")
        link.type, link.linkname = tarfile.SYMTYPE, "../outside"
        for extra in (link, tarfile.TarInfo("bin/../outside"), tarfile.TarInfo("bin/dissect3d")):
            self.publish_fixture(extra)
            self.invoke(SCRIPTS / "install.sh")
            self.assertFalse(self.root.exists())
