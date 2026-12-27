"""Verify an offline wheel build with setuptools available to the build Python."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile


class InstalledClientTests(unittest.TestCase):
    def test_install_wheel_without_checkout(self):
        package = Path(__file__).resolve().parents[1]
        checkout = package.parent
        scratch = checkout / "target"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="python-client-wheel-", dir=scratch) as temp:
            root = Path(temp)
            process_env = dict(os.environ, TEMP=temp, TMP=temp, TMPDIR=temp,
                               PIP_DISABLE_PIP_VERSION_CHECK="1")
            source = root / "source"
            shutil.copytree(
                package, source,
                ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build", "dist"),
            )
            subprocess.run(
                [sys.executable, "-B", "-m", "pip", "wheel", "--no-index", "--no-deps",
                 "--no-build-isolation", "--wheel-dir", str(root), str(source)],
                cwd=root, env=process_env, check=True, timeout=120,
            )
            wheels = list(root.glob("dissect3d_client-*-py3-none-any.whl"))
            self.assertEqual(len(wheels), 1)

            schema = "connection-handoff.schema.json"
            with ZipFile(wheels[0]) as wheel:
                self.assertIn("dissect3d_client/__init__.py", wheel.namelist())
                self.assertFalse(any("tests" in name.split("/") for name in wheel.namelist()))
                self.assertEqual(wheel.read(f"dissect3d_client/{schema}"),
                                 (package / schema).read_bytes())
                licenses = [name for name in wheel.namelist()
                            if name.endswith(".dist-info/licenses/LICENSE")]
                self.assertEqual(len(licenses), 1)
                self.assertEqual(wheel.read(licenses[0]), (checkout / "LICENSE").read_bytes())

            environment = root / "venv"
            subprocess.run([sys.executable, "-B", "-m", "venv", str(environment)],
                           cwd=root, env=process_env, check=True, timeout=120)
            interpreter = environment / (
                "Scripts/python.exe" if sys.platform == "win32" else "bin/python"
            )
            subprocess.run(
                [str(interpreter), "-I", "-B", "-m", "pip", "install",
                 "--no-index", str(wheels[0])],
                cwd=checkout.parent, env=process_env, check=True, timeout=120,
            )
            subprocess.run(
                [str(interpreter), "-I", "-B", "-c", """
from importlib.metadata import distribution
from importlib.resources import files
import json
from pathlib import Path
import sys

import dissect3d_client
from dissect3d_client import Client, encode_request

assert Path(dissect3d_client.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
assert not distribution("dissect3d-client").requires
assert callable(Client)
assert encode_request({"a": 1}) == b'{"a":1}'
schema = json.loads(files(dissect3d_client).joinpath("connection-handoff.schema.json")
                    .read_text(encoding="utf-8"))
assert schema["properties"]["connection_version"]["const"] == "1.0"
"""],
                cwd=checkout.parent, check=True, timeout=120,
            )
            if os.environ.get("DISSECT3D_TEST_CLI"):
                subprocess.run(
                    [str(interpreter), "-I", "-B", str(package / "tests" / "integration.py"),
                     os.environ["DISSECT3D_TEST_CLI"]],
                    cwd=checkout.parent, env=process_env, check=True, timeout=180,
                )


if __name__ == "__main__":
    unittest.main()
