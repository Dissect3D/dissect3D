"""Core must start on Windows before installing a model or its runtime."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release import check_windows_imports


class WindowsImports(unittest.TestCase):
    @patch("release.subprocess.check_output")
    def test_clean_host_and_missing_runtime(self, dumpbin):
        engine = Path("dissect3d-engine.exe")
        system = b"    KERNEL32.dll\r\n    api-ms-win-core-synch-l1-2-0.dll\r\n"
        dumpbin.return_value = system
        check_windows_imports(engine)
        for dll in (b"VCRUNTIME140.dll", b"vcruntime140_1.DLL", b"MSVCP140.dll"):
            with self.subTest(dll=dll), self.assertRaisesRegex(ValueError, "crt-static"):
                dumpbin.return_value = system + b"    " + dll + b"\r\n"
                check_windows_imports(engine)
        dumpbin.return_value = b"no dependency table"
        with self.assertRaisesRegex(ValueError, "cannot verify"):
            check_windows_imports(engine)
