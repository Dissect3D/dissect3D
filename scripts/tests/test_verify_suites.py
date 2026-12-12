import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "verify_suites.py"


class VerificationSuites(unittest.TestCase):
    def run_suite(self, command, contents=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            if contents is not None:
                (root / "test_fixture.py").write_text(contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(SCRIPT), command, str(root)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_empty_python_suite_fails(self):
        result = self.run_suite("python")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("no Python tests collected", result.stdout)

    def test_missing_python_suite_fails(self):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "python", str(SCRIPT / "absent")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("cannot discover Python tests", result.stdout)

    def test_failing_python_case_fails(self):
        result = self.run_suite(
            "python",
            "import unittest\nclass Test(unittest.TestCase):\n"
            "    def test_fixture(self):\n        self.fail('deliberate failure')\n",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("deliberate failure", result.stderr)

    def test_passing_python_case_passes(self):
        result = self.run_suite(
            "python",
            "import unittest\nclass Test(unittest.TestCase):\n"
            "    def test_fixture(self):\n        self.assertTrue(True)\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ran 1 test", result.stderr)

    def test_class_and_module_fixture_skips_do_not_count_as_successes(self):
        fixtures = [
            "class Test(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise unittest.SkipTest('fixture unavailable')\n"
            "    def test_fixture(self): pass\n",
            "def setUpModule(): raise unittest.SkipTest('fixture unavailable')\n"
            "class Test(unittest.TestCase):\n    def test_fixture(self): pass\n",
        ]
        for skipped in fixtures:
            with self.subTest(skipped=skipped.splitlines()[0]):
                result = self.run_suite("python", "import unittest\n" + skipped)
                self.assertEqual(result.returncode, 1, result.stderr)

    def test_one_success_with_class_fixture_skip_passes(self):
        result = self.run_suite(
            "python",
            "import unittest\n"
            "class Skipped(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls): raise unittest.SkipTest('fixture unavailable')\n"
            "    def test_fixture(self): pass\n"
            "class Executed(unittest.TestCase):\n"
            "    def test_fixture(self): pass\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rust_graph_requires_at_least_one_executed_case(self):
        for passed, ignored in [(0, 0), (0, 1), (1, 1)]:
            with self.subTest(passed=passed, ignored=ignored):
                result = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "rust-summary"],
                    input=f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out\n",
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, int(passed == 0), result.stderr)
                self.assertIn(f"{passed} passed, 0 failed, {ignored} ignored", result.stdout)
