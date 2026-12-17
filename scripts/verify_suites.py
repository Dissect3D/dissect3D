"""Count executed cases in the public verification scripts."""

import argparse
import re
import sys
import unittest
from pathlib import Path


class VerificationResult(unittest.TextTestResult):
    successful_cases = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.successful_cases += 1


def python_suite(directory):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    try:
        suite = unittest.defaultTestLoader.discover(directory)
    except ImportError as exc:
        print(f"cannot discover Python tests: {exc}")
        return 1
    if suite.countTestCases() == 0:
        print(f"no Python tests collected in {directory}")
        return 1
    result = unittest.TextTestRunner(verbosity=2, resultclass=VerificationResult).run(suite)
    if not result.successful_cases:
        print("no Python test cases passed")
    return int(not result.wasSuccessful() or not result.successful_cases)


def rust_summary():
    totals = [0, 0, 0]
    for line in sys.stdin:
        match = re.match(r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;", line)
        if match:
            for index, count in enumerate(match.groups()):
                totals[index] += int(count)
    passed, failed, ignored = totals
    print(f"Rust cases: {passed} passed, {failed} failed, {ignored} ignored")
    if passed + failed == 0:
        print("no Rust tests executed")
    return int(passed + failed == 0 or failed != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("python").add_argument("directory")
    commands.add_parser("rust-summary")
    arguments = parser.parse_args()
    sys.exit(python_suite(arguments.directory) if arguments.command == "python" else rust_summary())
