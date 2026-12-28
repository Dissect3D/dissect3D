"""Load a hash-checked publisher transformer for source-checkout tests."""

import argparse
from hashlib import sha256
from importlib.abc import Loader, MetaPathFinder
from importlib.util import spec_from_loader
import json
from pathlib import Path
import sys
import unittest


class PublisherTransformer(MetaPathFinder, Loader):
    def __init__(self, path, pin):
        self.path = path.resolve()
        self.name = pin["name"]
        length = pin["byte_length"]
        with self.path.open("rb") as source:
            self.body = source.read(length + 1)
        if len(self.body) != length or sha256(self.body).hexdigest() != pin["sha256"]:
            raise ValueError("publisher transformer length or SHA-256 differs from the runtime lock")

    def find_spec(self, fullname, path=None, target=None):
        if fullname == self.name:
            return spec_from_loader(fullname, self, origin=str(self.path))
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(compile(self.body, str(self.path), "exec"), module.__dict__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transformer", required=True, type=Path,
                        help="exact publisher file or its SHA-256-named offline copy")
    parser.add_argument("unittest_args", nargs=argparse.REMAINDER,
                        help="unittest arguments beginning with discover")
    args = parser.parse_args()
    packaging = Path(__file__).resolve().parent
    pin = json.loads((packaging / "runtime-lock.json").read_bytes())["publisher_transformer"]
    try:
        loader = PublisherTransformer(args.transformer, pin)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    sys.path.insert(0, str(packaging.parents[2]))
    sys.meta_path.insert(0, loader)
    tests = args.unittest_args or ["discover", "-s", str(packaging.parent / "tests"), "-v"]
    unittest.main(module=None, argv=[sys.argv[0], *tests])


if __name__ == "__main__":
    main()
