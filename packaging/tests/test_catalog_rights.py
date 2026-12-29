"""Separate catalog references from permission to redistribute their payloads."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from review import check_rights


class CatalogRights(unittest.TestCase):
    def test_separately_acquired_partcrafter_components(self):
        unknown = [{"distribution": "unknown", "unresolved": ["Publisher terms"]}]
        for kind, ref in (("runtime", "partcrafter.win-cuda@1.0"), ("support", "partcrafter.object@1.0")):
            doc = {"kind": kind, "ref": ref}
            check_rights("windows-x86_64", doc, unknown)
            for host, declaration, rights in (
                ("linux-x86_64", doc, unknown),
                ("windows-x86_64", {**doc, "ref": ref + "-other"}, unknown),
                ("windows-x86_64", doc, []),
                ("windows-x86_64", doc, [{"distribution": "prohibited"}]),
            ):
                with self.assertRaisesRegex(ValueError, "distribution rights"):
                    check_rights(host, declaration, rights)
