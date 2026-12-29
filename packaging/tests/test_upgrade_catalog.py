"""Store v5 removal needs historical model and runtime declarations."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from review import check_upgrade_catalog


class UpgradeCatalog(unittest.TestCase):
    def test_additions_preserve_both_kinds_of_installation(self):
        prior = [
            {"kind": "support", "ref": "model@1", "sha256": "a" * 64},
            {"kind": "runtime", "ref": "runtime@1", "sha256": "b" * 64},
        ]
        extra = {"kind": "runtime", "ref": "runtime@2", "sha256": "c" * 64}
        check_upgrade_catalog({"documents": prior}, [])
        check_upgrade_catalog({"documents": [extra, *prior]}, prior)
        with self.assertRaises(ValueError):
            check_upgrade_catalog({"documents": prior}, None)
        for old in prior:
            kept = [doc for doc in prior if doc != old]
            for change in ([], [{**old, "sha256": "d" * 64}], [{**old, "ref": "other@1"}]):
                with self.subTest(old=old, change=change), self.assertRaisesRegex(ValueError, "removal"):
                    check_upgrade_catalog({"documents": kept + change}, prior)
