"""Keep publisher acquisition and maintainer archive clearance distinct."""
from copy import deepcopy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

PACKAGING = Path(__file__).resolve().parents[1]
MODEL = PACKAGING.parent / "adapters/partcrafter/packaging"
sys.path[:0] = [str(PACKAGING), str(MODEL)]
from build_bundle import assemble_catalog, identify
from release import read
from review import check_partcrafter_components


class PartCrafterReleaseReview(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.origin = "https://example.invalid/archives"
        self.lock = read(MODEL / "runtime-lock.json")
        for artifact in self.lock["local_package"]["artifacts"]:
            path = root / artifact["filename"]
            path.write_bytes(path.name.encode())
            artifact.update(identify(path))
        deployment = root / "deployment"
        assemble_catalog(deployment, MODEL.parent / "catalog", self.lock,
                         read(MODEL / "assets-lock.json"), root, self.origin)
        catalog = deployment / "catalog"
        runtime, = (doc for doc in read(catalog / "index.json")["documents"] if doc["kind"] == "runtime")
        self.declaration = read(catalog / "blobs/sha256" / runtime["sha256"])

    def check_components(self, declaration):
        check_partcrafter_components(declaration, self.lock, self.origin)

    def clear_hosted_rights(self):
        components = self.declaration["realization"]["components"]
        hosted = {c["license_id"] for c in components if c["provider_id"] == "dissect3d"}
        self.assertEqual(len(hosted), len(self.lock["local_package"]["artifacts"]))
        rights = [right for right in self.declaration["rights"] if right["id"] in hosted]
        for right in rights:
            right.update(distribution="allowed", unresolved=[])
        return rights

    def test_each_hosted_archive_requires_bound_clearance(self):
        with self.assertRaisesRegex(ValueError, "unresolved maintainer package distribution rights"):
            self.check_components(self.declaration)
        rights = self.clear_hosted_rights()
        self.check_components(self.declaration)
        for right in rights:
            for field, value in (("distribution", "unknown"), ("unresolved", ["CRT rights"]),
                                 ("component_ids", ["another-component"])):
                with self.subTest(right=right["id"], field=field):
                    original = right[field]
                    right[field] = value
                    with self.assertRaisesRegex(ValueError, "unresolved maintainer package distribution rights"):
                        self.check_components(self.declaration)
                    right[field] = original

    def test_transformer_is_pinned_even_with_current_notice_and_hosted_rights(self):
        self.clear_hosted_rights()
        publisher = self.lock["publisher_transformer"]
        for replacement in (None, {**publisher, "sha256": "1" * 64},
                            {**publisher, "byte_length": publisher["byte_length"] + 1},
                            {**publisher, "source_uri": self.origin + "/transformer.py"}):
            declaration = deepcopy(self.declaration)
            components = declaration["realization"]["components"]
            components.remove(publisher)
            if replacement is not None:
                components.append(replacement)
            with self.assertRaisesRegex(ValueError, "wrong publisher transformer pin"):
                self.check_components(declaration)

    def test_maintainer_archive_pin_must_match_even_with_cleared_rights(self):
        self.clear_hosted_rights()
        original = self.lock["local_package"]["artifacts"][0]
        for key, value in (("sha256", "1" * 64), ("byte_length", original["byte_length"] + 1),
                           ("source_uri", self.origin + "/other.whl")):
            with self.subTest(key=key):
                declaration = deepcopy(self.declaration)
                archive, = (c for c in declaration["realization"]["components"]
                            if c["filename"] == original["filename"])
                archive[key] = value
                with self.assertRaisesRegex(ValueError, "wrong maintainer package pin"):
                    self.check_components(declaration)
