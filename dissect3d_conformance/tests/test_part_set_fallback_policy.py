"""Part-set publication bounds for the effective CPU fallback policy."""

import unittest
from pathlib import Path

from dissect3d_conformance import checks, wire_schema


class PartSetFallbackPolicyTests(unittest.TestCase):
    def test_preflight_and_pinned_schemas_agree_on_scalar_bound(self):
        package = Path(__file__).resolve().parents[2] / "adapters/reference/image-part-count"
        target = checks.load_target(
            package, "ref.image-part-count@1.0", "ref.image-to-parts-count", "1.0",
            "test.python-cpu@1.0", "cpu-ref",
        )
        description_fallbacks = wire_schema.load(wire_schema.DESCRIPTION)["properties"][
            "provenance_notes"]["properties"]["declared_cpu_fallbacks"]
        manifest_fallbacks = wire_schema.load(wire_schema.MANIFEST)["properties"][
            "provenance"]["properties"]["declared_cpu_fallbacks"]
        for character in ("x", "\U0001f642"):
            for size in (128, 129):
                for used in (False, True):
                    with self.subTest(character=character, size=size, used=used):
                        boundary = character * size
                        policy = [boundary, "reference.other_op", boundary]
                        observed = [boundary] if used else ["reference.other_op"]
                        target.runtime = {"declared_cpu_fallbacks": policy}

                        self.assertEqual(bool(wire_schema.validate(observed, description_fallbacks)),
                                         size == 129 and used)
                        self.assertEqual(bool(wire_schema.validate(policy, manifest_fallbacks)),
                                         size == 129)
                        problems, _ = checks.inspect_declaration(target)
                        if size == 128:
                            self.assertEqual(problems, [])
                            self.assertEqual(checks._effective_fallbacks(target.runtime), policy)
                        else:
                            self.assertEqual(problems, [
                                "declared CPU fallback name exceeds 128 Unicode scalar values",
                            ])
