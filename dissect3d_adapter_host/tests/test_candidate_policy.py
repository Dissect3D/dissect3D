"""The resolution limit is an integer artifact count, independent of frame size."""

import random
import unittest

from dissect3d_adapter_host.host import _candidate_file_limit


class CandidatePolicyTests(unittest.TestCase):
    def test_only_wire_integers_in_range_are_supported(self):
        rng = random.Random(0x1804)
        self.assertEqual(_candidate_file_limit({}), 64)
        for n in [1, 16, 64, 65, 65535] + [rng.randint(1, 65535) for _ in range(64)]:
            self.assertEqual(_candidate_file_limit({"candidate_file_limit": n}), n)
            for value in (None, True, False, [], {}, str(n), float(n), n + 0.5, 0, -n, n + 65535):
                with self.assertRaises(ValueError):
                    _candidate_file_limit({"candidate_file_limit": value})
