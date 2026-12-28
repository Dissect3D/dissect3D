import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class RawObjTests(unittest.TestCase):
    def test_candidate_round_trips_float32_subnormal_and_signed_zero(self):
        import numpy as np
        from trimesh import Trimesh
        from partcrafter_adapter import candidate_for

        limits = np.finfo(np.float32)
        vertices = np.array([
            [limits.smallest_subnormal, -0.0, limits.tiny],
            [limits.max, 0.0, 0.0],
            [0.0, 1.0, -limits.smallest_subnormal],
        ], dtype=np.float32)
        mesh = Trimesh(vertices, [[1, 2, 0]], process=False)
        with tempfile.TemporaryDirectory() as path:
            staging = Path(path)
            context = SimpleNamespace(staging_dir=staging, is_canceled=lambda: False)
            candidate_for([mesh], "none", 1, b"", context)
            lines = (staging / "part_0.obj").read_text(encoding="utf-8").splitlines()

        decoded = np.array([line.split()[1:] for line in lines if line.startswith("v ")],
                           dtype=np.float32)
        np.testing.assert_array_equal(decoded.view(np.uint32), vertices.view(np.uint32))
        self.assertEqual([line for line in lines if line.startswith("f ")], ["f 2 3 1"])
