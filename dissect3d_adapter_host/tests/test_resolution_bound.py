import os
from tempfile import TemporaryFile
import unittest
from unittest.mock import patch

from dissect3d_adapter_host.context import AttemptInputs


class ResolutionBoundTests(unittest.TestCase):
    def test_inherited_resolution_read_is_bounded(self):
        from dissect3d_adapter_host.protocol import RESOLUTION_BYTES

        for size in (1_048_576, 1_048_577, 1_179_648):
            with self.subTest(size=size), TemporaryFile() as backing:
                raw = b'{}' + b' ' * (size - 2)
                backing.write(raw)
                backing.seek(0)
                source = os.fdopen(os.dup(backing.fileno()), "rb")
                with patch.dict(os.environ, {"DISSECT3D_WORKER_CONTROL": "8:9",
                                             "DISSECT3D_WORKER_INPUTS": "10"}):
                    with patch("dissect3d_adapter_host.context.adopt", return_value=source):
                        inputs = AttemptInputs()
                if size == 1_048_576:
                    self.assertEqual(inputs.read("10", RESOLUTION_BYTES, read_ahead=False), raw)
                else:
                    with self.assertRaisesRegex(ValueError, "input exceeds its bound"):
                        inputs.read("10", RESOLUTION_BYTES, read_ahead=False)
                self.assertTrue(source.closed)
                self.assertEqual(os.lseek(backing.fileno(), 0, os.SEEK_CUR),
                                 min(size, 1_048_577))
