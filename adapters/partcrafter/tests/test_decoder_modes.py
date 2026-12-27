"""Check that the object pipeline refuses the excluded decoder before inference."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from adapters.partcrafter.tests.test_adapter import pipeline_call


class DecoderModeTests(unittest.TestCase):
    def test_flash_request_is_refused_before_encoding_or_decoding(self):
        pipeline = Mock()
        call = pipeline_call(
            {"PIL": SimpleNamespace(Image=SimpleNamespace(Image=type("Image", (), {})))}
        )

        with self.assertRaisesRegex(ValueError, "supports only the ordinary decoder"):
            call(pipeline, [object()], use_flash_decoder=True)

        self.assertEqual(pipeline.mock_calls, [])
