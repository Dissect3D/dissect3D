"""Cold preparation gets its own bounded observation window within qualification."""
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

from dissect3d_conformance import qualify
from dissect3d_conformance.production_admission import OrdinaryCli
from dissect3d_conformance.receipt import ReceiptError


class ColdPreparation(unittest.TestCase):
    def test_preparation_leaves_the_original_post_prepare_budget(self):
        cli = Mock()
        cli.call.return_value = {"state": "succeeded", "active_realization_id": "installed"}
        prepared = qualify._prepare_model(cli, "support", ["--runtime", "runtime"])
        self.assertEqual(prepared["active_realization_id"], "installed")
        cli.call.assert_called_once_with("models", "prepare", "support", "--runtime", "runtime",
                                         "--observe-timeout-ms", "1800000", cap=1805)
        self.assertEqual(qualify.QUALIFICATION_SECONDS, 2400)

    def test_refusal_reports_only_known_timeout_category_and_exit(self):
        for category, suffix in (("observation_timeout", ", observation_timeout"), ("private", "")):
            with self.subTest(category=category):
                cli = OrdinaryCli(sys.executable, "unused", time.monotonic() + 10)
                popen = subprocess.Popen
                script = ('import json,sys; print(json.dumps(dict(ok=False, error=dict('
                          f'category={category!r}, message="sensitive")))); sys.exit(14)')
                with patch.object(subprocess, "Popen", side_effect=lambda cmd, **kw:
                                  popen([sys.executable, "-c", script], **kw)):
                    with self.assertRaises(ReceiptError) as error:
                        cli.call("models", "prepare", "private")
                self.assertEqual(str(error.exception), f"ordinary CLI refused models prepare (exit 14{suffix})")
