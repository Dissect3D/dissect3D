import os
import subprocess
import sys
import unittest


PROBE = r"""
import os
import sys
from dissect3d_adapter_host.protocol import open_control

if sys.argv[1] == 'inherited':
    commands, _ = os.pipe()
    _, reports = os.pipe()
    if os.name == 'nt':
        import msvcrt
        commands = msvcrt.get_osfhandle(commands)
        reports = msvcrt.get_osfhandle(reports)
    os.environ['DISSECT3D_WORKER_CONTROL'] = f'{commands}:{reports}'

commands, reports = open_control()
os.write(1, b'dissect3d-offline-guard {"hf_hub_offline":true,"transformers_offline":true,"offline_mode":true,"network_denied":true,"intercepted":0}\n')
os.write(2, b'stderr diagnostic\n')
if sys.argv[1] == 'stdio':
    reports.write(b'control report\n')
    reports.flush()
"""


class DiagnosticStreamTests(unittest.TestCase):
    def probe(self, mode):
        environment = os.environ.copy()
        environment.pop("DISSECT3D_WORKER_CONTROL", None)
        return subprocess.run(
            [sys.executable, "-B", "-c", PROBE, mode], env=environment,
            input=b"", capture_output=True, check=True, timeout=5,
        )

    def test_inherited_control_preserves_stdout_provenance(self):
        observed = self.probe("inherited")
        self.assertIn(b"dissect3d-offline-guard", observed.stdout)
        self.assertEqual(observed.stderr.replace(b"\r\n", b"\n"), b"stderr diagnostic\n")

    def test_stdio_control_keeps_diagnostics_off_the_report_stream(self):
        observed = self.probe("stdio")
        self.assertEqual(observed.stdout, b"control report\n")
        self.assertIn(b"dissect3d-offline-guard", observed.stderr)
        self.assertIn(b"stderr diagnostic", observed.stderr)
