"""Exercise the bootstrap's OS route before any real download or installation."""
import os
from pathlib import Path
import subprocess
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install.ps1"


@unittest.skipUnless(os.name == "nt", "PowerShell Windows bootstrap")
class WindowsRoutes(unittest.TestCase):
    def test_only_qualified_builds_reach_manifest_even_with_version_override(self):
        probe = r"""
$ErrorActionPreference = 'Stop'
$env:DISSECT3D_UNINSTALL = '0'
$env:DISSECT3D_VERSION = '0.1.0'
function Get-CimInstance($ClassName) {
    if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{Architecture=$architecture} }
    return [PSCustomObject]@{ProductType=$product;Version='10.0.0';BuildNumber=$build}
}
function Invoke-WebRequest { throw 'manifest-request' }
function Invoke-TaggedCurl { throw 'manifest-request' }
function Start-Process { throw 'unexpected-install' }
$source = Get-Content -LiteralPath $env:ROUTE_SCRIPT -Raw
$source = $source.Replace('& $curl ', 'Invoke-TaggedCurl ')
foreach ($case in @(
    @(19045, 1, 9, '19045,26100', 'manifest-request'),
    @(26100, 1, 9, '19045,26100', 'manifest-request'),
    @(19045, 1, 9, '26100', 'not covered'),
    @(26100, 1, 9, '19045', 'not covered'),
    @(99999, 1, 9, '19045,26100', 'not covered'),
    @(26100, 3, 9, '19045,26100', 'not covered'),
    @(26100, 1, 12, '19045,26100', 'x86_64'),
    @(26100, 1, 9, '', 'not covered')
)) {
    $build,$product,$architecture,$allowed,$expected = $case
    try {
        & ([scriptblock]::Create($source.Replace('@WINDOWS_ALLOWED_BUILDS@',$allowed)))
        throw 'bootstrap returned unexpectedly'
    } catch {
        if (-not $_.Exception.Message.Contains($expected)) { throw }
    }
}
exit 0
"""
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", probe],
                       env={**os.environ, "ROUTE_SCRIPT": str(SCRIPT)}, check=True, timeout=30)
