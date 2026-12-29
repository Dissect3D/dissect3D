"""Exercise preview manifest selection without a network request or installation."""

import os
from pathlib import Path
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install.ps1"


@unittest.skipUnless(os.name == "nt", "PowerShell Windows bootstrap")
class WindowsPreviewRoutes(unittest.TestCase):
    def test_preview_route_requires_explicit_version_and_matching_manifest(self):
        probe = r"""
$ErrorActionPreference = 'Stop'
$env:DISSECT3D_UNINSTALL = '0'
$env:DISSECT3D_UPGRADE_FROM = ''
function Get-CimInstance($ClassName) {
    if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{Architecture=9} }
    return [PSCustomObject]@{ProductType=1;Version='10.0.0';BuildNumber=$build}
}
function Invoke-PreviewCurl {
    if (($args[0] -cne '--disable') -or -not ($args -contains '--proto-redir') -or
        ($args[-1] -cne 'https://github.com/Dissect3D/dissect3D/releases/download/v0.1.0-rc.1/release-manifest.json')) {
        throw 'unexpected preview request'
    }
    $global:LASTEXITCODE = 0
    $manifest | ConvertTo-Json -Depth 8 -Compress
}
function Invoke-WebRequest($Uri) {
    if ($Uri -ceq 'https://dissect3d.com/releases/stable/release-manifest.json') {
        return @{Content=($manifest | ConvertTo-Json -Depth 8 -Compress)}
    }
    if ($Uri -ceq 'https://github.com/Dissect3D/dissect3D/releases/download/v0.1.0-rc.1/Dissect3DSetup-0.1.0-rc.1-x86_64.exe') {
        throw 'accepted preview asset'
    }
    throw "unexpected request $Uri"
}
function Start-Process { throw 'unexpected installation' }
$source = Get-Content -LiteralPath $env:PREVIEW_SCRIPT -Raw
$source = $source.Replace('@WINDOWS_ALLOWED_BUILDS@','19045').Replace('& $curl ', 'Invoke-PreviewCurl ')
if ($source -cnotmatch 'Invoke-PreviewCurl --disable') { throw 'preview request probe was not installed' }
foreach ($case in @(
    @('0.1.0-rc.1', 'preview', '0.1.0-rc.1', 19045, 'accepted preview asset'),
    @('0.1.0-rc.1', 'stable', '0.1.0', 19045, 'Unsupported or invalid release manifest'),
    @('0.1.0-rc.1', 'preview', '0.1.0-rc.2', 19045, 'Requested version does not match'),
    @('0.1.0-rc.1', 'preview', '0.1.0-rc.1', 26100, 'not covered'),
    @('', 'preview', '0.1.0-rc.1', 19045, 'Unsupported or invalid release manifest'),
    @('0.1.0-rc.0', 'preview', '0.1.0-rc.1', 19045, 'Invalid requested Dissect3D version')
)) {
    $env:DISSECT3D_VERSION,$channel,$version,$build,$expected = $case
    $manifest = @{
        manifest_version='1.0'; channel=$channel; version=$version
        artifacts=@{'windows-x86_64'=@{installer=@{
            url="https://github.com/Dissect3D/dissect3D/releases/download/v$version/Dissect3DSetup-$version-x86_64.exe"
            sha256=('a' * 64)
        }}}
    }
    try {
        & ([scriptblock]::Create($source))
        throw 'bootstrap returned unexpectedly'
    } catch {
        if (-not $_.Exception.Message.Contains($expected)) { throw }
    }
}
exit 0
"""
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", probe],
            env={**os.environ, "PREVIEW_SCRIPT": str(SCRIPT)},
            check=True,
            timeout=30,
        )
