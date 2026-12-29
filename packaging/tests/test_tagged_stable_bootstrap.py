"""Verify explicit stable requests use the exact release tag without network access."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
TAGGED_MANIFEST = "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.0/release-manifest.json"


class TaggedStableBootstrap(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows PowerShell required")
    def test_windows_explicit_stable_uses_tagged_manifest(self):
        probe = r"""
$ErrorActionPreference = 'Stop'
$env:DISSECT3D_UNINSTALL = '0'
function Get-CimInstance($ClassName) {
    if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{Architecture=9} }
    return [PSCustomObject]@{ProductType=1;Version='10.0.0';BuildNumber=19045}
}
function Invoke-TaggedCurl {
    if ($args[-1] -cne $env:TAGGED_MANIFEST -or -not ($args -contains '--proto-redir')) {
        throw 'wrong tagged manifest request'
    }
    $global:LASTEXITCODE = 0
    $taggedManifest
}
function Invoke-WebRequest($Uri) {
    if ($Uri -ceq 'https://dissect3d.com/releases/stable/release-manifest.json') {
        throw 'stable feed requested'
    }
    if ($Uri -ceq 'https://github.com/Dissect3D/dissect3D/releases/download/v0.1.0/Dissect3DSetup-0.1.0-x86_64.exe') {
        throw 'exact stable installer requested'
    }
    throw "unexpected request $Uri"
}
$env:DISSECT3D_UPGRADE_FROM = ''
$source = (Get-Content -LiteralPath $env:INSTALL_SCRIPT -Raw).Replace('@WINDOWS_ALLOWED_BUILDS@','19045').Replace('& $curl ', 'Invoke-TaggedCurl ')
foreach ($case in @(
    @('', 'stable', '0.1.0', 'stable feed requested'),
    @('0.1.0', 'stable', '0.1.0', 'exact stable installer requested'),
    @('0.1.0', 'stable', '0.2.0', 'Requested version does not match'),
    @('0.1.0', 'preview', '0.1.0', 'Unsupported or invalid release manifest')
)) {
    $env:DISSECT3D_VERSION,$channel,$version,$expected = $case
    $taggedManifest = @{
        manifest_version='1.0'; channel=$channel; version=$version
        artifacts=@{'windows-x86_64'=@{installer=@{
            url="https://github.com/Dissect3D/dissect3D/releases/download/v$version/Dissect3DSetup-$version-x86_64.exe"
            sha256=('a' * 64)
        }}}
    } | ConvertTo-Json -Depth 8 -Compress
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
            env={**os.environ, "INSTALL_SCRIPT": str(SCRIPTS / "install.ps1"), "TAGGED_MANIFEST": TAGGED_MANIFEST},
            check=True, timeout=30,
        )

    @unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64 required")
    def test_linux_explicit_stable_uses_tagged_manifest(self):
        for command in ("jq", "flock"):
            self.assertIsNotNone(shutil.which(command), f"missing bootstrap dependency: {command}")
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            transport = work / "curl"
            transport.write_text("""#!/bin/sh
set -eu
while [ "$#" -gt 3 ]; do shift; done
printf '%s\\n' "$1" >> "$HOME/requests"
case "$1" in
    "$TAGGED_MANIFEST") printf '%s' "$TAGGED_RESPONSE" > "$3" ;;
    *) exit 1 ;;
esac
""")
            transport.chmod(0o700)
            stable_feed = "https://dissect3d.com/releases/stable/release-manifest.json"
            installer = TAGGED_MANIFEST.replace("release-manifest.json", "dissect3d-0.1.0-linux-x86_64.tar.gz")
            cases = (
                ("", "stable", "0.1.0", [stable_feed], ""),
                ("0.1.0", "stable", "0.1.0", [TAGGED_MANIFEST, installer], ""),
                ("0.1.0", "stable", "0.2.0", [TAGGED_MANIFEST], "does not match"),
                ("0.1.0", "preview", "0.1.0", [TAGGED_MANIFEST], "invalid release manifest"),
            )
            for requested, channel, version, expected_requests, error in cases:
                with self.subTest(requested=requested, channel=channel, version=version):
                    artifact = {"url": installer.replace("0.1.0", version), "sha256": "a" * 64}
                    response = {
                        "manifest_version": "1.0", "channel": channel, "version": version,
                        "artifacts": {"linux-x86_64": {"archive": artifact}},
                    }
                    requests = work / "requests"
                    requests.unlink(missing_ok=True)
                    result = subprocess.run(
                        ["sh", SCRIPTS / "install.sh"],
                        env={**os.environ, "HOME": temp, "PATH": f"{temp}:{os.environ['PATH']}",
                             "DISSECT3D_VERSION": requested, "TAGGED_MANIFEST": TAGGED_MANIFEST,
                             "TAGGED_RESPONSE": json.dumps(response)},
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(requests.read_text().splitlines(), expected_requests)
                    if error:
                        self.assertIn(error, result.stderr)
