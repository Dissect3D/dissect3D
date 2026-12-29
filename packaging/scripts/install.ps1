# Dissect3D Windows per-user installer entry point.
# Usage:
#   irm https://dissect3d.com/install.ps1 | iex
# Optional environment variables:
#   $env:DISSECT3D_VERSION        Explicit published version (e.g. "0.1.0" or "0.1.0-rc.1")
#   $env:DISSECT3D_UPGRADE_FROM   Explicit installed preview (e.g. "0.1.0-rc.1")
#   $env:DISSECT3D_UNINSTALL=1    Invoke the registered per-user uninstaller
#   $env:DISSECT3D_UNINSTALL_MODE Select "binaries", "reclaim" or "full" (default "binaries")
#   $env:DISSECT3D_DATA_ROOT      Absolute data root for "reclaim" and "full"
#   $env:DISSECT3D_CONFIRM_RECLAIM=1  Confirm reclamation after exporting important results
#   $env:DISSECT3D_CONFIRM_FULL=1     Confirm full removal after exporting important results

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ManifestUrl = "https://dissect3d.com/releases/stable/release-manifest.json"
$ApprovedReleasePrefix = "https://github.com/Dissect3D/dissect3D/releases/"
$ExpectedSignerSha256 = "@WINDOWS_SIGNER_SHA256@"
$AllowedWindowsBuilds = "@WINDOWS_ALLOWED_BUILDS@"
$InstallRoot = Join-Path $env:LOCALAPPDATA "Dissect3D"
$BinDir = Join-Path $InstallRoot "bin"

function Assert-Dissect3DSigner([string]$Path) {
    if ($ExpectedSignerSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw "Dissect3D publisher verification is unavailable in this installer script."
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne "Valid" -or $null -eq $signature.SignerCertificate) {
        throw "Dissect3D Authenticode verification failed ($($signature.Status))."
    }
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try {
        $certificateSha256 = [BitConverter]::ToString(
            $hash.ComputeHash($signature.SignerCertificate.RawData)
        ).Replace("-", "").ToLowerInvariant()
    } finally {
        $hash.Dispose()
    }
    if ($certificateSha256 -cne $ExpectedSignerSha256) {
        throw "The executable was signed by an unexpected publisher."
    }
}

if ($env:DISSECT3D_UNINSTALL -eq "1") {
    if ($env:DISSECT3D_PURGE_DATA -eq "1") {
        throw "Use DISSECT3D_UNINSTALL_MODE=full and confirm full removal to remove managed data."
    }
    $removalArgs = @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
    $mode = $env:DISSECT3D_UNINSTALL_MODE
    switch -CaseSensitive ($mode) {
        "reclaim" {
            if ($env:DISSECT3D_CONFIRM_RECLAIM -cne "1" -or $env:DISSECT3D_CONFIRM_FULL) {
                throw "Export important results first. Reclamation retains results and required metadata. Enroll again after reinstalling. Confirm with DISSECT3D_CONFIRM_RECLAIM=1."
            }
            $removalArgs += @("/RECLAIM", "/CONFIRMRECLAIM")
        }
        "full" {
            if ($env:DISSECT3D_CONFIRM_FULL -cne "1" -or $env:DISSECT3D_CONFIRM_RECLAIM) {
                throw "Export important results first. Full removal deletes managed data including results. Confirm with DISSECT3D_CONFIRM_FULL=1."
            }
            $removalArgs += @("/PURGE", "/CONFIRMFULL")
        }
        "binaries" {}
        default {
            if ($mode) { throw "Unknown Dissect3D removal scope." }
        }
    }
    if ($mode -cin @("reclaim", "full")) {
        $dataRoot = $env:DISSECT3D_DATA_ROOT
        if (-not $dataRoot -or $dataRoot -cnotmatch '\A[A-Za-z]:\\[^"\r\n]*[^"\\\r\n]\z') {
            throw "Select an absolute physical directory with DISSECT3D_DATA_ROOT."
        }
        $removalArgs += "/DATAROOT=`"$dataRoot`""
    } elseif ($env:DISSECT3D_DATA_ROOT -or $env:DISSECT3D_CONFIRM_RECLAIM -or $env:DISSECT3D_CONFIRM_FULL) {
        throw "Choose a removal scope for the selected data root."
    }
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Dissect3D_is1"
    if (-not (Test-Path $regPath)) {
        throw "Dissect3D installation not found in HKCU uninstall registry."
    }
    $registeredCommand = (Get-ItemProperty -LiteralPath $regPath -Name "UninstallString").UninstallString
    $uninstallDirectory = Join-Path $InstallRoot "uninstall"
    if ($registeredCommand -notmatch ('\A"' + [regex]::Escape("$uninstallDirectory\") + 'unins[0-9]{3}\.exe"\z')) {
        throw "Dissect3D uninstall registration points outside the canonical installation."
    }
    $uninstallExe = $registeredCommand.Trim('"')
    foreach ($path in @($env:LOCALAPPDATA, $InstallRoot, $uninstallDirectory, $uninstallExe)) {
        $entry = Get-Item -LiteralPath $path -Force
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Dissect3D uninstall path contains a reparse point."
        }
    }
    Assert-Dissect3DSigner $uninstallExe
    $proc = Start-Process -FilePath $uninstallExe -ArgumentList $removalArgs -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode -ne 0 -or (Test-Path -LiteralPath (Join-Path $InstallRoot ".maintenance.pending")) -or
        (Test-Path -LiteralPath (Join-Path $InstallRoot ".payload.inventory")) -or
        (Test-Path -LiteralPath (Join-Path $InstallRoot "install.json"))) {
        throw "Dissect3D uninstaller exited with code $($proc.ExitCode). Stop any running engine and retry."
    }
    Write-Host "Dissect3D uninstalled."
    exit 0
}

$processors = @(Get-CimInstance -ClassName Win32_Processor)
if (-not [Environment]::Is64BitOperatingSystem -or $processors.Count -eq 0 -or
    @($processors | Where-Object { $_.Architecture -ne 9 }).Count -gt 0) {
    throw "Dissect3D requires 64-bit Windows (x86_64)."
}
$windows = Get-CimInstance -ClassName Win32_OperatingSystem
if ($windows.ProductType -ne 1 -or $windows.Version -notmatch '\A10\.0\.' -or
    $AllowedWindowsBuilds -notmatch '\A[0-9]{5}(,[0-9]{5})*\z' -or
    [string]$windows.BuildNumber -notin ($AllowedWindowsBuilds -split ',')) {
    throw "This Windows version is not covered by this Dissect3D installer."
}

Write-Host "Fetching Dissect3D release manifest..."
$stableVersion = '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
$previewVersion = $stableVersion + '-rc\.[1-9][0-9]*'
$requestedVersion = $env:DISSECT3D_VERSION
$channel = 'stable'
$versionPattern = $stableVersion
if ($requestedVersion -cmatch ('\A' + $previewVersion + '\z')) {
    $channel = 'preview'
    $versionPattern = $previewVersion
} elseif ($requestedVersion -and $requestedVersion -cnotmatch ('\A' + $stableVersion + '\z')) {
    throw "Invalid requested Dissect3D version."
}
if ($requestedVersion) {
    $curl = Join-Path ([Environment]::GetFolderPath('System')) 'curl.exe'
    if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) {
        throw "Windows curl is required to retrieve a tagged release manifest."
    }
    $taggedManifestUrl = "${ApprovedReleasePrefix}download/v$requestedVersion/release-manifest.json"
    $taggedManifest = & $curl --disable --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --max-redirs 3 --max-time 15 $taggedManifestUrl
    if ($LASTEXITCODE -ne 0) { throw "Could not retrieve the requested release manifest." }
    $manifest = ($taggedManifest -join "`n") | ConvertFrom-Json
} else {
    $manifestResponse = Invoke-WebRequest -Uri $ManifestUrl -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15
    $manifest = $manifestResponse.Content | ConvertFrom-Json
}

if ($manifest.manifest_version -cne "1.0" -or $manifest.channel -cne $channel) {
    throw "Unsupported or invalid release manifest."
}

$targetVersion = [string]$manifest.version
if ($targetVersion -cnotmatch ('\A' + $versionPattern + '\z')) {
    throw "Invalid $channel version in the release manifest."
}

$artifactProperty = $manifest.artifacts.PSObject.Properties["windows-x86_64"]
if ($null -eq $artifactProperty) {
    throw "No verified Windows x86_64 installer is published in this release manifest."
}
$winArtifact = $artifactProperty.Value.installer

$installerUrl = [string]$winArtifact.url
$expectedSha = ([string]$winArtifact.sha256).ToLowerInvariant()
if ($expectedSha -notmatch '^[0-9a-f]{64}$') {
    throw "Invalid SHA-256 digest in release manifest."
}
if ($installerUrl -cne "${ApprovedReleasePrefix}download/v$targetVersion/Dissect3DSetup-$targetVersion-x86_64.exe") {
    throw "Refusing unapproved installer origin: $installerUrl"
}
if ($requestedVersion -and ($requestedVersion -cne $targetVersion)) {
    throw "Requested version does not match the published $channel manifest $targetVersion."
}
$setupArgs = @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/INSTALLSOURCE=install_script")
if ($env:DISSECT3D_UPGRADE_FROM) {
    if ($channel -cne 'stable' -or
        $env:DISSECT3D_UPGRADE_FROM -cnotmatch ('\A' + [regex]::Escape($targetVersion) + '-rc\.[1-9][0-9]*\z')) {
        throw "The selected preview version does not match stable release $targetVersion."
    }
    $setupArgs += "/UPGRADEFROM=$env:DISSECT3D_UPGRADE_FROM"
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dissect3d-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
$setupPath = Join-Path $tempDir "Dissect3DSetup-$targetVersion-x86_64.exe"
try {
    Write-Host "Downloading Dissect3D $targetVersion..."
    Invoke-WebRequest -Uri $installerUrl -OutFile $setupPath -UseBasicParsing -TimeoutSec 120

    $actualSha = (Get-FileHash -Path $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-256 mismatch: expected $expectedSha, got $actualSha"
    }

    Assert-Dissect3DSigner $setupPath

    Write-Host "Installing Dissect3D $targetVersion to $InstallRoot..."
    $proc = Start-Process -FilePath $setupPath -ArgumentList $setupArgs -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Dissect3D installer exited with code $($proc.ExitCode). If an engine is running, run 'dissect3d engine stop' and retry."
    }

    # Setup performs --verify-packaged-deployment while it owns the deployment lock.
    $receipt = Get-Content -LiteralPath (Join-Path $InstallRoot "install.json") -Raw | ConvertFrom-Json
    if (Test-Path -LiteralPath (Join-Path $InstallRoot ".maintenance.pending")) {
        throw "The deployment has pending maintenance. Retry the verified installer."
    }
    if ($receipt.schema_version -cne "1.0" -or $receipt.version -cne $targetVersion -or
        $receipt.install_source -cne "install_script") {
        throw "The installed deployment receipt does not match the selected release."
    }

    Write-Host "Dissect3D $targetVersion installed successfully in $BinDir."
} finally {
    Remove-Item -LiteralPath $setupPath -Force -ErrorAction SilentlyContinue
    try { [IO.Directory]::Delete($tempDir) } catch [IO.IOException] {}
}
