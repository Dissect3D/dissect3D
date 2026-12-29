# Run only on the protected Windows signing runner with a provisioned signing key.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:WINDOWS_SIGNER_SHA256 -notmatch '^[a-f0-9]{64}$' -or
    $env:TIMESTAMP_URL -notmatch '^https://[a-zA-Z0-9./_-]+$') { throw 'Missing signing policy' }
$certs = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($_.RawData)) -eq $env:WINDOWS_SIGNER_SHA256
})
if ($certs.Count -ne 1) { throw 'Expected one approved code signing certificate' }
$thumb = $certs[0].Thumbprint
function Assert-ReleaseSignature([string] $Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumb -or
        -not $signature.TimeStamperCertificate) { throw "Unexpected signature on $Path" }
}
$previewOption = @()
if ($env:WINDOWS_COMPATIBLE_PREVIEW_VERSIONS) {
    $previews = $env:WINDOWS_COMPATIBLE_PREVIEW_VERSIONS -split ','
    $pattern = '\A' + [regex]::Escape($env:VERSION) + '-rc\.[1-9][0-9]*\z'
    if ($env:VERSION -cnotmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z' -or
        @($previews | Where-Object { $_ -cnotmatch $pattern }).Count -gt 0) {
        throw 'Invalid compatible Windows preview versions'
    }
    $previewOption += "/DCompatiblePreviewVersions=$env:WINDOWS_COMPATIBLE_PREVIEW_VERSIONS"
}
foreach ($name in 'dissect3d.exe','dissect3d-engine.exe','dissect3d-maintenance.exe') {
    $path = "dist/stage/bin/$name"
    signtool.exe sign /fd SHA256 /sha1 $thumb /tr $env:TIMESTAMP_URL /td SHA256 $path
    Assert-ReleaseSignature $path
}
$sign = '/Srelease=signtool.exe sign /fd SHA256 /sha1 ' + $thumb + ' /tr ' + $env:TIMESTAMP_URL + ' /td SHA256 $f'
if ($env:WINDOWS_ALLOWED_BUILDS -notmatch '^[0-9]{5}(,[0-9]{5})*$') { throw 'Missing supported Windows builds' }
ISCC.exe "/DAppVersion=$env:VERSION" "/DWindowsAllowedBuilds=$env:WINDOWS_ALLOWED_BUILDS" `
    "/DStageDir=$(Resolve-Path dist/stage)" "/O$(Resolve-Path dist/out)" `
    /DSignToolName=release $sign @previewOption packaging/windows/dissect3d.iss
Assert-ReleaseSignature "dist/out/Dissect3DSetup-$env:VERSION-x86_64.exe"
