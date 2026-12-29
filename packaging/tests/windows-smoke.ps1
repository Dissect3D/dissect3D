# Build an isolated test-only installer and exercise it without user PATH or registration.
param(
    [Parameter(Mandatory)][string] $Compiler,
    [Parameter(Mandatory)][string] $Catalog,
    [switch] $ExerciseEngine,
    [string] $Binaries = 'target/debug'
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '../..')
$qa = (New-Item -ItemType Directory -Path "target/distribution-qa/run-$([guid]::NewGuid().ToString('N'))").FullName
Write-Output "QA evidence $qa"
$root = Join-Path $qa 'test root'
$bin = Join-Path $root 'bin'
$version = (& "$Binaries/dissect3d-engine.exe" --version).Split(' ')[1]
if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$') { throw 'Invalid test version' }
python -B packaging/release.py stage $Binaries $Catalog "$qa/stage/bin" windows-x86_64 $version
if ($LASTEXITCODE) { throw 'Invalid staging tree' }
& $Compiler /Q /DTestInstall=1 "/DAppVersion=$version" "/DStageDir=$qa\stage" "/O$qa" packaging/windows/dissect3d.iss
if ($LASTEXITCODE) { throw 'Compilation failed' }
$setup = "$qa\Dissect3DSetup-$version-x86_64.exe"
$remove = "$root\uninstall\unins000.exe"
function Invoke-SmokeStep([string]$Name, [string]$File, [bool]$ExpectSuccess, [string[]]$Extra = @()) {
    $arguments = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',('/LOG="' + $qa + '\' + $Name + '.log"')) + $Extra
    if ($File -eq $setup) { $arguments += ('/DIR="' + $root + '"') }
    $process = Start-Process -FilePath $File -WindowStyle Hidden -PassThru -ArgumentList $arguments -Wait
    if (($process.ExitCode -eq 0) -ne $ExpectSuccess) { throw "$Name exited $($process.ExitCode)" }
    Write-Output "PASS $Name ($($process.ExitCode))"
}
Invoke-SmokeStep interruptedPayload $setup $false @('/QAINTERRUPT=payload')
if ((Test-Path "$root/install.json") -or -not (Test-Path "$root/.maintenance.pending")) {
    throw 'Interrupted payload was treated as installed'
}
Invoke-SmokeStep interruptedReceipt $setup $false @('/QAINTERRUPT=receipt')
if (-not (Test-Path "$root/install.json") -or -not (Test-Path "$root/.maintenance.pending")) {
    throw 'Interrupted receipt was treated as ready'
}
& "$bin/dissect3d-engine.exe" --data-root "$qa/blocked-store"
if (-not $LASTEXITCODE -or (Test-Path "$qa/blocked-store")) { throw 'Pending deployment admitted engine startup' }
Invoke-SmokeStep retry $setup $true
$receipt = Get-Content -Raw "$root/install.json" | ConvertFrom-Json
if ($receipt.version -ne $version -or $receipt.install_source -ne 'inno_setup') { throw 'Unexpected receipt' }
$before = (Get-FileHash "$root/install.json").Hash
$sentinel = New-Item -ItemType File -Path "$root/Engine/keep.txt" -Force -Value 'preserve'
if ($ExerciseEngine) {
    # Run from an independent native host. Keep both stores outside the install prefix.
    $profiles = @()
    $cli = "$bin/dissect3d.exe"
    $env:DISSECT3D_NO_UPDATE_CHECK = '1'
    try {
        foreach ($index in 1,2) {
            $journey = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName()))
            $env:DISSECT3D_CONFIG_FILE = Join-Path $journey.FullName 'profile.json'
            & $cli config set connection.data_root (Join-Path $journey.FullName 'store')
            if ($LASTEXITCODE) { throw 'Cannot select the test Store' }
            & $cli config set connection.engine_binary "$bin/dissect3d-engine.exe"
            if ($LASTEXITCODE) { throw 'Cannot select the installed engine' }
            & $cli --json engine start
            if ($LASTEXITCODE) { throw 'Installed engine startup failed' }
            $profiles += $env:DISSECT3D_CONFIG_FILE
            & $cli --json auth setup
            if ($LASTEXITCODE) { throw 'Authentication failed' }
            & $cli --json models list
            if ($LASTEXITCODE) { throw 'Discovery failed' }
        }
        Invoke-SmokeStep runningSetup $setup $false
        Invoke-SmokeStep runningUninstall $remove $false
    } finally {
        foreach ($profilePath in $profiles) {
            $env:DISSECT3D_CONFIG_FILE = $profilePath
            & $cli --json engine stop
            if ($LASTEXITCODE) { Write-Error "Engine stop failed for $profilePath" -ErrorAction Continue }
        }
    }
}
$lock = [IO.File]::Open("$root/.maintenance.lock", 'Open', 'ReadWrite', 'ReadWrite')
try {
    $lock.Lock(0, 1)
    Invoke-SmokeStep busySetup $setup $false
    Invoke-SmokeStep busyUninstall $remove $false
} finally { $lock.Dispose() }
Invoke-SmokeStep refusePurge $remove $false @('/PURGEDATA=1')
$foreign = New-Item -ItemType File -Path "$bin/foreign.txt" -Value 'foreign'
Invoke-SmokeStep collision $setup $false
Invoke-SmokeStep protectForeign $remove $false
if ((Get-Content $foreign.FullName) -ne 'foreign' -or (Get-FileHash "$root/install.json").Hash -ne $before) {
    throw 'Refusal changed files'
}
Remove-Item -LiteralPath $foreign.FullName
$pin = "$bin/catalog-pin.json"
Move-Item -LiteralPath $pin -Destination "$qa/missing-pin.json"
& "$bin/dissect3d-engine.exe" --verify-packaged-deployment
if (-not $LASTEXITCODE) { throw 'Accepted missing pin' }
Move-Item -LiteralPath "$qa/missing-pin.json" -Destination $pin
Move-Item -LiteralPath "$bin/dissect3d.exe" -Destination "$qa/missing-cli.exe"
Invoke-SmokeStep repair $setup $true @('/INSTALLSOURCE=install_script')
if ((Get-FileHash "$qa/missing-cli.exe").Hash -ne (Get-FileHash "$bin/dissect3d.exe").Hash) { throw 'Bad repair' }
if ((Get-Content -Raw "$root/install.json" | ConvertFrom-Json).install_source -ne 'install_script') { throw 'Wrong source' }
& "$bin/dissect3d-engine.exe" --verify-packaged-deployment
if ($LASTEXITCODE -or (Test-Path "$root/.maintenance.pending")) { throw 'Invalid deployment' }
Invoke-SmokeStep uninstall $remove $true
if ((Get-Content $sentinel.FullName) -ne 'preserve' -or (Test-Path "$root/install.json") -or
    (Test-Path "$root/.maintenance.pending") -or (Test-Path "$bin/dissect3d.exe") -or
    -not (Test-Path "$root/.maintenance.lock")) { throw 'Unexpected removal outcome' }
Write-Output 'PASS data preservation'
