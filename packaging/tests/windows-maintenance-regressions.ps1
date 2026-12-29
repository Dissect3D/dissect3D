# Native Inno metadata and handoff regressions with synthetic payloads.
# TestInstall disables production registration and user PATH changes.
param([Parameter(Mandatory)][string] $Compiler)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '../..')
$evidence = (New-Item -ItemType Directory -Path "target/distribution-qa/win-maintenance-$([guid]::NewGuid().ToString('N'))").FullName
Write-Output "QA evidence $evidence"
$fixtureSource = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

public class MaintenanceFixture
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, [Out] uint[] info);

    public static int Main(string[] args)
    {
        string image = Environment.GetCommandLineArgs()[0];
        string name = Path.GetFileNameWithoutExtension(image);
        string version = "@VERSION@";
        if (args.Length == 1 && args[0] == "--version")
        {
            Console.WriteLine(name + " " + version);
            return 0;
        }
        if (name == "dissect3d-engine" && args.Length == 1 && args[0] == "--verify-packaged-deployment")
            return 0;
        if (args.Length != 4 || args[0] != "--uninstall-data" || args[3] != "--yes" ||
            !((name == "dissect3d-engine" && args[1] == "default") ||
              (name == "dissect3d-maintenance" && args[1] == "full")))
            return 9;
        string identity;
        using (var directory = CreateFile(args[2], 0, 3, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
        {
            var info = new uint[13];
            if (directory.IsInvalid || !GetFileInformationByHandle(directory, info))
                return 10;
            identity = String.Format("{0:X8}:{1:X8}:{2:X8}", info[7], info[11], info[12]);
        }
        string root = Path.GetDirectoryName(Path.GetDirectoryName(image));
        string inventory = Path.Combine(root, ".payload.inventory");
        byte[] bytes = File.ReadAllBytes(inventory);
        using (var hash = SHA256.Create())
        {
            string digest = BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            File.WriteAllText(Path.Combine(root, ".maintenance.pending"),
                "settled|" + args[1] + "|" + version + "|" + digest + "|" + identity);
        }
        File.AppendAllText(Path.Combine(args[2], "helper-called.txt"), args[1] + Environment.NewLine);
        return 0;
    }
}
'@

function New-Setup([string] $Version, [string] $CompatiblePreview) {
    $stage = Join-Path $evidence "stage-$Version"
    $bin = Join-Path $stage 'bin'
    $null = New-Item -ItemType Directory -Path "$bin/catalog", "$bin/notices"
    $fixture = Join-Path $stage 'Fixture.exe'
    Add-Type -TypeDefinition ($fixtureSource.Replace('@VERSION@', $Version).Replace('MaintenanceFixture',
        'MaintenanceFixture_' + ($Version -replace '[^a-zA-Z0-9]', '_'))) -OutputAssembly $fixture -OutputType ConsoleApplication
    foreach ($name in 'dissect3d', 'dissect3d-engine', 'dissect3d-maintenance') {
        Copy-Item -LiteralPath $fixture -Destination "$bin/$name.exe"
    }
    Set-Content -LiteralPath "$bin/catalog-pin.json" -Value '{}'
    Set-Content -LiteralPath "$bin/catalog/index.json" -Value '{}'
    Set-Content -LiteralPath "$bin/notices/LICENSE" -Value 'QA fixture'
    $arguments = @('/Q', '/DTestInstall=1', "/DAppVersion=$Version", "/DStageDir=$stage", "/O$evidence")
    if ($CompatiblePreview) { $arguments += "/DCompatiblePreviewVersions=$CompatiblePreview" }
    & $Compiler @arguments packaging/windows/dissect3d.iss | Out-Host
    if ($LASTEXITCODE) { throw "Inno Setup compilation failed for $Version" }
    Join-Path $evidence "Dissect3DSetup-$Version-x86_64.exe"
}

function Invoke-Case([string] $Name, [string] $Binary, [bool] $Success, [string[]] $Extra) {
    $arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', ('/LOG="' + (Join-Path $evidence "$Name.log") + '"'))
    $process = Start-Process -FilePath $Binary -ArgumentList ($arguments + $Extra) -WindowStyle Hidden -Wait -PassThru
    if (($process.ExitCode -eq 0) -ne $Success) { throw "$Name gave unexpected exit $($process.ExitCode)" }
    Write-Output "PASS $Name ($($process.ExitCode))"
}

$previewVersion = '0.1.0-rc.1'
$preview = New-Setup $previewVersion ''
$stable = New-Setup '0.1.0' $previewVersion
$root = Join-Path $evidence 'test root'
$installDir = '/DIR="' + $root + '"'
$remove = Join-Path $root 'uninstall/unins000.exe'
$inventory = Join-Path $root '.payload.inventory'
$pending = Join-Path $root '.maintenance.pending'
$receipt = Join-Path $root 'install.json'
$engine = Join-Path $root 'bin/dissect3d-engine.exe'
$data = Join-Path $evidence 'selected data root'
$wrongRoot = Join-Path $evidence 'different data root'
$null = New-Item -ItemType Directory -Path $data, $wrongRoot
$selectedRoot = '/DATAROOT="' + $data + '"'
$wrongSelectedRoot = '/DATAROOT="' + $wrongRoot + '"'
$version = { (Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json).version }

Invoke-Case installPreview $preview $true @($installDir)
Invoke-Case implicitPreviewTransition $stable $false @($installDir)
Invoke-Case wrongPreviewTransition $stable $false @($installDir, '/UPGRADEFROM=0.1.0-rc.2')
if ((& $version) -ne $previewVersion) { throw 'Refusal changed the active release' }
Invoke-Case explicitPreviewTransition $stable $true @($installDir, "/UPGRADEFROM=$previewVersion")
if ((& $version) -ne '0.1.0') { throw 'Explicit stable deployment did not activate' }
Invoke-Case rejectStableToPreview $preview $false @($installDir)

$engineHash = (Get-FileHash -LiteralPath $engine).Hash
$foreign = Join-Path $root 'bin/foreign.txt'
Set-Content -LiteralPath $engine -Value 'damaged engine'
$damagedHash = (Get-FileHash -LiteralPath $engine).Hash
Set-Content -LiteralPath $foreign -Value 'foreign sentinel'
Invoke-Case refuseForeignCollision $stable $false @($installDir)
if ((Get-Content -LiteralPath $foreign) -ne 'foreign sentinel' -or (Get-FileHash -LiteralPath $engine).Hash -ne $damagedHash) {
    throw 'Collision refusal modified payload'
}
Remove-Item -LiteralPath $foreign
Invoke-Case repairDamagedEngine $stable $true @($installDir)
if ((Get-FileHash -LiteralPath $engine).Hash -ne $engineHash) { throw 'Repair left damaged bytes' }

foreach ($phase in 'payload', 'receipt', 'inventory', 'pending') {
    if ($phase -ne 'payload') { Invoke-Case "installBefore-$phase" $stable $true @($installDir) }
    Invoke-Case "interrupt-$phase" $remove $false @("/QAINTERRUPT=uninstall-$phase")
    if (($phase -ne 'pending') -and -not (Test-Path -LiteralPath $pending)) { throw "Lost pending state at $phase" }
    if (($phase -in 'inventory', 'pending') -and (Test-Path -LiteralPath $inventory)) { throw "Inventory still present at $phase" }
    if (Test-Path -LiteralPath $engine) { throw "Payload still present at $phase" }
    Invoke-Case "resume-$phase" $remove $true @()
    if ((Test-Path -LiteralPath $receipt) -or (Test-Path -LiteralPath $pending) -or (Test-Path -LiteralPath $inventory)) {
        throw "Removal left metadata at $phase"
    }
}

Invoke-Case installForReclaim $stable $true @($installDir)
Invoke-Case reclaimRequiresConfirmation $remove $false @('/RECLAIM', $selectedRoot)
Invoke-Case interruptReclaim $remove $false @('/RECLAIM', '/CONFIRMRECLAIM', $selectedRoot, '/QAINTERRUPT=uninstall-inventory')
if ((Get-Content -LiteralPath "$data/helper-called.txt") -ne 'default') { throw 'Wrong reclamation helper' }
if ((Get-Content -LiteralPath $pending -Raw) -notmatch '^uninstall-complete\|settled\|default\|0\.1\.0\|[a-f0-9]{64}\|[0-9A-F:]+$') {
    throw 'Scoped receipt did not retain the settled data binding'
}
Invoke-Case refuseDifferentScope $remove $false @()
Invoke-Case refuseDifferentRoot $remove $false @('/RECLAIM', '/CONFIRMRECLAIM', $wrongSelectedRoot)
Invoke-Case resumeSettledReclaim $remove $true @('/RECLAIM', '/CONFIRMRECLAIM', $selectedRoot)
if (@(Get-Content -LiteralPath "$data/helper-called.txt").Count -ne 1) { throw 'Reclamation helper reran after settlement' }

Invoke-Case installForFullRemoval $stable $true @($installDir)
Set-Content -LiteralPath $engine -Value 'damaged engine'
Invoke-Case fullRemovalWithDamagedEngine $remove $true @('/PURGE', '/CONFIRMFULL', $selectedRoot)
if ((Get-Content -LiteralPath "$data/helper-called.txt")[-1] -ne 'full') { throw 'Wrong full removal helper' }
if (-not (Test-Path -LiteralPath (Join-Path $root '.maintenance.lock'))) { throw 'Persistent maintenance lock missing' }
