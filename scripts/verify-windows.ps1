# Full local verification for Windows.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-windows.ps1
#
# Non-interactive. Runs the protected-input check, formatting, the build
# (including the console interrupt probe example that the platform
# `windows_console_interrupt` test launches), the three strict Clippy graphs
# and the three test graphs (default workspace, engine test-support, platform
# native-test-hooks) and the Python suites. Every step runs even after
# a failure; a short summary follows and the exit status is non-zero if any
# step failed. Prerequisites are the README's: the pinned Rust toolchain, MSVC
# Build Tools with the Windows SDK, and Python 3.
#
# The detached engine needs Job Object breakaway, which a launcher Job Object
# (Cargo's included) prevents. So this script refuses to run inside a Job
# Object, compiles tests with Cargo, and runs each reported test binary
# directly (one harness thread, from its package directory). Engine lifetime
# and Job Object behavior are never relaxed to make a test pass.
#
# Each suite runs with TMPDIR/TMP/TEMP set to its own fresh directory. Afterwards
# the sweep stops processes with a unique scope marker or confirmed ancestry.
# An unconfirmed worker fixture from this target fails cleanup without a signal.
param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/..").Path
Set-Location $root

function InitializeVerifyHost {
    Add-Type @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class VerifyHost {
    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool inJob);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr CommandLineToArgvW(string commandLine, out int count);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static string[] Arguments(string commandLine) {
        int count;
        IntPtr argv = CommandLineToArgvW(commandLine, out count);
        if (argv == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            string[] arguments = new string[count];
            for (int index = 0; index < count; index++) {
                arguments[index] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, index * IntPtr.Size));
            }
            return arguments;
        } finally {
            LocalFree(argv);
        }
    }
}
'@
}
InitializeVerifyHost
$inJob = $false
if (-not [VerifyHost]::IsProcessInJob([VerifyHost]::GetCurrentProcess(), [IntPtr]::Zero, [ref]$inJob)) {
    Write-Output 'Cannot establish Job Object membership of this host'
    Write-Output 'Cleanup: no temporary scope allocated'
    exit 2
}
if ($inJob) {
    Write-Output 'Run this script from an independent terminal outside a launcher Job Object'
    Write-Output 'Cleanup: no temporary scope allocated'
    exit 2
}

# Native stderr is progress output here, not a PowerShell error.
$ErrorActionPreference = 'Continue'
$results = New-Object System.Collections.Generic.List[object]
function Record([string]$name, [bool]$ok, [Diagnostics.Stopwatch]$timer) {
    $results.Add([PSCustomObject]@{
        Step = $name
        Status = $(if ($ok) { 'PASS' } else { 'FAIL' })
        Seconds = $timer.Elapsed.TotalSeconds
    })
}
function Step([string]$name, [scriptblock]$command) {
    Write-Output "==> $name"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $global:LASTEXITCODE = 1
    try { & $command } catch {
        Write-Warning $_
        $global:LASTEXITCODE = 1
    }
    Record $name ($LASTEXITCODE -eq 0) $timer
}

function ProcessIdentity($process) {
    "$($process.ProcessId):$($process.CreationDate.Ticks)"
}

function ProcessTable {
    $table = @{}
    foreach ($process in (Get-CimInstance Win32_Process -ErrorAction Stop)) {
        $table[[uint32]$process.ProcessId] = $process
    }
    return $table
}

function ScopedAncestry($process, [hashtable]$table, [hashtable]$baseline, [datetime]$started) {
    while ($process.CreationDate -and $process.CreationDate.ToUniversalTime() -ge $started -and
        !$baseline.ContainsKey((ProcessIdentity $process))) {
        $parent = $table[[uint32]$process.ParentProcessId]
        # Ignore a reused parent PID and keep the walk strictly ordered.
        if (!$parent -or !$parent.CreationDate -or
            $parent.CreationDate.ToUniversalTime() -ge $process.CreationDate.ToUniversalTime()) { return $false }
        if ($parent.ProcessId -eq $PID) { return $baseline.ContainsKey((ProcessIdentity $parent)) }
        $process = $parent
    }
    return $false
}

function ProcessScope($process, [string[]]$forms, [string]$workerDir, [hashtable]$baseline,
    [hashtable]$table, [datetime]$started = [datetime]::MinValue) {
    if ($process.ProcessId -eq $PID -or $baseline.ContainsKey((ProcessIdentity $process))) { return }
    if ($table -and (ScopedAncestry $process $table $baseline $started)) { return 'owned' }
    if ($process.CommandLine) {
        foreach ($argument in ([VerifyHost]::Arguments($process.CommandLine) | Select-Object -Skip 1)) {
            $path = $argument
            if ($argument -match '^--?[a-zA-Z0-9_-]+=(.+)$') { $path = $Matches[1] }
            try {
                # Drive-relative arguments depend on the child's working
                # directory and cannot prove an absolute scope.
                if (![IO.Path]::IsPathRooted($path) -or $path -notmatch '^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
                    continue
                }
                $path = [IO.Path]::GetFullPath($path)
            } catch {
                # An arbitrary non-path argument is not an ownership marker.
                continue
            }
            foreach ($form in $forms) {
                if ([string]::Equals($path, $form, [StringComparison]::OrdinalIgnoreCase) -or
                    $path.StartsWith("$form\", [StringComparison]::OrdinalIgnoreCase)) {
                    return 'owned'
                }
            }
        }
    }
    # The self-reexecuting worker fixture uses fixed argv and can clear its
    # inherited environment. A new PID and an exact target path detect a
    # surviving candidate, but cannot establish ownership on a shared host.
    if ($process.Name -match '^worker_containment-[0-9a-f]+\.exe$' -and
        (!$process.CommandLine -or $process.CommandLine -match '\s--exact\s+worker_child\s+--nocapture(?:\s|$)') -and
        (!$process.ExecutablePath -or [string]::Equals(
            (Split-Path -Parent $process.ExecutablePath), $workerDir, [StringComparison]::OrdinalIgnoreCase
        ))) {
        return 'inconclusive'
    }
}

function CleanupProcessScope($process, [string[]]$forms, [string]$workerDir, [hashtable]$baseline,
    [hashtable]$current, [hashtable]$ancestry, [datetime]$started) {
    $scope = ProcessScope $process $forms $workerDir $baseline $current $started
    if ($scope) { return $scope }
    # A parent seen in an earlier snapshot may have exited and its PID may
    # already have been reused. Remember that chain only to report uncertainty.
    if ($process.ProcessId -ne $PID -and (ScopedAncestry $process $ancestry $baseline $started)) {
        return 'inconclusive'
    }
}

function RemainingProcesses([hashtable]$initial, [hashtable]$current, [string[]]$forms,
    [string]$workerDir, [hashtable]$baseline, [datetime]$started) {
    # Preserve observed parents that exited during cleanup. Prefer a live
    # record on PID reuse.
    $ancestry = $initial.Clone()
    foreach ($id in $current.Keys) { $ancestry[$id] = $current[$id] }
    $current.Values | Where-Object {
        CleanupProcessScope $_ $forms $workerDir $baseline $current $ancestry $started
    }
}

function Sweep([string]$name, [string]$directory, [string]$tempBase, [hashtable]$baseline, [datetime]$started) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    try {
        # Windows paths are case-insensitive and may appear in 8.3 short form.
        $forms = @($directory)
        $shortPath = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($directory).ShortPath
        if ($shortPath) { $forms += $shortPath }
        if (!$baseline) { throw 'Process baseline is unavailable' }
        $workerDir = Join-Path $target 'debug\deps'
        $ancestry = @{}
        $attempted = @{}
        $reportedInconclusive = @{}
        $ok = $true
        # A process can become visible while its parent is being stopped.
        # Bound the stop passes so continuously spawning fixtures cannot hang cleanup.
        $remaining = $null
        for ($pass = 0; $pass -lt 3; $pass++) {
            $table = ProcessTable
            foreach ($id in $table.Keys) { $ancestry[$id] = $table[$id] }
            $attemptedThisPass = $false
            foreach ($process in $table.Values) {
                $scope = CleanupProcessScope $process $forms $workerDir $baseline $table $ancestry $started
                if (!$scope) { continue }
                $ok = $false
                $identity = ProcessIdentity $process
                if ($scope -eq 'inconclusive' -or !$process.CreationDate) {
                    if (!$reportedInconclusive.ContainsKey($identity)) {
                        Write-Output "Cleanup ${name}: inconclusive PID $($process.ProcessId); process was not signaled"
                        $reportedInconclusive[$identity] = $true
                    }
                    continue
                }
                if ($attempted.ContainsKey($identity)) { continue }
                $attempted[$identity] = $true
                $attemptedThisPass = $true
                $handleOwner = $null
                try {
                    $handleOwner = [Diagnostics.Process]::GetProcessById($process.ProcessId)
                    # Pin the handle before checking identity again. Kill and
                    # WaitForExit then operate on that process instance.
                    $null = $handleOwner.Handle
                    $current = Get-CimInstance Win32_Process -Filter "ProcessId = $($process.ProcessId)" -ErrorAction Stop
                    # Keep this pass's live ancestry for the same pinned
                    # child if an earlier stop already removed its parent.
                    if (!$current -or (ProcessIdentity $current) -cne $identity -or
                        (ProcessScope $current $forms $workerDir $baseline $table $started) -cne 'owned') {
                        Write-Output "Cleanup ${name}: PID $($process.ProcessId) exited or scope could not be reconfirmed"
                        continue
                    }
                    $handleOwner.Kill()
                    if (!$handleOwner.WaitForExit(2000)) {
                        throw 'Process did not exit after stop'
                    }
                    Write-Output "Cleanup ${name}: stopped PID $($process.ProcessId)"
                } catch {
                    Write-Warning "Cleanup ${name}: could not confirm stop of PID $($process.ProcessId): $_"
                } finally {
                    if ($handleOwner) { $handleOwner.Dispose() }
                }
            }
            if ($pass -gt 0 -and !$attemptedThisPass) {
                $remaining = @(RemainingProcesses $ancestry $table $forms $workerDir $baseline $started)
                break
            }
        }
        if ($null -eq $remaining) {
            $remaining = @(RemainingProcesses $ancestry (ProcessTable) $forms $workerDir $baseline $started)
        }
        if ($ok -and $remaining.Count -eq 0) {
            Write-Output "Cleanup ${name}: no leaked processes"
        } else {
            $ok = $false
            Write-Output "Cleanup ${name}: $($remaining.Count) scoped or inconclusive processes after stop"
        }
    } catch {
        $ok = $false
        Write-Warning "Cleanup ${name}: process scan failed: $_"
    }
    try {
        $item = Get-Item -LiteralPath $directory -ErrorAction Stop
        if (![string]::Equals($item.Parent.FullName, $tempBase, [StringComparison]::OrdinalIgnoreCase) -or
            $item.Name -notmatch '^d3d-[0-9a-f]{8}$' -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Invalid verification temporary scope: $directory"
        }
        Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $item.FullName) { throw 'Temporary scope persists' }
        Write-Output "Cleanup ${name}: temporary directory removed"
    } catch {
        Write-Warning "Cleanup ${name}: temporary directory removal failed: $_"
        $ok = $false
    }
    Record "$name cleanup" $ok $timer
}

function ScopedStep([string]$name, [scriptblock]$command) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $directory = $null
    $baseline = $null
    $started = [datetime]::MinValue
    $savedTmpdir = $env:TMPDIR
    $savedTmp = $env:TMP
    $savedTemp = $env:TEMP
    try {
        # Short so deep test-created paths stay within MAX_PATH.
        $tempBase = (Get-Item -LiteralPath ([IO.Path]::GetTempPath()) -ErrorAction Stop).FullName.TrimEnd('\')
        $path = Join-Path $tempBase ("d3d-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        $directory = (New-Item -ItemType Directory -Path $path -ErrorAction Stop).FullName
        $initial = ProcessTable
        if (!$initial[[uint32]$PID].CreationDate) { throw 'Verifier process identity is unavailable' }
        $identities = @{}
        foreach ($process in $initial.Values) {
            $identities[(ProcessIdentity $process)] = $true
        }
        $baseline = $identities
        $env:TMPDIR = $directory
        $env:TMP = $directory
        $env:TEMP = $directory
        $started = [datetime]::UtcNow
        Step $name $command
    } catch {
        Write-Warning "${name}: $_"
        Record $name $false $timer
    } finally {
        $env:TMPDIR = $savedTmpdir
        $env:TMP = $savedTmp
        $env:TEMP = $savedTemp
        if ($directory) {
            Sweep $name $directory $tempBase $baseline $started
        } else {
            Write-Output "Cleanup ${name}: no temporary scope allocated"
            Record "$name cleanup" $false $timer
        }
    }
}

function TestGraph([string]$name, [string[]]$cargoArgs) {
    ScopedStep $name {
        # Compiler diagnostics stay on the console; only JSON is collected.
        $json = & cargo test @cargoArgs --locked --no-run --message-format=json
        if ($LASTEXITCODE -ne 0) { return }
        $artifacts = @($json | ForEach-Object { try { ConvertFrom-Json $_ } catch { $null } } |
            Where-Object { $_ -and $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable })
        Write-Output "Discovered $($artifacts.Count) Cargo test executables"
        $failed = $false
        $summaries = New-Object System.Collections.Generic.List[string]
        foreach ($artifact in $artifacts) {
            $package = Split-Path -Parent $artifact.manifest_path
            $label = "$($artifact.target.kind -join ','):$($artifact.target.name)"
            $savedManifest = $env:CARGO_MANIFEST_DIR
            $location = $false
            try {
                Push-Location -LiteralPath $package -ErrorAction Stop
                $location = $true
                $env:CARGO_MANIFEST_DIR = $package
                $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifact.executable -ErrorAction Stop).Hash
                Write-Output "$label SHA-256 $digest $($artifact.executable)"
                $before = $summaries.Count
                $global:LASTEXITCODE = 1
                & $artifact.executable --test-threads=1 | ForEach-Object {
                    if ($_ -like 'test result: *') { $summaries.Add($_) }
                    Write-Output $_
                }
                if ($LASTEXITCODE -ne 0 -or $summaries.Count -eq $before) {
                    Write-Warning "Failed or missing test result in ${name}: $label"
                    $failed = $true
                }
            } catch {
                Write-Warning "Failed test binary in ${name}: $label : $_"
                $failed = $true
            } finally {
                $env:CARGO_MANIFEST_DIR = $savedManifest
                if ($location) { Pop-Location }
            }
        }
        $global:LASTEXITCODE = 1
        if ($summaries.Count -eq 0) {
            Write-Output 'No Rust test harness results'
            return
        }
        $summaries | & $Python -B scripts/verify_suites.py rust-summary
        if ($failed) { $global:LASTEXITCODE = 1 }
    }
}

Write-Output "Host: Windows $([Environment]::OSVersion.Version) $env:PROCESSOR_ARCHITECTURE (outside Job Object)"
$revision = git rev-parse HEAD 2>$null
if ($LASTEXITCODE -ne 0) { $revision = 'unknown' }
Write-Output "Revision: $revision"
Write-Output "Cargo.lock SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath Cargo.lock).Hash)"
cargo --version
& $Python --version

$metadata = & cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
$target = $metadata.target_directory
if ($LASTEXITCODE -ne 0 -or -not $target) {
    Write-Output 'Cannot resolve the Cargo target directory (cargo metadata)'
    Write-Output 'Cleanup: no temporary scope allocated'
    exit 2
}

Step 'protected inputs' { & $Python -B scripts/verify_protected_inputs.py }
ScopedStep 'Python adapter host' { & $Python -B scripts/verify_suites.py python dissect3d_adapter_host/tests }
ScopedStep 'Python conformance' { & $Python -B scripts/verify_suites.py python dissect3d_conformance/tests }
ScopedStep 'Python client' { & $Python -B scripts/verify_suites.py python dissect3d_client/tests }
ScopedStep 'Adapter packaging' { & $Python -B scripts/verify_suites.py python adapters/partcrafter/packaging/tests }
ScopedStep 'Python verifier' { & $Python -B scripts/verify_suites.py python scripts/tests }
Step 'fmt' { & cargo fmt --all -- --check }
Step 'build workspace' { & cargo build --workspace --locked }
Step 'build test-support examples' { & cargo build -p dissect3d-engine --features test-support --examples --locked }
Step 'build console interrupt probe' { & cargo build -p dissect3d-platform --example console_interrupt_probe --locked }
Step 'clippy default' { & cargo clippy --workspace --all-targets --locked -- -D warnings }
Step 'clippy engine test-support' { & cargo clippy -p dissect3d-engine --all-targets --features test-support --locked -- -D warnings }
Step 'clippy platform native-test-hooks' { & cargo clippy -p dissect3d-platform --all-targets --features native-test-hooks --locked -- -D warnings }

$env:DISSECT3D_TEST_ENGINE = Join-Path $target 'debug/dissect3d-engine.exe'
$env:DISSECT3D_TEST_PYTHON = $Python
$env:DISSECT3D_TEST_CLI = Join-Path $target 'debug/dissect3d.exe'
$env:DISSECT3D_TEST_DISCOVERY_ENGINE = Join-Path $target 'debug/examples/discovery_test_host.exe'
$env:DISSECT3D_TEST_SUBMISSION_ENGINE = Join-Path $target 'debug/examples/submission_test_host.exe'
$env:DISSECT3D_TEST_SUBMISSION_TOOL = Join-Path $target 'debug/examples/submission_fixture_tool.exe'
$env:DISSECT3D_TEST_EXECUTION_ENGINE = Join-Path $target 'debug/examples/execution_test_host.exe'
$env:DISSECT3D_TEST_EXECUTION_TOOL = Join-Path $target 'debug/examples/execution_fixture_tool.exe'

Step 'fixture binary SHA-256' {
    $binaries = @(
        $env:DISSECT3D_TEST_ENGINE, $env:DISSECT3D_TEST_CLI, $env:DISSECT3D_TEST_DISCOVERY_ENGINE,
        $env:DISSECT3D_TEST_SUBMISSION_ENGINE, $env:DISSECT3D_TEST_SUBMISSION_TOOL,
        $env:DISSECT3D_TEST_EXECUTION_ENGINE, $env:DISSECT3D_TEST_EXECUTION_TOOL,
        (Join-Path $target 'debug/examples/console_interrupt_probe.exe')
    )
    Get-FileHash -Algorithm SHA256 -LiteralPath $binaries -ErrorAction Stop |
        ForEach-Object { Write-Output "SHA-256 $($_.Hash) $($_.Path)" }
    $global:LASTEXITCODE = 0
}

TestGraph 'tests default workspace' @('--workspace', '--all-targets')
TestGraph 'tests engine test-support' @('-p', 'dissect3d-engine', '--features', 'test-support', '--lib', '--tests')
TestGraph 'tests platform native-test-hooks' @('-p', 'dissect3d-platform', '--features', 'native-test-hooks', '--lib', '--tests')

# Detect an omitted or duplicate required step as well as failed commands.
$requiredSteps = @(
    'protected inputs', 'Python adapter host', 'Python adapter host cleanup',
    'Python conformance', 'Python conformance cleanup', 'Python client', 'Python client cleanup',
    'Adapter packaging', 'Adapter packaging cleanup', 'Python verifier', 'Python verifier cleanup',
    'fmt', 'build workspace', 'build test-support examples', 'build console interrupt probe', 'clippy default',
    'clippy engine test-support', 'clippy platform native-test-hooks', 'fixture binary SHA-256',
    'tests default workspace', 'tests default workspace cleanup',
    'tests engine test-support', 'tests engine test-support cleanup',
    'tests platform native-test-hooks', 'tests platform native-test-hooks cleanup'
)
if (($results.Step -join '|') -cne ($requiredSteps -join '|')) {
    Write-Output 'Missing, duplicate or reordered verifier step'
    Record 'required steps' $false ([Diagnostics.Stopwatch]::StartNew())
}

Write-Output ''
Write-Output "Summary (Windows $([Environment]::OSVersion.Version) $env:PROCESSOR_ARCHITECTURE):"
$results | ForEach-Object { Write-Output ('{0,-6} {1,8:F2}s {2}' -f $_.Status, $_.Seconds, $_.Step) }
$failedSteps = @($results | Where-Object { $_.Status -ne 'PASS' }).Count
if ($failedSteps -gt 0) { Write-Output "FAILED: $failedSteps step(s)"; exit 1 }
Write-Output 'ALL PASSED'
exit 0
