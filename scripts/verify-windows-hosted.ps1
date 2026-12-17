# Hosted Windows checks can run inside a launcher Job Object. Use
# verify-windows.ps1 from an independent terminal for full native verification.
param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function RunCheck([string]$Name, [scriptblock]$Command) {
    Write-Output "==> $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Output "FAILED: $Name"
        exit $LASTEXITCODE
    }
}

Write-Output 'Scope: hosted Windows protected inputs, formatting, build, Clippy and API tests.'
Write-Output 'Full native verification, including detached engine tests, requires verify-windows.ps1 outside a launcher Job Object.'
RunCheck 'revision' { git rev-parse HEAD }
Write-Output "Cargo.lock SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath Cargo.lock).Hash)"
RunCheck 'protected inputs' { & $Python -B scripts/verify_protected_inputs.py }
RunCheck 'fmt' { cargo fmt --all -- --check }
RunCheck 'build workspace' { cargo build --workspace --locked }
RunCheck 'clippy default' { cargo clippy --workspace --all-targets --locked -- -D warnings }
RunCheck 'clippy engine test-support' { cargo clippy -p dissect3d-engine --all-targets --features test-support --locked -- -D warnings }
RunCheck 'clippy platform native-test-hooks' { cargo clippy -p dissect3d-platform --all-targets --features native-test-hooks --locked -- -D warnings }
RunCheck 'API tests' { cargo test -p dissect3d-api --lib --tests --locked }
Write-Output 'HOSTED WINDOWS CHECKS PASSED'
exit 0
