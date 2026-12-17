# Getting started from source

This walkthrough is for someone evaluating the local service from a source
checkout. It builds the CLI and engine, enrolls a fresh CLI profile, checks
discovery and stops the engine. Use a fresh build directory without a
`catalog-pin.json` beside the engine executable. This leaves the catalog empty
for the walkthrough. No model runs.

## Before you begin

Use a native Windows, Linux (including WSL2), or macOS environment with the
[pinned Rust toolchain](../rust-toolchain.toml), a native linker and C
toolchain. Windows needs MSVC Build Tools and the Windows SDK. The first build
needs cached Cargo dependencies or network access. See the
[README](../README.md#getting-started-today) for verification prerequisites
and host-specific test commands.

Choose a short, local path. Use ext4 on Linux or WSL2, APFS on macOS and
a fixed NTFS volume outside cloud sync folders on Windows. On Unix the
absolute path ending in `store/run/bootstrap.sock` must be under 104 bytes.
The commands assume your Linux home directory or the macOS `/private/tmp`
directory meets these requirements. On Windows check the temporary directory.

Run from the repository root. Use a fresh private directory for this journey;
it contains a CLI profile, credentials and the engine data root. Clear any
existing `DISSECT3D_*` environment variables in the shell first so they do
not change the selected configuration. The examples build into Cargo's default
`target` directory; if `CARGO_TARGET_DIR` is set, use the corresponding
absolute binary paths instead. Keep this shell open through shutdown.

## Build and configure

On Linux or macOS:

```sh
cargo build --locked -p dissect3d-cli -p dissect3d-engine
umask 077
base="$HOME"
if [ "$(uname -s)" = Darwin ]; then base=/private/tmp; fi
journey_root="$(mktemp -d "$base/d3d.XXXXXX")" || exit 1
export DISSECT3D_CONFIG_FILE="$journey_root/profile.json"
cli="$(pwd)/target/debug/dissect3d"
engine="$(pwd)/target/debug/dissect3d-engine"
"$cli" config set connection.data_root "$journey_root/store"
"$cli" config set connection.engine_binary "$engine"
```

On Windows, open an independent PowerShell terminal. A launcher that
restricts child processes can prevent the engine from starting. If you get
`engine_start_failed` from that launcher, retry from an independent terminal
with the same profile and binary paths.

```powershell
cargo build --locked -p dissect3d-cli -p dissect3d-engine
$journeyRoot = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $journeyRoot | Out-Null
$env:DISSECT3D_CONFIG_FILE = Join-Path $journeyRoot 'profile.json'
$cli = Join-Path (Get-Location).Path 'target\debug\dissect3d.exe'
$engine = Join-Path (Get-Location).Path 'target\debug\dissect3d-engine.exe'
& $cli config set connection.data_root (Join-Path $journeyRoot 'store')
& $cli config set connection.engine_binary $engine
```

Stop if the build or a configuration command fails. The profile selects the
engine binary and data root; the engine owns the data root and its Store.

## Start, enroll and discover

On Linux or macOS:

```sh
"$cli" --json engine start
"$cli" --json auth setup
"$cli" --json models list
"$cli" --json runtimes list
"$cli" --json tasks list
"$cli" --json engine stop
```

On Windows PowerShell, use the same arguments with the call operator:

```powershell
& $cli --json engine start
& $cli --json auth setup
& $cli --json models list
& $cli --json runtimes list
& $cli --json tasks list
& $cli --json engine stop
```

Run each command only after the previous one succeeds. Successful JSON output
has `ok: true`; each discovery response has an empty `data.items` array for
the normal engine. For a clean shutdown, check that both
`data.receipt_confirmed` and `data.process_exit_confirmed` are true, even when the envelope reports success.
If either is false, keep the directory and check the engine status before cleanup.
Enrollment binds this profile to the engine;
retain it if you intend to return to the same data root.

## Errors and recovery

An `engine_unavailable` error means the selected engine is unavailable; check
that startup succeeded and that the profile points to the intended binary and
data root. `unauthorized` means the profile is not authorized for that engine;
check the selected profile and enrollment. An `incompatible` error means the
engine does not match the profile or CLI. `storage_error` indicates protected
profile storage is unavailable. For an incompatible development store, follow
the [recovery procedure](../ARCHITECTURE.md#earlier-development-stores) before
changing its files. The empty catalog cannot satisfy a model run; an unsupported
operation can return `operation_unavailable`.

After a confirmed stop, delete the disposable journey directory if you no
longer need its data and credentials, and clear `DISSECT3D_CONFIG_FILE` from
the shell. If stop fails, retain the directory and resolve the running engine
before deleting it. Do not delete a data root belonging to another installation.

## Ownership and verification

The [CLI configuration](../crates/cli/src/config.rs) owns the profile keys;
the [engine startup](../crates/engine/src/startup.rs) and
[Store](../crates/engine/src/store.rs) own startup and durable metadata.
The [discovery service](../crates/engine/src/support.rs) owns catalog resolution.
On 2026-12-13, the walkthrough passed with matching CLI and engine builds
on Windows and Ubuntu 24.04 under WSL2. Native Apple Silicon verification
is pending.
