# Dissect3D

Dissect3D is a local service and command-line client for 3D processing. It
prepares configured models and runtimes, runs jobs in supervised workers, and
makes validated results available to local clients. The engine exposes an
authenticated loopback HTTPS API, stores job metadata in SQLite, and keeps
captured inputs and result files on disk.

[Build from source](docs/getting-started.md) · [Documentation](docs/index.md) ·
[Architecture](ARCHITECTURE.md) · [Compatibility](docs/compatibility.md)

## Current capabilities

- Use the [Python client](docs/independent-clients.md) to connect with an enrolled
  profile, call the local HTTPS API, recover submissions and download
  verified artifacts. It uses the standard library and the local CLI.
- [Export and reopen a whole mesh](docs/portable-mesh.md) with the
  controlled GLB copy task. Its position-only profile demonstrates
  verified recapture for a second job.
- Start, inspect and stop the engine, and enroll and revoke CLI access.
- Discover declared models, runtimes and tasks, and explicitly prepare and
  verify declared profiles. A source build ships without a catalog pin.
  Discovery then returns no models and dispatch stays inactive. A deployment
  can [select a local catalog](docs/compatibility.md#local-catalog-selection)
  at startup.
- Submit bounded jobs to a catalog that provides eligible support, recover
  submissions by replaying the exact request, and list or show the current
  client's jobs. A new empty CLI profile can request queued-submission grants
  with `auth setup --submission-access`.
- Grant a replacement client read access to jobs and results, and look up
  receipts for requests whose replies were lost. Existing CLI profiles need a
  verified trust pin before using their credentials. See
  [owner access and recovery](docs/compatibility.md#owner-access-and-recovery).
- Read committed result metadata, manifests, artifacts and storage information
  through the API or the CLI's `results` and `storage` commands. A fresh data
  root has no results. The [storage lifecycle API](docs/compatibility.md#storage-lifecycle)
  supports opt-in result and captured-input deletion.

The explicit `test-support` host exercises CPU fixture execution. It schedules
eligible queued jobs in FIFO order, supervises the worker, verifies cleanup and
publishes validated results. With that host, the CLI can use `run`,
`jobs watch|wait|cancel|retry`, and `jobs recover` for execution and retry.
Use `auth setup --execution-access` or `auth authorize --execution-access`
to request execution access for the controlled flow.

The controlled mesh-copy flow has run on native Windows 10 Pro 22H2 x86-64 and
Apple Silicon macOS, covering worker cleanup, validated publication, authenticated
download without overwriting existing files, and result retention after restart.
Native Windows and Ubuntu 24.04 under WSL2 have exercised controlled execution
with prepared profiles. Interactive `Esc` detachment was verified on Windows
and WSL2 and on Apple Silicon macOS 15.7.9 (24G830) at `32cccd1`. The macOS
polling tests verified detachment without cancellation, terminal restoration,
and handling of bare `Esc` and ANSI escape sequences. Detachment on the current
candidate remains unverified on native macOS and bare-metal Ubuntu.
macOS cleanup is confirmed for workers that never fork. Forked worker trees
remain unconfirmed. Core verification and physical power-loss verification
remain incomplete.

A separately pinned PartCrafter FP16 deployment passed local evaluation on
Windows 10 Pro 22H2 x86-64 with an NVIDIA RTX 3050 and driver 621.14.
Tested-profile promotion, release qualification and native Apple Silicon MPS
qualification remain open.

For an incompatible data root, follow the
[development store recovery procedure](ARCHITECTURE.md#earlier-development-stores).

## Offline preparation

For a supported, pinned catalog profile, place all declared runtime and
model files in one directory outside the managed root. Name each file by
its 64-character lowercase SHA-256 digest, without an extension. Keep your
originals. Set `DISSECT3D_OFFLINE_SET` to that directory's absolute path
before starting the engine. Restart a running engine to change sources.

Use `runtimes prepare` or `models prepare` with the matching catalog
selection. Omit acquisition credentials. The engine verifies the local
components against the catalog and refuses missing or changed files
without fetching replacements. A local set cannot add a catalog entry
or a custom driver. The default checkout ships an empty catalog.
Unset the variable and restart to restore online acquisition.

## Local maintenance

Select an absolute private data directory with `dissect3d config set
connection.data_root PATH` before starting the engine. Changing this setting
selects another store. It does not move data or stop an existing engine.
Keep the CLI and engine binaries together or configure `connection.engine_binary`.

Stop the selected engine before previewing or applying maintenance.
Omit `--yes` to see eligible logical bytes and blockers. Use the exact
installed ID from discovery. Remove dependent models before their runtime.

```sh
dissect3d models remove MODEL_ID
dissect3d models remove MODEL_ID --yes
dissect3d runtimes remove RUNTIME_ID
dissect3d runtimes remove RUNTIME_ID --yes
dissect3d storage retention
dissect3d storage retention --days 30
dissect3d storage retention --days 30 --yes
dissect3d storage retention --keep --yes
```

New stores retain job-bound captured inputs for 30 days from capture by
default. Existing stores keep them until you opt in. Expiry waits for
terminal jobs, confirmed cleanup and released pins. It can prevent linked
retries and new submissions from reusing those copies. Receipts, results,
original files and exports survive. See [storage lifecycle](docs/compatibility.md#storage-lifecycle)
for recovery and compatibility details.

To leave GPU memory for other applications, set
`DISSECT3D_VRAM_HEADROOM_BYTES` to a nonnegative byte count before engine
startup. The default is zero. This setting affects admission against observed
free memory. It does not reserve memory in the driver.

## Getting started today

For a walkthrough from source build to enrollment, discovery and shutdown,
see [Getting started from source](docs/getting-started.md).

To build and verify the checkout, use Rust 1.99.1 with rustfmt and Clippy
as pinned in [rust-toolchain.toml](rust-toolchain.toml), a native
linker and C toolchain (MSVC Build Tools and Windows SDK on Windows), and
Python 3 with OpenSSL-backed TLS. The verification scripts use the Python
standard library. The first Cargo build needs cached registry dependencies or
network access.

On Linux (including WSL2) and macOS:

```sh
scripts/verify-unix.sh
```

On Windows, run the full verifier from an independent PowerShell terminal outside a
launcher Job Object. The verifier builds with Cargo and runs the test binaries
directly so the detached engine can start with its required lifetime.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-windows.ps1
```

The runners check the protected inputs, format, build, run strict Clippy,
and test the default, engine `test-support` and platform `native-test-hooks`
graphs. They also run the Python adapter-host, conformance, client,
adapter packaging and verifier suites.
They fail on missing or empty suites and check for leftover files and processes.
A surviving worker fixture whose ownership is uncertain fails the cleanup check.
For isolated verification, use an absolute `CARGO_TARGET_DIR`
on the host's native filesystem. The GitHub-hosted Windows job runs
[`verify-windows-hosted.ps1`](scripts/verify-windows-hosted.ps1) for protected
inputs, formatting, the workspace build, all three Clippy graphs, and API tests.
Run the full verifier separately for native lifecycle, cleanup, and the other
test suites.

Run `python -B scripts/verify_protected_inputs.py` to check the protected bytes
separately. The verifier scripts contain the commands and environment settings
for individual test graphs. The CLI lists implemented commands with
`target/debug/dissect3d --help` (use `target/debug/dissect3d.exe --help` on
Windows).

## Contributing

Use the [architecture map](ARCHITECTURE.md) to locate code and tests and the
[engineering rules](docs/engineering.md) to verify changes. Check the
[compatibility register](docs/compatibility.md) for affected formats and
behavior. Describe the resulting behavior, the checks you ran and any
unverified cases in your change.

## License

Dissect3D's code and documentation use the [MIT license](LICENSE).
Third-party code, model weights and runtime components retain their own
licenses and access terms.

Before preparing a model, review the publisher, revision, rights and limitations
in `dissect3d --json models show` and `dissect3d --json runtimes show` for
your selection. Users are responsible for complying with the terms governing
acquisition, use and onward sharing. Distributors must review the materials
they supply, including source archives and offline packages.

The [PartCrafter integration](adapters/partcrafter/partcrafter_object/NOTICE)
is under review for worldwide distribution. Its evaluation wheel supplies
the adapter entry point. The new Windows profile obtains the
[transformer](https://github.com/wgsxm/PartCrafter/blob/3d773bf02fad51c7ab31a5615573fec93b287b30/src/models/transformers/partcrafter_transformer.py)
as executable Python code from the publisher during runtime preparation.
Review its embedded territorial restrictions before proceeding. The
[weights](adapters/partcrafter/packaging/assets-lock.json) remain separate.
See [managed Python modules](docs/compatibility.md#managed-python-modules)
for engine compatibility and offline setup.
