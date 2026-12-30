# Dissect3D

<!-- PH3-BRANCH -->
> **Temporary PH-3 worktree.** Start with the [branch handoff](PH3-HANDOFF.md).
> This checkout is for macOS planning, local controls and CPU fixture work for
> FEAT-17a. Resume first-release work in the original FEAT-11a checkout.
<!-- /PH3-BRANCH -->

Dissect3D runs 3D processing jobs on your computer. Use the command line or
a local application to prepare a model, submit an input, track progress and
download the resulting meshes. For example, the PartCrafter integration can
generate separate mesh parts from an image.

The engine runs each job in a supervised worker and checks the results before
making them available over its authenticated local HTTPS API. It stores job
metadata in SQLite and keeps captured inputs and result files on disk.

A source build starts with an empty model catalog. You can start the engine
and enroll a client. To run a model, first
[configure a catalog](docs/compatibility.md#local-catalog-selection) and
prepare the model and its runtime.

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
- List the models, runtimes and tasks in the catalog. Prepare the files for
  a selected profile and verify that they are ready to use.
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
This evaluation covers only that configuration. Release testing and native
Apple Silicon MPS testing are still pending.

The [installer and release checks](packaging/README.md) are under development.
Use the source-build instructions below until a signed release lists your target.
The installer scripts in this checkout are templates and do not contain the
approved release identities.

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
On Windows, choose a short private path for PartCrafter. In deeply nested
stores, Python can fail to load a DLL even after runtime installation succeeds.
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

Dissect3D uses [Apache-2.0](LICENSE). Third-party code, models and runtimes
retain their own terms. See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md).

### Additional model terms

Review `dissect3d models show <model>` and `dissect3d runtimes show <runtime>`
before preparation. The Windows [PartCrafter integration](adapters/partcrafter/partcrafter_object/NOTICE)
uses a transformer supplied by the upstream publisher. The engine acquires
it separately from the [weights](adapters/partcrafter/packaging/assets-lock.json)
during preparation.
For PartCrafter, Dissect3D provisionally applies the
[Tencent agreement and acceptable use policy](https://github.com/wgsxm/PartCrafter/blob/3d773bf02fad51c7ab31a5615573fec93b287b30/src/models/transformers/partcrafter_transformer.py#L9-L91).
Do not use this integration in the European Union or use, reproduce, modify,
distribute or display covered results there. Consider who can access meshes
you publish online. For offline review see the [full terms](adapters/partcrafter/packaging/terms/LICENSE-Tencent-Hunyuan.txt)
or the installed `notices/THIRD_PARTY_NOTICES` in packages listing PartCrafter.
Commercial conditions and restrictions on improving
other large language models also apply. These conditions concern this
integration. Project-owned Core remains Apache-2.0.

When a model or runtime requires additional terms, the interactive CLI asks
you to accept them before acquiring files, including during offline imports.
Declining stops preparation. The engine skips the prompt for the same client
while it retains a matching acceptance record. If the notice changes or the
record is lost, you must accept the terms again.

For automation, review the terms and confirm your use is permitted before
passing `--accept-license` to either prepare command. If `run --prepare`
reports that acceptance is required, run the appropriate prepare command
first, then retry the job. Network and evaluation permissions are separate.
See [license acceptance](docs/compatibility.md#license-acceptance) for version
compatibility and [managed Python modules](docs/compatibility.md#managed-python-modules)
for offline setup.
