# Installer and release checks

These are development tools. A successful local installation does not establish
a supported OS, a qualified model, distribution rights or publication approval.
The source scripts include placeholders. Do not publish or pipe them into a shell.

## Installer lifecycle

The [Windows installer](windows/dissect3d.iss) and
[Unix lifecycle script](scripts/uninstall.sh) own installation and removal.
The [macOS package](macos/build_pkg.sh) calls the same lifecycle script.
The shell entry points use the stable feed when no version is specified.
Set `DISSECT3D_VERSION` to fetch the manifest from that exact published tag.
To upgrade a preview to its corresponding stable version, set
`DISSECT3D_UPGRADE_FROM` to the installed preview version. The release must
list that preview in `compatible_preview_versions`.
The macOS package still needs native confirmation of this handoff.
Windows checks the native OS build and pinned Authenticode signer. Apple packages
require the approved Developer ID team and notarization. The Linux download
script requires curl, jq, GNU tar, sha256sum, flock and standard Unix utilities.

| Target | Per-user location | Normal removal |
| --- | --- | --- |
| Windows x64 | `%LOCALAPPDATA%\Dissect3D` | Windows Settings or the registered uninstaller |
| macOS arm64 | `~/Library/Application Support/Dissect3D` | `uninstall.sh` in the installation root |
| Linux x86-64 | `$XDG_DATA_HOME/dissect3d` or `~/.local/share/dissect3d` | `uninstall.sh` in the installation root |

Use the full path to the CLI under `bin` when shell integration is unavailable.
Windows offers user PATH registration. On Unix the lifecycle script accepts
`DISSECT3D_ADD_TO_PATH=1` to create a link in `~/.local/bin` where possible.

Finish jobs and stop all engines sharing the installation before maintenance.
Setup verifies the staged package and installed bytes. An interrupted
installation can leave `.maintenance.pending`. Retry with the identical
installer. An interrupted removal requires the same uninstaller. Keep the
persistent `.maintenance.lock` in place. If an unrecognized file blocks
maintenance, preserve it and inspect its ownership before retrying.

If a Unix removal stops after deleting the installed `uninstall.sh`, verify
the original package and extract its copy of `uninstall.sh` to a private
directory. On Linux it is at the top of the archive. On macOS expand the
package with `pkgutil --expand-full` and use the copy in the component's
`Scripts/payload` directory. Run that copy with the same removal arguments
as before. It finishes the pending removal directly.

### Choose what to remove

Windows Settings and `uninstall.sh` without arguments remove binaries and
preserve data. To repair a damaged owned file, reinstall the same verified
version. A foreign file or an uncertain installation must be investigated first.

Before removing data, export important results with
`dissect3d results download RESULT_ID --output DIRECTORY` outside the managed
root. Select the exact absolute engine data root. Other profiles and external
exports are outside this operation.

| Choice | Registered Windows uninstaller | Unix uninstaller |
| --- | --- | --- |
| Reclaim prepared files, caches and disposable captures, revoke client access, retain results | `/RECLAIM /DATAROOT="ABSOLUTE_PATH" /CONFIRMRECLAIM` | `--reclaim ABSOLUTE_PATH --yes` |
| Remove all managed data including results | `/PURGE /DATAROOT="ABSOLUTE_PATH" /CONFIRMFULL` | `--purge ABSOLUTE_PATH --confirm-full` |

For the [Windows script](scripts/install.ps1), set `DISSECT3D_UNINSTALL=1`,
`DISSECT3D_DATA_ROOT` and `DISSECT3D_UNINSTALL_MODE` (`reclaim` or `full`).
Set only the corresponding confirmation variable to `1`,
`DISSECT3D_CONFIRM_RECLAIM` or `DISSECT3D_CONFIRM_FULL`.

After reclamation, reinstall, select the same data root and enroll a fresh
profile with `auth setup`. To regain access to earlier results, review the
[owner-read scope](../docs/compatibility.md#owner-access-and-recovery)
before granting it. Full removal has no recovery path for unexported results.
The persistent authority lock remains. Unknown content or an unverifiable
Store can block removal. Preserve the data and retry the same selection
after resolving the blocker.

### Unpublished files after a failed job

A failed job can leave meshes in `execution/attempts/<attempt_id>/staging/`
without a matching [Store publication record](../crates/engine/src/store/managed_inventory.rs).
Full removal refuses these files even when their names match a successful
job. Wait for confirmed cleanup, export any results you need and stop the
engine. Match the attempt ID to the failed job and inspect the files. Move
only files you can identify and want to preserve outside the data root,
then retry the same confirmed removal. If ownership is unclear, leave the
files in place. Keep the Store, locks and maintenance markers intact.

## Local engineering checks

Use Python 3.11 or newer and the [repository toolchain](../README.md#getting-started-today).
Run the packaging suite on each host. OS-specific cases report skips elsewhere.

```sh
python -B -m unittest discover -s packaging/tests -v
cargo build --locked -p dissect3d-cli -p dissect3d-engine -p dissect3d-platform --bins
```

Supply a directory containing a valid `catalog-pin.json` and `catalog/`.
Use a controlled test catalog without credentials. The stage builder copies
only declared catalog objects. It excludes cached weights and runtime archives.

On native Windows, use an independent Developer PowerShell with MSVC
`dumpbin.exe` on PATH and Inno Setup 6 (tested with 6.7.4). For packaging,
build all three Core executables with the static MSVC runtime so they can
start on a clean host. Staging checks their direct DLL imports. Rebuild and
redistribute Core for runtime security fixes. This setting does not change
the separate PartCrafter runtime.

The smoke test builds a separate installer with registration
and PATH changes disabled. It creates temporary client profiles and Stores.
Run it in a disposable account if retained test credentials are a concern.

```powershell
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --locked --release --target x86_64-pc-windows-msvc -p dissect3d-cli -p dissect3d-engine -p dissect3d-platform --bins
powershell.exe -NoProfile -File packaging/tests/windows-smoke.ps1 -Binaries target/x86_64-pc-windows-msvc/release -Compiler 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' -Catalog $env:TEST_CATALOG -ExerciseEngine
```

On Linux, use a non-root account. The test creates a private temporary home
and runs the installed CLI and engine against a temporary Store.

```sh
sh packaging/tests/linux-smoke.sh target/debug "$TEST_CATALOG"
```

On Apple Silicon, stage the native binaries, then build a development package
for an isolated standard-user account. Exercise the actual Installer UI and
the command-line route on separate clean snapshots. Verify that scripts run
in the intended user domain, that the home directory is correct, and that
maintenance refuses a running engine. A local unsigned package cannot qualify
the signed distribution path.

```sh
version=$(target/debug/dissect3d-engine --version | awk '{print $2}')
python3 -B packaging/release.py stage target/debug "$TEST_CATALOG" dist/mac/bin macos-arm64 "$version"
sh packaging/macos/build_pkg.sh "$version" dist/mac dist/test.pkg
```

## Release controls

The [workflow](../.github/workflows/release.yml) accepts a protected release
tag matching the locked workspace version. The development version is rejected.
Protect release tags, the workflow and all three GitHub environments. Use
isolated ephemeral signing runners restricted to this repository and workflow.
Never expose signing credentials to pull requests.

1. The `release-review` environment supplies `RELEASE_REVIEW` as JSON with the
   exact `revision`, `rights_verified`, `origins_verified`, `scans_passed` and
   a `catalogs` map from selected host to its pin file's SHA-256. Supply
   reviewed catalog trees in `packaging/catalogs/<host>/` at that revision.
   Include a `prior_declarations` map for the same hosts. For each host, copy
   the `support` and `runtime` entries from the catalog indexes of all supported
   upgrade sources, including eligible previews. Use an empty array only for
   a host with no prior declarations. Review this list against the published
   packages. Store v5 needs the original declarations to identify managed files
   during removal. The signing check rejects missing or repinned entries.
   Do not substitute a development catalog. For PartCrafter prepare the locked
   artifacts using the [bundle builder](../adapters/partcrafter/packaging/build_bundle.py)
   with `--artifact-origin`. The [review step](review.py) checks
   `partcrafter_origin` against the pinned files. `rights_verified` covers files
   we distribute. The reviewed Windows PartCrafter runtime must mark the
   maintainer wheel and overlay as `allowed` with no unresolved items.
   Keep them `unknown` during development. A publisher download may retain
   unknown redistribution rights. Review matches the publisher transformer
   against the [runtime lock](../adapters/partcrafter/packaging/runtime-lock.json)
   independently of the maintainer archives. The installer review checks
   the current consent notice in both declarations. [Staging](release.py)
   appends the prescribed text to `notices/NOTICE` and the full agreement
   with Exhibit A to `notices/THIRD_PARTY_NOTICES` for catalogs listing
   PartCrafter. Use a matching engine.
   Review any hosted archives independently, including CRT redistribution,
   attributions and weight provenance. Check accessible source history and
   offline sets for restricted content. For covered distributions verify
   territorial permission, delivery of the full agreement and policy, the
   prescribed Notice file and enforceable downstream conditions. Keep the
   channel unpublished if those conditions cannot be met.
2. The `release-signing` environment protects signing access. Provide the same
   repository-level public identity variables to signing and assembly.
   Windows needs `WINDOWS_SIGNER_SHA256` (certificate DER), a comma-separated
   `WINDOWS_ALLOWED_BUILDS`, and `TIMESTAMP_URL`. The Windows runner label
   is `dissect3d-windows-signing`. Provision PowerShell 7.3+, MSVC DUMPBIN on PATH, SignTool,
   ISCC 6.7.4 and the certificate in the signing account. The
   `dissect3d-macos-signing` runner needs Xcode, `DEVELOPER_ID_APPLICATION`,
   `DEVELOPER_ID_INSTALLER`, `MACOS_SIGNER_TEAM_ID` and the `dissect3d`
   notarytool keychain profile. Both runners need Bash, Python 3.11+ and Rust.
3. Review the draft on clean hosts. Check signatures, notice files, catalogs,
   the complete asset list, acquisition, authenticated export, upgrade, repair,
   interruption, contention and removal. Qualify Windows 10 and 11 separately
   against identical bytes. The architecture-wide Windows route requires both.
   Linux qualification requires native Ubuntu 24.04. Keep evidence tied to
   the exact OS build, profile, revision, artifact ID and hash.
   Set `D3D_TEST_STABLE_DIR` to the downloaded files and `D3D_11A_OBSERVATIONS`
   to the independent host JSON. Run [the native comparisons](tests/test_native_package.py)
   with `python -B -m unittest discover -s packaging/tests -p test_native_package.py -v`.
   Missing observations, skipped cases and development smoke results cannot
   establish qualification.
4. The protected `release-promotion` environment supplies `VERIFIED_EVIDENCE`
   from independent host review and `APPROVED_PACKET` from the release owner.
   Both are UTF-8 JSON. The approved packet includes the SHA-256 of the exact
   evidence JSON as `evidence_sha256`. The remaining fields must match.
   [Eligibility](release.py) checks the ordered target list, revision, numeric
   release ID, asset IDs and hashes, shared Store, rights, isolation and OS
   checks. [Promotion](promote.py) also requires verified publishers, origins,
   scans, provenance, consumer workflows and clean hosts. Never derive these
   decisions from the draft itself.
   Run the read-only comparison with
   `python -B packaging/tests/check_promotion.py approved.json candidate.json`
   where the observed candidate includes the computed evidence digest.
   Dispatch from the same tag with the draft ID and independently recorded
   evidence digest. Keep dry run enabled until separate publication approval.

The bootstrap trusts the script delivery host. For download-first verification,
obtain the approved revision and filename independently, download to a new
directory, then verify **each** file including the bootstrap before running it.
Use the [GitHub CLI attestation verifier](https://cli.github.com/manual/gh_attestation_verify).

```sh
gh attestation verify "$FILE" --repo Dissect3D/dissect3D \
  --signer-workflow Dissect3D/dissect3D/.github/workflows/release.yml \
  --source-digest "$REVISION" --source-ref "refs/tags/v$VERSION"
```

Verify SHA256SUMS against the approved inventory. Before executing a native
installer, check its OS signature and expected publisher. Publishing a GitHub
release does not deploy the separate stable feed or bootstrap website.
