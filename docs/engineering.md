# Engineering and verification

Start with the [architecture map](../ARCHITECTURE.md) and check the
[compatibility register](compatibility.md) for the surface you are changing.
The public checkout contains the source, fixtures, configuration, and
verification commands needed for repository development.

1. **Keep dependency direction explicit.** The CLI uses the API and connection
   crates. Native handles and OS calls belong in the platform crate. Inside
   the engine, HTTP calls services and services call the Store. Share narrow
   types below their callers and preserve the authority that constructs them.
2. **Keep durable writes under one owner.** The Store actor owns SQLite and
   serializes admission, resource accounting, and terminal transitions. Hold
   verified input pins through commit and recompute exact replay at the Store.
   Coordinate external file publication and cleanup with committed references.
   Preserve crash recovery and before-write refusal on incompatible stores.
3. **Check the wire boundary.** Keep request decoding bounded and enforce each
   format's rules for versions, unknown and duplicate fields, and numeric
   values. Check Rust, Python, and [pinned schemas](../dissect3d_conformance/schemas/PROVENANCE.md)
   against shared positive and negative vectors where the formats overlap.
4. **Bound native work and prove cleanup.** Give workers and probe children a
   deadline, cancellation path, and native process-tree owner. Bind cleanup
   evidence to the attempt and observe accelerator reclamation separately.
   Document the preconditions and handle or descriptor lifetimes of each
   unsafe block. Keep prepared execution within its declared offline boundary.
5. **Preserve protected tests.** During implementation keep every
   [listed file](../scripts/protected-inputs.json) at its recorded path and
   content. Add regression coverage in new files. Changes to accepted tests
   or pins require review by their owner. Prefer isolated roots, real boundaries,
   and bounded event waits or virtual time. Missing required fixture setup
   must fail, and platform exclusions must be visible.
6. **Make failures typed and safe.** Map domain errors at the boundary and
   keep credentials, private paths, and raw payloads out of diagnostics.
   Confine filesystem references and preserve native path representations.
   The [workspace lints](../Cargo.toml) and [Clippy configuration](../clippy.toml)
   enforce checked results, scoped lint exceptions, and the Store's ownership
   of SQLite connection construction.
7. **Report what was verified.** Record the revision, exact command, host,
   feature graph and outcomes, including skipped or blocked checks. For tests
   that connect to an engine, record binary and fixture digests and cleanup results.
   Tie compatibility and support claims to the surface and profile exercised.

The [developer commands](../README.md#getting-started-today) use the pinned
[Rust toolchain](../rust-toolchain.toml), the Cargo lockfile, and standard-library
Python. The native verifiers run the default workspace, engine `test-support`,
and platform `native-test-hooks` graphs. Run the Python suites for Python host
or conformance changes and the pin check for protected-input or provenance work.

```sh
python -B scripts/verify_protected_inputs.py
python -B -m unittest discover -s dissect3d_adapter_host/tests
python -B -m unittest discover -s dissect3d_conformance/tests
```

## Implementation and review checklist

Use this checklist when implementing and reporting a change.

- Use the same domain names in code, documentation, and tests.
- Preserve wire strings, database keys, and public identifiers. Changes to
  those surfaces require the owning compatibility review.
- Describe public behavior, including failure outcomes and which component
  owns each operation or durable record.
- Use comments to explain why a constraint exists. Replace comments that
  repeat code or only cite a private task ID, and keep useful rationale and
  source attribution.
- Show a concrete before-and-after example in the verification report, or
  explain how the existing wording already meets this checklist.

## Focused test commands

Run these commands from the repository root for feedback while editing. Check
that the intended cases ran before using a filtered result.

| Change | Focused command | Required follow-up |
| --- | --- | --- |
| CLI output and exit codes | `cargo test -p dissect3d-cli --lib --locked output:: -- --test-threads=1` | Run `cargo test -p dissect3d-cli --test offline --test result_download --locked -- --test-threads=1` for CLI argument handling, output envelopes, and offline errors. For connected rendering or downloads, run the `cli_results::` cases described below. |
| Store admission and queued replay | `cargo test -p dissect3d-engine --features test-support --lib --locked queued_admission::admission::tests:: -- --test-threads=1` | Run `cargo test -p dissect3d-engine --test input_ingestion --locked -- --test-threads=1` when admission changes touch input capture, reservation, or expiry. Use the full verifier and exercise the connected submission path for authorization, commit, replay, migration, or restart changes. |
| Worker frames and sequencing | `cargo test -p dissect3d-engine --lib --locked worker_protocol:: -- --test-threads=1` and `cargo test -p dissect3d-engine --lib --locked execution::legality_tests:: -- --test-threads=1` | Run `cargo test -p dissect3d-engine --features test-support --lib --locked execution::supervisor_tests:: -- --test-threads=1` for supervision or cancellation. For launch, native ownership, or cleanup changes, also run the platform checks for the affected OS and use the full verifier. |

Build the CLI with `cargo build -p dissect3d-cli --locked` in the same target
directory and set `DISSECT3D_TEST_CLI` to the absolute path of the resulting
debug executable before running the connected CLI cases. These use scripted
HTTPS replies. Exercise publication and download against the actual fixture
engine when the change crosses that boundary.

```sh
cargo test -p dissect3d-engine --test execution_protocol_client --locked cli_results:: -- --test-threads=1

# Windows and Linux
cargo test -p dissect3d-platform --test worker_containment --locked -- --test-threads=1
cargo test -p dissect3d-platform --features native-test-hooks --test worker_launch_boundaries --locked -- --test-threads=1

# macOS
cargo test -p dissect3d-platform --test macos_worker --test macos_worker_exit --test macos_guardian_verdict --locked -- --test-threads=1
```

Use the [full native verifier](../README.md#getting-started-today) on the
affected hosts before handing off changes to public behavior, durable state,
process lifetime, or the verification scripts. Use `scripts/verify-windows.ps1`
from an independent PowerShell terminal for detached Windows engine tests and
`scripts/verify-unix.sh` on Linux or macOS.

## Testing pyramid and DevSecOps standards

Keep the local verifier scripts (`scripts/verify-unix.sh`,
`scripts/verify-windows.ps1`) usable offline with cached dependencies and
locked inputs. Cargo's `--locked` does not itself prevent network access.
The [Unix CI workflow](../.github/workflows/verify-unix.yml) runs the Unix
verifier. The [Windows workflow](../.github/workflows/verify-windows.yml)
runs the hosted subset. Keep network-dependent scans separate from local
verification.

| Layer | Standard / Tool | Scope and cadence |
| --- | --- | --- |
| **Unit and contract tests** | `cargo test --locked`, `unittest` | For each change, start with a failing test, make it pass and then refactor. Add defect regressions in new `*_regressions.rs` files without rewriting protected suites. |
| **Store migration & rollback tests** | `crates/engine/tests/` | Distinguish pre-`0.1.0` monotonic fresh-init cutovers (e.g., `v4 → v5`: fresh `v5` initialization + read-only zero-write refusal of dev `v4`, earlier, foreign, corrupt, and future stores; no pre-`0.1.0` migration chain) from post-`0.1.0` supported upgrades (`v5 → v6+`: separate populated forward-migration and simulated mid-migration crash/rollback witness). |
| **Wire & manifest golden tests** | `crates/api/tests/` | Golden JSON fixtures for `/v1/info`, `ApiError`, and Result Manifest `1.0` proving additive compatibility and fail-closed `required_features` handling. Treat golden diffs with code-review rigor. |
| **Property tests** | `proptest` | See the tests for [API decoding](../crates/api/tests/decode_properties.rs), [worker protocol](../crates/engine/src/worker_protocol/policy_properties.rs) and [artifact files](../crates/platform/src/artifact_files_properties.rs). |
| **Supply-chain and secret scanning** | `cargo-deny` ([policy](../deny.toml)), `cargo-audit`, `gitleaks` | The [security workflow](../.github/workflows/security.yml) runs on pull requests and weekly. These scans are separate from the offline verifier. |

### Release checks

The [release workflow](../.github/workflows/release.yml) defines the checks
for signed packages, the CycloneDX SBOM, SHA-256 checksums and attestations.
Verify the publisher and any required notarization before hashing final files.
Before publication, match the checksums, SBOM and attestations to the expected
revision and workflow. Keep the results for the exact assets reviewed.

Pin actions by SHA, disable persisted checkout credentials and default to
read-only access. Keep release secrets out of pull requests. Grant
`id-token: write` and `attestations: write` only to the attestation job.
Limit `contents: write` to creating a release draft and publishing it.
See [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) (inspected 2026-12-24).

### Planned checks

Nightly or asynchronous `cargo-fuzz` runs and an optional local security hook
are proposed. Neither is configured in this repository. Prioritize strict JSON
decoding, OBJ/GLB/PNG parsing, worker frames and attempt path confinement
when adding fuzz targets.
