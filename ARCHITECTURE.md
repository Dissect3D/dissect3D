# Architecture

This map describes the Rust workspace, the Python packages, and their
verification fixtures. See the [documentation index](docs/index.md) for
operator and contributor guides.

## Request flow

The engine acquires an exclusive lease on its owner-validated data root. It
owns support resolution, durable jobs, resource reservations and published
results. The CLI calls its authenticated loopback HTTPS API. The Store actor
owns the database connection and durable metadata transitions. Workers
communicate with the engine through a bounded private protocol.

Normal startup validates the optional `catalog-pin.json` and its pinned bundle
beside the running executable before opening the Store or binding listeners.
Without a pin, the catalog is empty and dispatch is inactive. A composition
with a declared executable catalog can start the controller with a managed
Python worker. The explicit `test-support` host supplies a controlled attempt
source for tests.

```text
CLI -- HTTPS/JSON --> HTTP handlers --> engine services --> Store
                                                              |
                                                              v
                                              SQLite metadata + engine files
```

## Crates

The workspace has six crates under `crates/`. Arrows show allowed project
dependencies. Nothing depends on `dissect3d-engine` or `dissect3d-cli`.

```text
dissect3d-cli ──▶ dissect3d-connection ──▶ dissect3d-api
      │                    │
      │                    └──────────────▶ dissect3d-platform
      ├──▶ dissect3d-api (feature "client")
      └──▶ dissect3d-platform, dissect3d-release-metadata

dissect3d-engine ──▶ dissect3d-api, dissect3d-platform, dissect3d-release-metadata
                 ──▶ dissect3d-connection (only with feature "test-support")
```

| Crate | Path | Role |
| --- | --- | --- |
| `dissect3d-api` | `crates/api/` | Shared wire types, public error codes and strict JSON decoding. The optional `client` feature adds the HTTP client (`Client`) that the CLI and tests use. It has no project dependencies. |
| `dissect3d-platform` | `crates/platform/` | Owns native handles and OS operations for files, authority leases, private bootstrap IPC, process lifetime, worker containment, console input and device probes. [`deployment_files`](crates/platform/src/deployment_files.rs) confines bounded reads beneath an opened deployment directory. The worker launcher holds a single-use start gate until the Store binds the launch. The macOS guardian retains a nonce-bound cleanup verdict for restart reconciliation. This crate builds the `dissect3d-worker-guardian` binary and has no project dependencies. |
| `dissect3d-connection` | `crates/connection/` | Engine discovery validation, process identity checks and native readiness probes shared by the CLI and engine test hosts. |
| `dissect3d-release-metadata` | [`crates/release-metadata/`](crates/release-metadata/src/lib.rs) | Validates release manifests and cache records, compares stable versions and formats upgrade guidance. The [CLI](crates/cli/src/commands/updates.rs) owns explicit checks and terminal hints. The [engine](crates/engine/src/release_check.rs) schedules background checks. |
| `dissect3d-engine` | `crates/engine/` | The engine library and `dissect3d-engine` binary own authenticated HTTP routes, discovery, durable state, preparation, submission, worker supervision and result publication. |
| `dissect3d-cli` | `crates/cli/` | The `dissect3d` client declares arguments in [`args.rs`](crates/cli/src/args.rs) and parses and dispatches them in [`lib.rs`](crates/cli/src/lib.rs). [`commands.rs`](crates/cli/src/commands.rs) and `commands/` orchestrate connected requests, polling, downloads and job control. Authorization lives in `connection/` and pending recovery records in `submissions.rs` and `submissions/`. The observation modules share polling, reconnect and signal handling across foreground run, jobs watch and jobs wait. Output code renders human and JSON command results. |

### Feature flags

| Flag | Crate | Meaning |
| --- | --- | --- |
| `client` | `dissect3d-api` | Compiles the HTTP client and its transport dependencies. |
| `test-support` | `dissect3d-engine` | Compiles the explicit test hosts and fixtures (`submission_fixture`, `execution_fixture`, the `examples/` binaries; `execution_fixture` also compiles in plain `cargo test`). Never part of a normal engine build. |
| `native-test-hooks` | `dissect3d-platform` | Exposes the `native_test_hooks` fault-injection seam, the `native_witness` observation markers, reader fences and driver terminal (`native_witness.rs`, `native_witness/{unix,windows}.rs`), and the `polling_native_driver` example. Absent from normal builds. |
| `native-test-hooks` | `dissect3d-cli` | Forwards only the platform feature so a separately built witness CLI publishes receipt and observation markers. Absent from normal builds. |

The CLI and engine `main.rs` files set up the process and call their library entry points.

## Engine modules

The engine crate also builds the offline [dissect3d-maintenance](crates/engine/src/bin/dissect3d-maintenance.rs)
executable so full removal can run if the inference executable is damaged.
It shares the [Store cleanup](crates/engine/src/store/uninstall.rs) and
[native deployment guard](crates/platform/src/uninstall.rs) with the engine.
It starts no service or worker. See [installer lifecycle](packaging/README.md#installer-lifecycle).

Paths are relative to `crates/engine/src/`. A module `foo` is typically
`foo.rs` with children in `foo/`. The core service modules compile on Unix
and Windows.

| Module | Responsibility |
| --- | --- |
| `startup` | Acquires root authority, loads the deployment catalog for normal startup, recovers durable state, starts listeners and publishes readiness. The separate `test-support` entry points supply their own catalogs. |
| `bootstrap` | Private same-owner enrollment over native IPC, before any HTTP credential exists. |
| `credentials` | Credential and grant records passed into the store actor (`AuthContext`, `VerifiedEnrollment`, grant policies). Raw tokens never appear here. |
| `http` | Applies request bounds, TLS, Host and Origin policy, authentication and error mapping. Route modules own access, discovery, inputs, jobs, operations, results and storage. `http/operations.rs` dispatches operations by `kind` and serves creator-private reads. `http/framing.rs` owns shared response framing. |
| `tls` | Installation certificate authority and the per-run loopback HTTPS identity. |
| `support` | Owns catalog identities, resolution, compatibility and paginated discovery. [`support/intake.rs`](crates/engine/src/support/intake.rs) reads the local pin and validates the content-addressed closure. `support/declarations.rs` decodes catalog records and validates them with the declaration and task schema helpers. The catalog revision binds its declaration bytes and aliases and is used for discovery pagination. `ObservationSource` supplies operational facts, including prepared profiles and loaded workers in the explicit execution host. |
| `submission` | Durable submission orchestration, bounded OBJ fixture validation, and typed media inspection in `submission/media.rs` using shared OBJ and GLB parsers. |
| `queued_admission` | Validates closed schemas, cross-input constraints and captured input bytes. The Store sees the immutable candidate facts in `queued_admission/verified.rs`, and the candidate holds input pins through the Store reply. The Store recomputes exact replay using `domain/equivalence.rs`. |
| `inputs` | Input upload capture and publication, budgets, policy limits and conservative recovery. |
| `jobs` | Scoped job inspection. Polling reads retained snapshots. The Store checks creator or explicit owner read authority. |
| `execution` | Owns attempt files, launch inputs, session legality, FIFO scheduling among eligible jobs, cancellation, reclamation, holds, shutdown and restart recovery. `execution/production_source.rs` resolves the verified installation, binds its Store reference before launch and supplies inherited input handles to the managed worker. On macOS, restart recovery requires a matching durable guardian cleanup verdict to confirm a prior worker's cleanup. |
| `supervision` | Owns the controller, worker supervisor, progress, stop handles and construction of the attempt-bound `NeverLaunched` proof. These modules use source files under `execution/` through path declarations in `supervision.rs`. The controller launches each committed attempt once and hands result candidates to publication for validation and terminal outcomes to the Store. |
| `resources` | Device inventory, health and bounded crash-isolated probe children. |
| `preparation` | Resolves declared profiles and acquisition prerequisites, admits prepare and verify operations through the Store, and keeps acquisition credentials in memory. Acquisition verifies blobs by digest and shares free-space reservations with input uploads. The realizer stages declared Python, wheel and native components. The platform seals staged files before activation. Verification rechecks sealed installations and records configuration-scoped readiness. |
| `execution/unload.rs` | Resolves retained allocation bindings, stops owned workers, observes reclamation and settles through the Store. Only the explicit `test-support` host composes this service. |
| `worker_protocol` | The private engine–worker frame and message codec. |
| `publication` | Validates result candidates, publishes durable files, and serves committed reads. `publication/part_set.rs` validates declared part-set structure and OBJ/GLB geometry and builds the manifest independently of the worker. Publication requires checked cleanup evidence and durable file barriers before Store commit. Committed reads use finite permits and deadlines, including streamed chunk verification. |
| [`storage_lifecycle`](crates/engine/src/storage_lifecycle.rs) | Coordinates scoped deletion and restart recovery. The Store owns intents and claims, and the platform crate owns durable file removal. |
| `store` | The `Store` handle and its sole SQLite actor retain the authority lease. The actor owns all durable records. `store/preflight.rs` validates the effective committed SQLite image before a writable open. `store/schema.rs` initializes fresh Store v5 (`0x44334442`, schema version `5`) in both normal and `test-support` builds and records `baseline-v5` in `schema_migrations`. `store/actor.rs` contains the command enum and actor loop, `store/credentials.rs` handles credentials, `store/shutdown.rs` owns shutdown records, `store/operations.rs` owns durable `models.unload` operations, `store/allocations.rs` owns accelerator allocation and unload membership, and `store/unload_release.rs` owns atomic unload acceptance and release settlement. `store/preparation.rs` owns preparation operations, verified blob metadata, installation and readiness transactions. `store/reauthorization.rs` handles same-client native scope reauthorization and `store/ids.rs` contains ID and time helpers. The other files in `store/` own individual record families. |
| `diagnostics` | Bounded startup diagnostics with fixed codes. No paths, request data or secrets. |
| `domain` | Shared vocabulary below the store: `SubmissionError`, the enforced input-capture and publication storage limits, resource policy and reclamation arithmetic (`domain/resources.rs`), unload operation records (`domain/operations.rs`), preparation identities and readiness records (`domain/preparation.rs`), attempt observations and outcomes (`domain/attempt_observation.rs`, `domain/attempt_outcome.rs`), request canonicalization (`domain/equivalence.rs`), pure OBJ/GLB parsers (`domain/media.rs`), and adapter-platform vocabulary (`domain/adapter_platform.rs`: task shapes, output policies and validation findings). Depends on the standard library and `dissect3d-api`. The old paths (`submission::SubmissionError`, `inputs::policy`) re-export these items. |
| `policy` | `CorePolicy`, the engine-wide bounds. |
| `submission_fixture`, `execution_fixture` | `test-support` only (`execution_fixture` also in plain `cargo test`). Explicit prepared test support and a fixture worker, used by the `examples/` test hosts. `execution_fixture/packages.rs` loads `--catalog-package` folders (every document matched to `index.json` by SHA-256) and turns their resolvable part-set bindings into launch profiles for the shared Python adapter host, with an explicit offline launch environment. `execution_fixture/idle_tree.rs` supplies the contained CPU root and descendant used by the explicit `--fixture-live-idle` execution host and the native fixture tests. The Store binds its launch before the start gate opens and its allocation is an immutable unload member. |

The public exports in `lib.rs` include startup entry points, the Store and
HTTP handles, catalog check report types, and feature-gated fixture functions.
Integration tests call those exports. Review their callers before changing
an exported name or signature.

[The migration runner](crates/engine/src/store/migrations.rs) executes a
registered migration chain under the authority lease before readiness. It
validates and durably publishes a backup that includes committed WAL data,
then validates and commits the entire chain in one transaction. The shipping
plan contains zero upgrade steps. The test-support Store driver uses synthetic
v5-to-v6 and v6-to-v7 steps to exercise failure, retry, and restart.

### Earlier development stores

Store v5 refuses development Store v4 and earlier without writing to the
protected Store files. If a development, foreign, malformed, or unsupported
future store prevents startup
(`StoreIncompatible`), stop any active engine (`dissect3d engine stop`) and
preserve the entire data root together as one unit, including SQLite sidecars
(`-wal`, `-shm`, `-journal`), recovery images, inputs, results, and any prepared
blobs/installations. For a fresh installation, set `DISSECT3D_CONFIG_FILE` to
a new absolute CLI profile path for all of the following commands. Set
`connection.engine_binary` with `dissect3d config set` if the CLI needs an
explicit engine executable.

```text
dissect3d config set connection.data_root <NEW_ABSOLUTE_PATH>
dissect3d engine start
dissect3d auth setup
```

The new root creates a new installation identity and CA. See the
[compatibility register](docs/compatibility.md) for the Store format and version policy.

## Dependency rules

The [local maintenance CLI](crates/cli/src/commands/maintenance.rs) invokes
the configured engine against the selected root. The engine obtains exclusive
authority for mutations. [Removal](crates/engine/src/store/preparation/removal.rs)
uses the Store actor without starting a serving session. The platform
[reclaims](crates/platform/src/preparation_files/directories/reclaim.rs)
only the selected realization trees and unshared blobs. The
[input retention policy](crates/engine/src/store/retention.rs) feeds the
existing bounded capture cleanup loop.

These are the intended directions inside the engine. "A → B" means code in A
may use items from B.

```text
startup, bootstrap
      │
      ▼
http ──▶ services (submission, inputs, jobs, execution, publication, preparation, support)
                              │
                              ▼
                            store
                              │
                              ▼
 shared types (domain, credentials, policy, verified admission and cleanup proofs)
                              │
                              ▼
              dissect3d-api, dissect3d-platform, SQLite
```

- `http` may use services and `store`. Keep HTTP and response framing at the transport boundary.
- Services may use `store`. Keep service logic out of the Store. It can use
  shared engine types, the immutable verified-candidate type and cleanup proof,
  `dissect3d-api`, `dissect3d-platform` and `rusqlite`.
- Keep `domain` below the Store and services. Move a shared type there only
  if the move preserves its behavior and construction rules.
- `worker_protocol` is a codec. Its [message layer](crates/engine/src/worker_protocol/message.rs) uses `domain::resources::DeviceGrant` for worker grants and `domain::publication_policy::CandidatePolicy` to bound the candidate file count for each attempt. `execution` may use the codec.
- `submission_fixture` and `execution_fixture` may use anything. Production
  modules may refer to them only behind `#[cfg(feature = "test-support")]`.
- Tests (`*_tests.rs`, `*_regressions.rs`, inline `mod tests`) may reach across
  modules to drive real paths, for example by starting an `HttpServer`.
- Keep native and per-OS code in `dissect3d-platform`.
- Execution owns the handoff from native handles and cleanup verdicts to
  portable engine types. `domain` has no dependency on `dissect3d-platform`.

### Shared boundaries

- Admission holds Store-owned input pins through commit. Admission alone
  constructs the immutable verified candidate, and the Store recomputes exact
  replay from those facts.
- The Store checks attempt-bound cleanup evidence and owns durable finalization.
  Supervision translates native handles and verdicts into the portable facts
  used by finalization and publication.
- Preparation uses catalog resolution and live host facts. Support observations
  read operational facts through the observation interface.
- Submission hooks used by inputs and jobs are test-only. Fixture entry points
  cross service boundaries to drive the same paths used by the engine.

## Python packages and adapter packages

[dissect3d_client](dissect3d_client/__init__.py) uses the CLI for native
discovery and application-profile credential handoff. It calls the public HTTPS API
directly. Its [tests](dissect3d_client/tests/) run without model weights.
The [adapter packaging tests](adapters/partcrafter/packaging/tests/)
inspect wheel and overlay contents without installing a runtime.

The shared adapter host, CPU reference packages and conformance kit live
outside the Rust workspace. Managed launches use the shared host when the
selection has a verified installation and an executable catalog entry.

| Path | Responsibility |
| --- | --- |
| `dissect3d_adapter_host/` | The shared Python adapter host, run as `python -m dissect3d_adapter_host --adapter-module M --adapter-class C`. It speaks `d3d-worker/1` over inherited handles (or its own stdin/stdout when launched directly), keeps adapter output off the protocol pipe, and drives the adapter lifecycle (`describe`, `validate`, `load`, `execute`, `release`) with cooperative cancel, ordered role members and Python network and CPU fallback guards. A gated launch waits at its start gate (`gate.py`) before any driver or adapter work; a granted CUDA device is bound as the only visible device and verified before the adapter is imported. The engine checks its build digest (SHA-256 over `__init__.py`, `__main__.py`, `context.py`, `gate.py`, `host.py`, `protocol.py`) at the worker handshake. |
| `adapters/reference/` | Three CPU reference adapter packages (`image-part-count`, `image-part-mask`, `mesh-part-processing`): an adapter module plus controlled support, runtime and schema documents listed by digest in `index.json`. They produce synthetic geometry and honor deterministic test faults. Line endings are pinned to LF in `.gitattributes`. |
| `dissect3d_conformance/` | The versioned conformance kit 1.4 (`python -m dissect3d_conformance`): runs a package through `execution_test_host`, the shared host, the public API and CLI enrollment, reports the eight checks, and evaluates kit-versioned evidence (`evaluate-evidence`). It validates frames, descriptions and manifests against pinned copies of the wire schemas in `dissect3d_conformance/schemas/` (see its `PROVENANCE.md`). |

On Windows the test-support engine hashes the declared entrypoint from a
regular file. The platform launcher inherits a read-only source handle
alongside distinct input, control and start-gate handles. The host bounds
the read, closes the source handle and verifies the digest before executing
the module bytes.

Rules: the Python packages never open the engine database or engine-owned
files. The adapter host talks only `d3d-worker/1` to its supervising engine,
and the kit uses the test-support binaries, public HTTPS API, CLI, and the
explicit test host's optional private evidence pipe. The pipe records native
cleanup and legal cancellation acknowledgements for the same launch, the
lowest omitted face when partition validation fails, and the adapter host's
offline guard observation. The workspace still needs
macOS forked-descendant closure. Direct protocol diagnostics use a dedicated
Unix process group or Windows Job Object to close pipes inherited by
subprocesses. The engine's native evidence comes from the separate connected
attempt. Adding an adapter for an existing task shape needs a package and an
adapter module.

The engine configures offline execution for prepared profiles. It sets
`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `DISSECT3D_OFFLINE_MODE=1`
and `DISSECT3D_NETWORK_DENIED=1`. Adapters use local assets and
`local_files_only=True` where applicable. The Python host guards socket
connections in the adapter process. Native process containment has separate
cleanup evidence.

Kit 1.4 decides `offline_network_denied` from one attempt. While its network
guard is active, the adapter host writes one guard line to its diagnostics:
which of the four offline variables stayed set, and how many Python socket
connects it intercepted. `domain/conformance.rs` parses the line, and only the
explicit test host exposes it. The kit also downloads the manifest and every
artifact, checks their length and SHA-256, and counts the live results. The
guard covers Python `socket` connections in the adapter process. Its observation
comes from the process that runs adapter code. The kit reports native cleanup
under `cancellation_and_cleanup`.
A connection intercepted during load or execution ends the job as
`network_denied`; one intercepted later fails only the kit check. A missing
local asset, weight or import (`OfflineDependencyMissingError`, or a missing
Python module during load or execution) ends it as
`offline_dependency_missing`. Neither is retryable or publishes a result. Evidence recorded under kit 1.0 or 1.1 reads as
`revalidation_required`.

`ReadinessScope` preserves the two historical offline revision fields and
their fingerprint positions so existing readiness records stay readable.

## Tests and fixtures

| Kind | Location | Convention |
| --- | --- | --- |
| Unit tests | Next to the code | Put substantial tests in a sibling `<name>_tests.rs` included from the parent with `#[cfg(test)] #[path = "<name>_tests.rs"] mod tests;` (or as a named child module). Keep inline `mod tests` blocks small. Including a file as `mod tests` keeps the test path (`module::tests::name`) stable when it moves out of the parent file. |
| Defect regressions | Next to the code | A separate `<topic>_regressions.rs` per fixed defect group, added without rewriting older tests. |
| Integration tests | `crates/<crate>/tests/*.rs` | One Cargo test target per file. Verification catalogues refer to these target names, so do not rename them or move them between crates. |
| Protected tests | `crates/*/tests/`, `crates/cli/src/commands/exit_rule_regressions.rs` | The [manifest](scripts/protected-inputs.json) lists the protected paths and hashes. [.gitattributes](.gitattributes) pins the listed integration tests to CRLF. See the [engineering rules](docs/engineering.md) for protected-suite changes. |
| Data fixtures | `crates/<crate>/tests/fixtures/` | Each folder has a `PROVENANCE.md`. Bytes are hashed or embedded, so line endings are fixed by `.gitattributes`. |
| Test hosts | `crates/engine/examples/` | `discovery_test_host`, `selection_test_host`, `submission_test_host`, `submission_fixture_tool`, `execution_test_host`, `execution_fixture_worker`, `execution_fixture_tool`, `polling_refresh` and `polling_conflict_host`. They need `--features test-support`. `execution_test_host --polling-contract` adds the accepted scripted-reply HTTP fixture (`http/polling_fixture.rs`); with a device probe it also serves one `polling_refresh` inventory-refresh request (`execution/polling_refresh.rs`), which refreshes the resource monitor and wakes the controller's ordinary scan. `polling_conflict_host` serves the separate equal-revision comparison replies of `http/polling_conflict_fixture.rs`. `execution_test_host --polling-contract --native-witness-gates` also holds committed submission replies and attempts until released by files in its root (`execution/polling_receipt_fixture.rs`); the platform `polling_native_driver` example drives it for native receipt and observation tests. These fixtures run after normal authorization and only control test timing and replies. `preparation_fixture_launcher` needs no feature: it is the native stand-in interpreter that the Windows `preparation` unit tests install. |
| Fixture modules | `crates/engine/src/submission_fixture.rs`, `crates/engine/src/execution_fixture.rs` | Prepared CPU test support and a fixture worker. `test-support` only (`execution_fixture` also in plain `cargo test`). |
| Managed runtime realization | `crates/engine/src/preparation/hybrid_realizer.rs` and `crates/platform/src/preparation_files/` | Bounds archive metadata and reserves expanded writes before private staging. Installs wheel `purelib` and `platlib` members into site-packages and wheel `data` members under the managed runtime prefix. Checks final-path collisions before applying declared overlays. The Store binds the sealed inventory digest through existing realization blob references. New runtime-only installations use `installations/r/<short_id>/`, with sealed legacy v2 paths still readable. |
| Native package witness | `crates/engine/src/preparation/package_tests.rs` | The opt-in Windows package probe uses the interpreter archive and wheel closure named by `DISSECT3D_TEST_PACKAGE_CLOSURE`. It checks native package loading before and after publication. |
| Python tests | `dissect3d_adapter_host/tests/`, `dissect3d_conformance/tests/` | Standard-library `unittest`, run from the repository root, for example `python -m unittest -v dissect3d_conformance/tests/test_conformance.py`. They need no engine build. Engine-backed runs use the kit itself with `--engine-host target/debug/examples/execution_test_host`. |
| Adapter test packages | `adapters/reference/` | Loaded only by `execution_test_host --python-bin PATH --catalog-package DIR`; the normal engine has neither flag. |
| Native fault seams | `crates/platform/src/native_test_hooks.rs`, `crates/platform/src/native_witness.rs` | Behind `native-test-hooks`. |
| Child processes in engine tests | `crates/engine/src/submission/process_harness.rs` | Engine tests spawn children with `std::process`. The engine does not enable tokio's `process` feature: its process-wide SIGCHLD reaper makes the macOS worker launch refuse (`tests/child_exit_disposition.rs` guards production startup). |
| Verification runners | `scripts/` | `verify-unix.sh` (Linux, WSL2, macOS) and `verify-windows.ps1` run every graph in one non-interactive command; `verify_protected_inputs.py` checks the protected-test hashes. |

Many integration tests launch real engine and CLI binaries. See
[Getting started today](README.md#getting-started-today) for the environment
variables and the Windows independent-host runner.

## Naming and file size

- Name modules by responsibility, such as `access`, `admission` or
  `shutdown`. Use the project vocabulary for support definitions, tasks,
  runtime profiles, attempts and artifacts.
- A parent module is `foo.rs`, with children in `foo/`. Do not use `mod.rs`.
- Use about 800 production lines per file as a review prompt. Split along a
  coherent responsibility when it improves the module.
- Default to private. Use `pub(super)` before `pub(crate)`, and `pub(crate)`
  before `pub`. Items reach other crates only through re-exports in `lib.rs`.
- Keep wire types (`dissect3d-api`), SQLite rows (`store`) and OS handles
  (`dissect3d-platform`) separate. Do not create a catch-all `types` module.
- Keep `#[cfg(unix)]`, `#[cfg(windows)]` and feature gates on the item they
  protect. Do not use a module move to change where a gate applies.
- Line endings differ between source files. Keep each file's existing style.

## Adding a feature module

1. Pick the layer. Wire types go in `dissect3d-api`. OS behaviour goes in
   `dissect3d-platform`. Engine logic goes in a named engine module.
2. Create `crates/engine/src/<feature>.rs` and declare it in `lib.rs`. Keep it
   private, and add a `lib.rs` re-export only if another crate needs it.
3. Put durable records in a new `store/<feature>.rs` with its own `Command`
   variants handled by the store actor. Store code must not import the feature
   module. Shared record types go in the layer below `store`.
4. Add HTTP routes in `http/<feature>.rs`. Handlers decode, authenticate, call
   the service and map errors.
5. Add unit tests in `<feature>_tests.rs`, and integration tests as a new file
   in `crates/engine/tests/`.
6. Update this map if you add a module, a crate or a dependency direction.
