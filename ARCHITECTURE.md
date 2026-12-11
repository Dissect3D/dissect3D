# Architecture

This document is a map of the Dissect3D Rust workspace: where things are, which
module may depend on which, and where tests and fixtures live. It describes the
code as it is today and marks known departures from the intended layering as
TODOs. It does not add requirements. The accepted design constraints are in the
"Architecture to preserve" section of [CLAUDE.md](CLAUDE.md#architecture-to-preserve),
and project status is in [README.md](README.md).

Everything here can be checked against the source. If this map and the code
disagree, the code is right and this file should be fixed.

## Bird's-eye view

One engine process runs per OS user. It owns support resolution, durable jobs,
resource reservations and published results. Clients such as the `dissect3d`
CLI talk to it over an authenticated loopback HTTPS API. They never open its
database. Workers are supervised child processes that speak a bounded private
protocol. Only the explicit `test-support` engine host dispatches workers and
publishes results; the normal engine keeps dispatch inactive, publishes nothing,
and serves read-only result and storage routes over an empty store. Inside the
engine, a request flows like this:

```text
client ──HTTPS/JSON──▶ http (decode, authenticate, map errors)
                          │
                          ▼
              services: submission, inputs, jobs, execution, publication, preparation, support
                          │
                          ▼
              store (one SQL actor thread owning the SQLite connection)
                          │
                          ▼
              SQLite metadata  +  engine-owned files via dissect3d-platform
```

HTTP handlers contain no SQL. The CLI contains no SQL and no engine file access.

## Crates

The workspace has five crates under `crates/`. Arrows show allowed project
dependencies. Nothing depends on `dissect3d-engine` or `dissect3d-cli`.

```text
dissect3d-cli ──▶ dissect3d-connection ──▶ dissect3d-api
      │                    │
      │                    └──────────────▶ dissect3d-platform
      ├──▶ dissect3d-api (feature "client")
      └──▶ dissect3d-platform

dissect3d-engine ──▶ dissect3d-api, dissect3d-platform
                 ──▶ dissect3d-connection (only with feature "test-support")
```

| Crate | Path | Role |
| --- | --- | --- |
| `dissect3d-api` | `crates/api/` | Shared wire types, public error codes and strict JSON decoding. The optional `client` feature adds the HTTP client (`Client`) that the CLI and tests use. It has no project dependencies. |
| `dissect3d-platform` | `crates/platform/` | Operating-system boundary: owned root and files, durable writes, owner-private secret files and no-echo secret lines (`secret_file.rs`), authority lease, private bootstrap IPC, process lifetime, console Ctrl+C delivery and the interactive `Esc` terminal guard (`console.rs`, `console/{unix,windows}.rs`; its single reader discards input until `request_arm` retires input still queued in the operating system and returns the arm boundary), worker containment, the worker's single-use inherited start gate (`WorkerCommand::start_gate`, `WorkerProcess::open_start_gate`, `worker_wait_start_gate`) and restart reconciliation of a previous engine's worker by verified identity (`reconcile_survivors`), and the Darwin guardian's durable, nonce-bound cleanup verdict with its strict restart read (`worker/verdict_macos.rs`, `confirm_guardian_verdict`), and the bounded, contained device-probe process runner and native accelerator detection (`probe.rs`, `probe/{native,unix,windows}.rs`). All `unsafe` and native flag handling lives here, in per-OS modules (`windows.rs`, `worker/linux.rs`, `worker/macos.rs`, ...). Also builds the `dissect3d-worker-guardian` helper binary. It has no project dependencies. |
| `dissect3d-connection` | `crates/connection/` | Engine discovery validation, process identity checks and native readiness probes shared by the CLI and engine test hosts. |
| `dissect3d-engine` | `crates/engine/` | The engine library and the `dissect3d-engine` binary: access control, HTTP service, durable store, submission, execution supervision and result publication. |
| `dissect3d-cli` | `crates/cli/` | The `dissect3d` command-line client: argument parsing, profiles and configuration, connection setup (including native execution authorization in `connection/execution.rs` and resource-management reauthorization in `connection/resources.rs`, and `preparation.v1`/`evaluation.qualify` scope reauthorization in `connection/preparation.rs`), pending recovery records (`submissions.rs`, `submissions/execution.rs`), command handlers (`commands/{auth,authorize,discovery,engine,execution,foreground,job_control,job_outcome,jobs,observe,preparation,resources,results,submission}.rs`, where `resources` is `models unload` and `auth authorize --resource-access`, and `preparation` is `models|runtimes prepare|verify`, `operations list|show|watch`, `auth authorize --preparation-access`, the protected acquisition-credential inputs and the refused `FEAT-08b` lifecycle commands, with `commands/execution/{request,submit}.rs`, `commands/foreground/interrupt.rs`, and `commands/observe/{renderer,reconnect,signals}.rs` (transport-agnostic observation rendering; bounded polling reconnect and termination-signal listeners shared by foreground run, jobs watch and jobs wait)), and output rendering. |

Feature flags:

| Flag | Crate | Meaning |
| --- | --- | --- |
| `client` | `dissect3d-api` | Compiles the HTTP client and its transport dependencies. |
| `test-support` | `dissect3d-engine` | Compiles the explicit test hosts and fixtures (`submission_fixture`, `execution_fixture`, the `examples/` binaries; `execution_fixture` also compiles in plain `cargo test`). Never part of a normal engine build. |
| `native-test-hooks` | `dissect3d-platform` | Exposes the `native_test_hooks` fault-injection seam, the FEAT-06a S-17 `native_witness` markers, reader fences and driver terminal (`native_witness.rs`, `native_witness/{unix,windows}.rs`), and the `polling_native_driver` example. Absent from normal builds. |
| `native-test-hooks` | `dissect3d-cli` | Forwards only the platform feature so a separately built witness CLI publishes S-17 receipt and observation markers. Absent from normal builds. |

Both `main.rs` files only set up the process and call a library entry point.
Behaviour lives in named library modules.

## Engine modules

All paths are relative to `crates/engine/src/`. A module `foo` is `foo.rs`, and
its children live in `foo/`. All core engine modules (`inputs`, `jobs`,
`submission`, `store`, `http/{inputs,jobs,results,storage}`,
`execution::control`, and `publication`) compile on both Unix and Windows.

| Module | Responsibility |
| --- | --- |
| `startup` | Engine entry: root and authority, metadata recovery, listeners, ready descriptor. Also the `test-support` test-engine entry points. |
| `bootstrap` | Private same-owner enrollment over native IPC, before any HTTP credential exists. |
| `credentials` | Credential and grant records passed into the store actor (`AuthContext`, `VerifiedEnrollment`, grant policies). Raw tokens never appear here. |
| `http` | Loopback listener, TLS, bounded HTTP/1 parsing, Host/Origin policy, authentication and error mapping. Feature routes are in `http/{access,discovery,inputs,jobs,operations,results,storage}.rs` (`operations` is `POST /v1/operations`, dispatching `engine.shutdown`, `models.unload` and the FEAT-08a preparation and verification kinds by `kind` and refusing the `FEAT-08b` lifecycle kinds, the creator-private paginated `GET /v1/operations`, and `GET /v1/operations/{id}`); `http/framing.rs` holds shared response framing. |
| `tls` | Installation certificate authority and the per-run loopback HTTPS identity. |
| `support` | The support catalog: declaration decoding and validation (`support/declarations.rs`, with FEAT-08a runtime `realization`, support asset closures and `release_stage` in `support/declarations/preparation_validation.rs`), resolution, compatibility, observations and paginated discovery reads. `support/schema_values.rs` matches values against the closed task schemas, shared by declarations and admission. Observations read their operational facts through `ObservationSource`: the Phase 2 values, or in the explicit execution host `support/live_facts.rs`, fed by the prepared profiles and the controller's loaded workers. |
| `submission` | Bounded admission, request equivalence, durable submission orchestration and the bounded OBJ fixture validator. FEAT-15 adds `submission/constraints.rs` (closed parameter schemas and cross-input constraints: alignment, alpha validity, requires, mutual exclusion, range relations) and `submission/media.rs` with its children (bounded PNG, image-header and EXR inspection of typed inputs, plus the shared OBJ and GLB parsers), all checked before durable acceptance. |
| `inputs` | Input upload capture and publication, budgets, policy limits and conservative recovery. |
| `jobs` | Private job inspection. Polling reads retained snapshots only. |
| `execution` | Worker supervision: attempt files, launcher, session legality, progress, the supervisor and the central dispatch turn (`scheduler`: FIFO among eligible queued jobs over the Store's reservation transaction) and the `controller`, the single owner of turns that launches each committed attempt once and routes a candidate to `publication::service` and an ended attempt to finalization. `loaded` records the workers the controller holds loaded (load acknowledged until confirmed cleanup; in the explicit host also idle-held and unloading allocations, whose memory stays tracked until reclaimed, and the engine-owned native handles of live standalone idle trees), `reclamation` the bounded post-exit memory reclamation wait shared by attempt finalization and unload, `holds` the engine-owned recovery of unresolved discrete holds (FEAT-07b T-05), `control` is job cancellation, `stops` the stop handles registered before a worker launches, `shutdown` the shared core shutdown deadline that caps every stop phase, and `recovery` the restart reconciliation of earlier instances' workers before dispatch (on macOS it confirms cleanup only from the guardian's durable `CLEAN` verdict for the attempt, `guardian_clean_verdict`; otherwise it records a cleanup fault). The production catalog composition starts the controller for a declared executable catalog. `production_source` resolves the admitted selection and sealed installation, binds its Store reference before launch, and supplies inherited input handles to the managed Python worker. The shipped catalog is empty and keeps dispatch inactive. The explicit `test-support` host supplies its own attempt source. |
| `resources` | Device inventory, health and bounded crash-isolated probe children. |
| `preparation` | FEAT-08a engine-owned preparation. `preparation/gate.rs` is the C-07 qualification and compatibility gate (host scope, known incompatibility, declaration and acquisition prerequisites, then tested support or authorized, consented qualification); `preparation/profile.rs` resolves selectors against the catalog and derives gate facts from the declared realization and asset closures; `preparation/host.rs` reads live host facts. `PreparationService` admits and durably accepts operations through the Store and also gates unprepared production job selections. Acquisition credentials parsed at the HTTP edge stay in memory and never reach the Store. `preparation/acquisition.rs` owns digest-keyed fetches and origin-bound transport, using the Store actor to share free-space reservations with input uploads. `dissect3d-platform::preparation_files` owns close-before-publication, recovery, and immutable directory publication and cleanup. The coordinator owns bounded prepare operations after durable acceptance and drains them against the core shutdown deadline. The realizer interface consumes verified blobs, and the platform seals the staged tree before the Store commits activation. The controlled realizer is composed only by tests. Explicit verification rechecks sealed installations and stores configuration-scoped findings. Catalog observations project that evidence through bounded blocking reads, and startup sweeps orphaned preparation staging in batches of at most 64 entries. The production hybrid realizer installs declared Python, wheel and native components. Clean-host Windows packaging acceptance and exact-profile PartCrafter execution remain open. |
| `execution/unload.rs` | `UnloadService` resolves retained bindings before acceptance and owns per-allocation native stop, reclamation, and settlement. The Store owns the acceptance and release transactions. Only the explicit test-support host composes the service. |
| `worker_protocol` | The private engine–worker frame and message codec. |
| `publication` | Validation of captured result candidates, private durable storage, publication policy limits, the publish service and committed-result reads. `publication/part_set.rs` (with `part_set/{description,media}.rs`) is the declaration-parameterized part-set validator `dissect3d.part_set.validator@1`: it checks an untrusted `part-set-description/1.0` and its OBJ/GLB files (part counts, non-degenerate geometry, segmentation face coverage) and builds the `part-set-1.0` manifest independently of the worker; `rp-0.1` publication is unchanged. The normal engine mounts the read-only result and storage routes over it (`http/results.rs`, `http/storage.rs`). Committed reads share finite permits and the request deadline, including streamed chunk verification. Both production and test-support controllers use the publication service. The shipped empty catalog supplies no execution candidates. |
| `store` | The `Store` handle and the sole SQLite actor, which owns the authority lease and all durable records. `store/preflight.rs` reads the SQLite header and committed WAL before a writable open. `store/schema.rs` opens and initializes preparation format v2 (`0x44334442`, schema version `2`) in both normal and `test-support` builds. `store/actor.rs` contains the command enum and actor loop, `store/credentials.rs` handles credentials, `store/shutdown.rs` owns shutdown records, `store/operations.rs` owns durable `models.unload` operations, `store/allocations.rs` owns accelerator allocation and unload membership, and `store/unload_release.rs` owns atomic unload acceptance and release settlement. `store/preparation.rs` owns preparation operations, verified blob metadata, installation and readiness transactions. `store/reauthorization.rs` handles same-client native scope reauthorization and `store/ids.rs` contains ID and time helpers. The other files in `store/` own individual record families. |
| `diagnostics` | Bounded startup diagnostics with fixed codes. No paths, request data or secrets. |
| `domain` | Shared vocabulary below the store: `SubmissionError`, the enforced input-capture and publication storage limits, resource policy and reclamation arithmetic (`domain/resources.rs`), unload operation records (`domain/operations.rs`), preparation identities and readiness records (`domain/preparation.rs`), the public attempt observation records (`domain/attempt_observation.rs`), pure OBJ/GLB parsers (`domain/media.rs`), and adapter-platform vocabulary (`domain/adapter_platform.rs`: task shapes, output policies and validation findings). Depends on the standard library and `dissect3d-api`. The old paths (`submission::SubmissionError`, `inputs::policy`) re-export these items. |
| `policy` | `CorePolicy`, the engine-wide bounds. |
| `submission_fixture`, `execution_fixture` | `test-support` only (`execution_fixture` also in plain `cargo test`). Explicit prepared test support and a fixture worker, used by the `examples/` test hosts. `execution_fixture/packages.rs` loads FEAT-15 `--catalog-package` folders (every document matched to `index.json` by SHA-256) and turns their resolvable part-set bindings into launch profiles for the shared Python adapter host, with an explicit offline launch environment. `execution_fixture/idle_tree.rs` supplies the contained CPU root and descendant used by the explicit `--fixture-live-idle` execution host and the native fixture tests. The Store binds its launch before the start gate opens and its allocation is an immutable unload member. |

Public surface: `lib.rs` re-exports a small set of names (`Store`, `CoreError`,
`StoreIdentity`, `HttpServer`, `CorePolicy`, `AuthContext`, `run_engine`,
`check_controlled_packages` with its `CatalogCheck` report types, and the
`test-support` entry points). `Catalog::load_controlled_packages` builds in
production builds; normal startup still uses the empty catalog. Integration tests import these paths, so keep
them stable when you move code. Everything else is crate-private.

### Earlier development stores

If an earlier, foreign, malformed, or unsupported future store prevents startup
(`StoreIncompatible`), stop any active engine (`dissect3d engine stop`) and
preserve the entire data root together as one unit, including SQLite sidecars
(`-wal`, `-shm`, `-journal`), recovery images, inputs, results, and any prepared
blobs/installations. To start fresh, point the engine and CLI at a new private
data root (`dissect3d-engine --data-root <NEW_ABSOLUTE_PATH>` or
`dissect3d config set connection.data_root <NEW_ABSOLUTE_PATH>`) and run a fresh
`dissect3d auth setup` (a new root creates a new installation identity and CA).
Keep the old root for recovery and never mix its database or external files into
the new root. (See `CT-STORAGE-META §2` in the maintainers' docs for the
governing preservation-first recovery procedure.)

## Dependency rules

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
         shared engine types (domain, credentials, policy)
                              │
                              ▼
              dissect3d-api, dissect3d-platform, SQLite
```

- `http` may use services and `store`. Services must not use `http`.
- Services may use `store`. `store` must not use services; it depends only on
  shared engine types, `dissect3d-api`, `dissect3d-platform` and `rusqlite`.
- `domain` must not use `store` or any service. Put a type there only when both
  the store and a service need it and moving it changes no behaviour or
  construction rule.
- `worker_protocol` is a codec that uses only `domain` (the `device_grant` type, `domain::resources::DeviceGrant`). `execution` may use it.
- `submission_fixture` and `execution_fixture` may use anything. Production
  modules may refer to them only behind `#[cfg(feature = "test-support")]`.
- Tests (`*_tests.rs`, `*_regressions.rs`, inline `mod tests`) may reach across
  modules to drive real paths, for example by starting an `HttpServer`.
- Native and per-OS code belongs in `dissect3d-platform`, not in the engine.
- Execution owns the handoff from native handles and cleanup verdicts to
  portable engine types. `domain` has no dependency on `dissect3d-platform`.

### Known violations (TODO)

Measured from production code (test files and inline test modules excluded)
by grepping `crate::<module>`:

| From | To | Production edges |
| --- | --- | --- |
| bootstrap | credentials, store | |
| execution | domain, preparation, publication, resources, store, submission, support, worker_protocol | `submission` for `SubmissionError` in `control`; `resources` for `ResourceMonitor` in `controller` and `reclamation` |
| execution_fixture | domain, execution, resources, store, submission, submission_fixture, support, worker_protocol | test-support only |
| http | bootstrap, diagnostics, domain, execution, execution_fixture, inputs, jobs, preparation, publication, resources, store, submission, submission_fixture, support, tls | `execution_fixture` test-support only |
| inputs | diagnostics, domain, store, submission | `submission` only for `#[cfg(test)]` hooks |
| jobs | diagnostics, domain, execution, store, submission | `submission` only for `#[cfg(test)]` hooks; `execution` for the controller's queued blockers |
| publication | domain, execution, inputs, store, submission, worker_protocol | `execution` in `publication/service.rs` (`AttemptCleanup`, `AttemptEnd`, `StopIntent`); `inputs` only in a test; `submission::obj` OBJ parser |
| preparation | credentials, domain, resources, store, support | `resources` for live host facts; `support` for catalog resolution |
| resources | domain | |
| startup | bootstrap, diagnostics, domain, execution, execution_fixture, preparation, resources, submission_fixture, support | Production startup owns the preparation service and catalog controller. The execution fixture is test-support only. |
| store | credentials, domain, execution, submission | see below |
| submission | domain, inputs, jobs, preparation, store, submission_fixture, support | `preparation` for C-07 admission and verification of the exact installed readiness for production selections |
| submission_fixture | submission, support | test-support only |
| support | domain, resources | `resources` in `support/live_facts.rs` (device health for observations) |

- TODO: `store → submission`. The store names `AdmissionCandidate`,
  `PreparedAdmission`, `SubmittedJobRequest` and `VerifiedInputMap` in legacy admission, and it calls
  `SubmittedJobRequest::canonicalize` in the actor to verify replays.
  `store/admission.rs` also uses `submission::test_support` hooks under
  `#[cfg(test)]`. `AdmissionCandidate` keeps a private field so that only
  admission can build one. Store retry accepts typed selection and readiness
  snapshots and matches them against the retained resolution.
- TODO: `store → execution`. `store/finalize.rs` names `AttemptCleanup`,
  `AttemptEnd` and `StopIntent`, and `store/execution.rs`
  names `StopIntent`. `AttemptCleanup` holds `NeverLaunched`, which only the
  execution module may create, and the store's own `CleanupEvidence`, so it
  cannot move below the store unchanged.
- TODO: the cycles `store ↔ submission`, `store ↔ execution` and
  `publication ↔ execution` (`execution` calls `publication::service`;
  `publication/service.rs` imports `AttemptCleanup`, `AttemptEnd` and
  `StopIntent` from `execution::types`) remain. `submission ↔ inputs` and
  `submission ↔ jobs` remain only through test hooks, and
  `submission ↔ submission_fixture` is test-support code.
- Removed on 2026-11-23: `store → inputs` and `store → publication` (limits now
  in `domain`), `jobs → submission` in production (`SubmissionError`), and
  `submission → http`, which existed only in admission tests.

## Python packages and adapter packages

FEAT-15 adds the shared managed Python host, controlled reference packages and
a conformance kit outside the Rust workspace. Production launches use the shared host when a verified installation and executable catalog selection are available.

| Path | Responsibility |
| --- | --- |
| `dissect3d_adapter_host/` | The shared Python adapter host, run as `python -m dissect3d_adapter_host --adapter-module M --adapter-class C`. It speaks `d3d-worker/1` over inherited handles (or its own stdin/stdout when launched directly), keeps adapter output off the protocol pipe, and drives the adapter lifecycle (`describe`, `validate`, `load`, `execute`, `release`) with cooperative cancel, ordered role members and Python network and CPU fallback guards. A gated launch waits at its start gate (`gate.py`) before any driver or adapter work; a granted CUDA device is bound as the only visible device and verified before the adapter is imported. The engine checks its build digest (SHA-256 over `__init__.py`, `__main__.py`, `context.py`, `gate.py`, `host.py`, `protocol.py`) at the worker handshake. |
| `adapters/reference/` | Three CPU reference adapter packages (`image-part-count`, `image-part-mask`, `mesh-part-processing`): an adapter module plus controlled support, runtime and schema documents listed by digest in `index.json`. They produce synthetic geometry and honor deterministic test faults. Line endings are pinned to LF in `.gitattributes`. |
| `dissect3d_conformance/` | The versioned conformance kit 1.2 (`python -m dissect3d_conformance`): runs a package through `execution_test_host`, the shared host, the public API and CLI enrollment, reports the eight checks, and evaluates kit-versioned evidence (`evaluate-evidence`). It validates frames, descriptions and manifests against pinned copies of the wire schemas in `dissect3d_conformance/schemas/` (see its `PROVENANCE.md`). |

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

The accepted native Windows foundation (Group A) uses kit 1.1 and runs seven
selected checks. The selected rows and process exit code govern each diagnostic;
the full report's overall verdict covers all eight checks. Offline execution uses Dissect3D's application-level offline execution boundary
(`MI-007`, `CT-WORKER §3`: explicit preparation-only acquisition, engine-set
offline env vars `HF_HUB_OFFLINE=1` / `TRANSFORMERS_OFFLINE=1` /
`DISSECT3D_OFFLINE_MODE=1` / `DISSECT3D_NETWORK_DENIED=1`, adapter
`local_files_only=True`, Python adapter-host network guard, and atomic Job
containment); OS-enforced WFP network blocking (`Option 2b`, `CR-WK-04`/`05`,
`CR-ART-03`/`04`, `CR-CAT-03`) was deleted by user decision on 2026-12-10.
Exact-profile qualification and ordinary support have their own gates.

Kit 1.2 decides `offline_network_denied` from one attempt. While its network
guard is active, the adapter host writes one guard line to its diagnostics:
which of the four offline variables stayed set, and how many Python socket
connects it intercepted. `domain/conformance.rs` parses the line, and only the
explicit test host exposes it. The kit also downloads the manifest and every
artifact, checks their length and SHA-256, and counts the live results. The
guard covers Python `socket` connects in the adapter host process. It is not an
OS firewall and says nothing about process cleanup, which
`cancellation_and_cleanup` reports separately. The line comes from the process
that runs adapter code, so it trusts the adapter and is not a security control.
A connection intercepted during load or execution ends the job as
`network_denied`; one intercepted later fails only the kit check. A missing
local asset, weight or import (`OfflineDependencyMissingError`, or a missing
Python module during load or execution) ends it as
`offline_dependency_missing`. Neither is retryable or publishes a result. Evidence recorded under kit 1.0 or 1.1 reads as
`revalidation_required`.

Readiness records from engines that stored the two retired offline revisions
stay readable. `ReadinessScope` keeps both fields and their fingerprint
positions, but nothing writes or compares them.

## Tests and fixtures

| Kind | Location | Convention |
| --- | --- | --- |
| Unit tests | Next to the code | Put substantial tests in a sibling `<name>_tests.rs` included from the parent with `#[cfg(test)] #[path = "<name>_tests.rs"] mod tests;` (or as a named child module). Keep inline `mod tests` blocks small. Including a file as `mod tests` keeps the test path (`module::tests::name`) stable when it moves out of the parent file. |
| Defect regressions | Next to the code | A separate `<topic>_regressions.rs` per fixed defect group, added without rewriting older tests. |
| Integration tests | `crates/<crate>/tests/*.rs` | One Cargo test target per file. Verification catalogues refer to these target names, so do not rename them or move them between crates. |
| Protected tests | `crates/*/tests/`, `crates/cli/src/commands/exit_rule_regressions.rs` | Some test files are byte-protected (hashes recorded in `scripts/protected-inputs.json`; the integration tests are also pinned to CRLF in [.gitattributes](.gitattributes)). Do not edit them. Add new tests in new files. |
| Data fixtures | `crates/<crate>/tests/fixtures/` | Each folder has a `PROVENANCE.md`. Bytes are hashed or embedded, so line endings are fixed by `.gitattributes`. |
| Test hosts | `crates/engine/examples/` | `discovery_test_host`, `selection_test_host`, `submission_test_host`, `submission_fixture_tool`, `execution_test_host`, `execution_fixture_worker`, `execution_fixture_tool`, `polling_refresh` and `polling_conflict_host`. They need `--features test-support`. `execution_test_host --polling-contract` adds the accepted scripted-reply HTTP fixture (`http/polling_fixture.rs`); with a device probe it also serves one `polling_refresh` inventory-refresh request (`execution/polling_refresh.rs`), which refreshes the resource monitor and wakes the controller's ordinary scan. `polling_conflict_host` serves the separate equal-revision comparison replies of `http/polling_conflict_fixture.rs`. `execution_test_host --polling-contract --native-witness-gates` also holds committed submission replies and attempts until released by files in its root (`execution/polling_receipt_fixture.rs`); the platform `polling_native_driver` example drives it for S-17. These FEAT-06a fixtures run after normal authorization and never write job rows. `preparation_fixture_launcher` needs no feature: it is the native stand-in interpreter that the Windows `preparation` unit tests install. |
| Fixture modules | `crates/engine/src/submission_fixture.rs`, `crates/engine/src/execution_fixture.rs` | Prepared CPU test support and a fixture worker. `test-support` only (`execution_fixture` also in plain `cargo test`). |
| Managed runtime realization | `crates/engine/src/preparation/hybrid_realizer.rs` and `crates/platform/src/preparation_files/` | Bounds archive metadata and reserves expanded writes before private staging. Installs wheel `purelib` and `platlib` members into site-packages and checks final-path collisions before applying declared overlays. The Store binds the sealed inventory digest through existing realization blob references. New runtime-only installations use `installations/r/<short_id>/`, with sealed legacy v2 paths still readable. |
| Native package witness | `crates/engine/src/preparation/package_tests.rs` | The opt-in Windows T-07 probe fixture uses the interpreter archive and wheel closure named by `DISSECT3D_TEST_PACKAGE_CLOSURE`. It checks native package loading before and after publication. Clean-host hybrid packaging and GPU qualification have separate evidence gates. |
| Python tests | `dissect3d_adapter_host/tests/`, `dissect3d_conformance/tests/` | Standard-library `unittest`, run from the repository root, for example `python -m unittest -v dissect3d_conformance/tests/test_conformance.py`. They need no engine build. Engine-backed runs use the kit itself with `--engine-host target/debug/examples/execution_test_host`. |
| Adapter test packages | `adapters/reference/` | Loaded only by `execution_test_host --python-bin PATH --catalog-package DIR`; the normal engine has neither flag. |
| Native fault seams | `crates/platform/src/native_test_hooks.rs`, `crates/platform/src/native_witness.rs` | Behind `native-test-hooks`. |
| Child processes in engine tests | `crates/engine/src/submission/process_harness.rs` | Engine tests spawn children with `std::process`. The engine does not enable tokio's `process` feature: its process-wide SIGCHLD reaper makes the macOS worker launch refuse (`tests/child_exit_disposition.rs` guards production startup). |
| Verification runners | `scripts/` | `verify-unix.sh` (Linux, WSL2, macOS) and `verify-windows.ps1` run every graph in one non-interactive command; `verify_protected_inputs.py` checks the protected-test hashes. |

Many integration tests launch real engine and CLI binaries. See
[Getting started today](README.md#getting-started-today) for the environment
variables and the Windows independent-host runner.

## Naming and file size

- Name modules by responsibility (`access`, `admission`, `shutdown`), not
  `utils`, `helpers` or `common`. Use the project vocabulary (support
  definition, task, runtime profile, attempt, artifact) and do not invent a
  second name for an existing fact.
- A parent module is `foo.rs`, with children in `foo/`. Do not use `mod.rs`.
- Soft cap: about 800 production lines per file, not counting tests. Above that,
  split by responsibility. No file needs to be split just to reach a number.
  Files still over the cap are `platform/src/windows.rs`, `platform/src/ipc.rs`,
  `cli/src/commands.rs` and the test-support module `engine/src/submission_fixture.rs`.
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
