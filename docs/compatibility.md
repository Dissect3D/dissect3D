# Compatibility

The Dissect3D package version, protocol versions, storage formats, and evidence
versions advance independently. The [README](../README.md) records the
platforms and configurations exercised so far.

## Package and format versions

[Cargo.toml](../Cargo.toml) owns the product version for all six Rust crates.
The current version is `0.1.0-dev`. Use [SemVer](https://semver.org/spec/v2.0.0.html)
with a pre-release suffix for candidates. A release tag and its version require
a release decision. Build with the [lockfile](../Cargo.lock) and the
[pinned toolchain](../rust-toolchain.toml), following the
[host verification commands](../README.md#getting-started-today).

| Surface and owner | Readers and compatibility rule | Verification and change trigger |
| --- | --- | --- |
| **Update preferences and caches.** The [CLI](../crates/cli/src/commands/updates.rs) stores schema `1.0` preferences in `update-preferences.json` beside `client.json`. For other configuration filenames, both the preferences and the CLI cache live in the private `<config>.state/` directory. | Missing preferences use defaults. Malformed preferences block ordinary configuration reads and writes. The optional engine update status is usable for hints only on a matching OS and architecture. | The CLI and [engine](../crates/engine/src/release_check.rs) maintain separate `update-check-cache.json` files. The engine keeps its copy under `run/`. Both use the [shared cache decoder](../crates/release-metadata/src/lib.rs). Cache write failure leaves the running engine on its normal refresh or retry interval. |
| **Product version.** The Cargo workspace supplies the version reported by the [CLI](../crates/cli/src/lib.rs) and [engine](../crates/engine/src/http.rs). | Users and release tooling read `dissect3d --version`, `dissect3d --json --version`, and authenticated `dissect3d --json engine info`. Versions reported by binaries from one build agree with the workspace version. Running clients rely on API compatibility checks. | The [version identity test](../crates/cli/tests/version_identity.rs) compares the binaries from the same build. A mismatched expectation fails the test comparison. Update the product version when selecting a new release or candidate. |
| **Local API and access.** The [engine](../crates/engine/src/http.rs) serves loopback HTTPS under `/v1`. The [API client](../crates/api/src/client.rs) reads API version `1.0`. The [connection crate](../crates/connection/src/lib.rs) reads discovery and bootstrap version `1.0`. | Local clients verify installation and process identity, establish trust, and use scoped credentials. API clients check the API version and required capabilities independently of the engine package version. | Exercise compatible older responses and rejection of incompatible versions and capabilities. Recheck enrollment, scope, and revocation on access changes. Review negotiation when a change requires clients to interpret new semantics. [API types](../crates/api/tests/types.rs) and [access tests](../crates/engine/tests/access_http.rs) cover these boundaries. |
| **CLI output envelope.** The [CLI renderer](../crates/cli/src/output.rs) emits `cli_output_version` `1.0`. The JSON [version command](../crates/cli/src/lib.rs) also reports that version in `data`. Offline version output honors `--json`, then the environment, then the [selected local configuration](../crates/cli/tests/version_file_preferences.rs). Missing or invalid files fall back to plain output. On Windows, offline version reads require a direct local disk path. Mapped drives, junctions and drive aliases use the same fallback. | Scripts consume the envelope, typed errors, and exit codes. Preserve existing fields and their meanings. | Check successful output, errors, and exit codes with the [offline tests](../crates/cli/tests/offline.rs) and [version identity test](../crates/cli/tests/version_identity.rs). When an envelope change requires a new interpretation, review its version and how consumers identify unsupported output. |
| **Store.** The engine [Store](../crates/engine/src/store.rs) owns SQLite metadata and references to external files. Fresh roots use `application_id=0x44334442`, `user_version=5` and the `baseline-v5` entry in `schema_migrations`. | Before writable open, [preflight](../crates/engine/src/store/preflight.rs) validates the effective committed main/WAL image, including schema, integrity and history. It refuses development v4 and earlier, malformed, foreign, and unsupported future stores without writing to protected Store files. Store v5 persists an installation-private key and reads both historical and version 2 readiness JSON. | The [database baseline tests](../crates/engine/tests/database_baseline.rs) check initialization, reopen and byte-preserving refusal, including committed WAL. The [migration runner](../crates/engine/src/store/migrations.rs) provides backup-first, transactional upgrades for registered steps. The shipping plan contains zero upgrade steps. The [test-support driver](../crates/engine/examples/store_invariant_probe.rs) exercises synthetic v5-to-v6 and v6-to-v7 upgrades, rollback and restart. Use the [data-root recovery procedure](../ARCHITECTURE.md#earlier-development-stores) when a development Store is refused. |
| **Worker protocol.** The [engine codec](../crates/engine/src/worker_protocol.rs) and [Python host codec](../dissect3d_adapter_host/protocol.py) use `d3d-worker/1`. | The engine and supervised workers exchange bounded private frames. They check message shapes, attempt and grant identity, worker build, and required features. Before spawn the [engine allowlist](../crates/engine/src/domain/adapter_platform.rs) grants a resolution byte ceiling and optional candidate count field by verified six-file host digest. Unlisted builds keep the 65,536-byte ceiling and omit the field. The engine enforces the attempt count independently. | Exercise unsupported frames and features with the [Rust codec](../crates/engine/src/worker_protocol.rs) and [Python host tests](../dissect3d_adapter_host/tests/test_host.py). Check native cleanup and reclamation separately. Review the protocol version or feature negotiation when changing required fields or behavior. |
| **Adapter interface.** The [Python adapter host](../dissect3d_adapter_host/host.py) owns interface `1.0`. | The host reads each adapter's description and rejects an explicitly incompatible interface version before sending the worker handshake. It checks adapter identity and features. | Run the [adapter host tests](../dissect3d_adapter_host/tests/test_host.py) for the lifecycle. Exercise refusal before the handshake when changing accepted interface versions. Review the interface version when required hooks or their semantics change. |
| **Conformance kit and report.** The [conformance package](../dissect3d_conformance/__init__.py) owns kit `1.4` and report format `1.0`. Kit 1.4 supports declarations that opt into `png_truecolor` and carries forward the effective runtime fallback checks. | Evidence readers use the report format and [kit version rules](../dissect3d_conformance/evidence.py). The same kit version retains validity. A different minor version, including 1.3 against 1.4, requires revalidation. A different major version invalidates evidence for the active kit. | The [conformance tests](../dissect3d_conformance/tests/test_conformance.py) cover malformed versions and evidence classification. Advance the kit version when checks change. Review the report version when the shape or meaning of its fields changes. |

## Other versioned project surfaces

| Surface and owner | Readers and compatibility rule | Verification and change trigger |
| --- | --- | --- |
| **Catalog and preparation.** The engine owns [catalog declarations](../crates/engine/src/support/declarations.rs) and the catalog revision. The [preparation API](../crates/api/src/preparation.rs) uses `prep-1.0`. | Discovery and preparation resolve declared identities and installed content. An absent [deployment pin](#local-catalog-selection) selects the empty catalog. Preserve readable sealed legacy v2 paths and readiness fingerprints. | Pin the exact declarations, realization, and assets used for qualification. Check invalid declarations and [prior readiness records](../crates/engine/src/preparation/activation_tests.rs). Changes to declaration bytes affect content identities. Changes to their interpretation or to the preparation API require compatibility review. |
| **Submission, execution, and resources.** The shared API owns [submission](../crates/api/src/submission.rs) `ds-0.1`, [execution](../crates/api/src/execution.rs) `we-0.1`, and [resources](../crates/api/src/resources.rs) `rm-0.1`. The engine owns [canonicalization](../crates/engine/src/domain/equivalence.rs) versions 1 and 2. | API clients use negotiated capabilities. The Store preserves exact request meaning for same-key replay. | Check unknown fields and capabilities, ambiguous acknowledgement recovery, bounded observations, cancellation, and retry linkage. Review the affected capability or canonicalization version when request semantics change. [Submission protocol](../crates/api/tests/submission_protocol.rs) and [execution client tests](../crates/engine/tests/execution_protocol_client.rs) give entry points. |
| **CLI request files.** The [shared request reader](../crates/cli/src/commands/execution/request.rs) accepts `cli_request_version` `1.0`, `1.1` and `1.2` for `jobs submit` and `run`. | Version `1.2` adds optional bare `media_type` on each input. Omitted media types and `--input` default to `application/octet-stream`. Direct `--typed-input ROLE=MEDIA_TYPE=PATH` and `--input ROLE=PATH` entries retain argument order within each role. Versions `1.0` and `1.1` reject per-input media types. Version `1.1` and requests with an `execution` policy require `we-0.1`. Queued commands can use `1.0` and `1.2` without a policy on `ds-0.1`. Foreground execution requires `we-0.1`. | Exercise version, media and policy rules through the [CLI request tests](../crates/cli/tests/submission_definition.rs) and [typed input tests](../crates/cli/tests/typed_input_boundary.rs). Review the affected request version when fields or their interpretation change. |
| **CLI recovery records.** The [pending record dispatcher](../crates/cli/src/submissions.rs) selects the queued reader for `record_version` `1.0` and the [execution reader](../crates/cli/src/submissions/execution.rs) for `1.1`. | The CLI rejects unknown record versions. The execution reader also requires `job_contract` `we-0.1`. Supported records preserve the exact pending request and its recovery identity. | Check recovery for both supported versions and refusal of unsupported versions. The reader modules contain focused validation and round-trip tests. Review the affected record version when fields or replay semantics change. |
| **Results and adapter outputs.** The engine publishes [results](../crates/api/src/results.rs) under `rp-0.1` with manifest `1.0`. The [adapter platform capability](../crates/api/src/types.rs) uses `ap-1.0`. Part-set descriptions and results use `part-set-description/1.0` and `part-set-1.0`. | Publication validates worker descriptions and candidate artifacts. Result clients read the committed manifest and artifacts with their required features and digests. | Check historical manifests, unsupported features, and artifact integrity using the [result protocol tests](../crates/api/tests/result_protocol.rs) and [pinned schemas](../dissect3d_conformance/schemas/PROVENANCE.md). Review the affected version when required features, file roles, or artifact interpretation change. |

### Managed model discovery

The [model list](../crates/engine/src/support/pagination.rs) reports the
default observation for each task and the active selection when it differs.
Match observations by support reference, task and version, runtime reference
and variant. Use model detail with an explicit selection to inspect another
variant. The loaded-only list includes only confirmed loaded selections.

[Managed observations](../crates/engine/src/execution/production_source.rs)
report installation, recorded readiness and current eligibility separately.
A temporarily missing device can block execution while a check remains fresh.
A confirmed hardware replacement invalidates the check. During unconfirmed
cleanup, the loaded status is `unknown` and the allocation remains held.

### Application connections

The [Python client](../dissect3d_client/__init__.py) starts the selected
CLI with `auth connection --pipe` and captures its stdout privately.
This [version 1.0 handoff](../crates/cli/src/commands/auth.rs) carries
the selected profile's **reusable bearer secret**. Set `DISSECT3D_CONFIG_FILE`
explicitly to a trusted application profile. If it references a credential
file, the recipient inherits that credential's full grants, including
`engine.shutdown`. Never run it in an interactive
pipeline, log its output or forward it to another process. The
[pipe check](../crates/platform/src/stdout_pipe.rs) detects ordinary files
and terminals. It cannot authenticate the reader of a pipe.
Reconnection can select another engine instance under the same installation,
trust anchor and client identity. A changed identity requires a new connection.
Older CLIs without this command need an upgrade for this Python client.

### Owner access and recovery

New enrollment pins the installation and trust anchor in the
[CLI profile](../crates/cli/src/connection/trust.rs). For a previously enrolled
profile without a pin, check the selected local installation and run
`auth verify-trust --yes`. The CLI verifies the local owner over native IPC.
The engine can restart with the same pin. A mismatch stops authentication.
An alternate credential file needs a verified profile too.

If you explicitly configure another engine data root, enroll there with
`auth setup`. Each root keeps its own credentials, pin and receipts. Switch
back to the original configured path to use its existing state. A change in
the engine's advertised identity cannot select a different profile.

Clients see their own work by default. To let a trusted app or replacement
profile read **all existing and future jobs, results and artifact bytes** on
this installation, enroll that profile and explicitly run
`auth authorize --owner-read --yes` from it. Check `auth status` for
`owner.read`. This uses the existing native owner verification. Programs
controlling that OS account can act as the owner.

The permission survives engine restarts. Use `auth revoke` on that profile
to revoke the whole credential. This leaves accepted work intact. Read access
never transfers job ownership or grants cross-client cancellation, retry,
deletion, storage accounting or maintenance access.

If a reply was lost, run `jobs recover SUB --from-profile CONFIG` with the
trusted replacement profile. Supply the absolute path to the original
profile's configuration. The CLI reads the protected submission record and
[looks up the original receipt](../crates/api/src/owner_recovery.rs) by its
client, operation and key, checking the source job for a retry. It sends no
original credential or submission body. An unresolved lookup creates no work.
Use the original profile's ordinary recovery path if it remains available.
Otherwise check the job list before deciding whether to submit new work.

On upgrade, the Store retires per-job grants from development builds in the
startup transaction. They never confer owner-wide access. Older engines may refuse to
open a Store containing newer authorization policies, even after credential
revocation. Keep a compatible engine for that Store.

### Generated OBJ parts

For image generation with a requested part count, the [OBJ validator](../crates/engine/src/domain/media/part_obj.rs)
accepts up to 2,500,000 vertices and 5,000,000 faces per mandatory OBJ
within the existing 256 MiB file limit. Each part must contain a usable
triangle. The manifest records one `zero_area_faces_preserved` warning
per part with distinct-index zero-area faces. The engine preserves the
original bytes, including those faces.
Invalid indices, nonfinite geometry or a missing or unusable part still
fail the entire set. Input, segmentation and mesh-copy checks are unchanged.

### Whole-mesh results

The controlled `dissect3d.mesh.glb-copy` task uses the existing manifest
version with the required feature `result_publication.whole-mesh-1.0`.
Clients must [recognize the feature](../crates/api/src/results/part_set.rs)
before interpreting the manifest. Older readers can reject it. The
[validator](../crates/engine/src/domain/media/glb.rs) accepts a narrow
GLB 2.0 subset up to 1 MiB, with one embedded position-only triangle
list, no indices, transforms, textures or external references. Bytes and
topology are preserved. The glTF coordinate convention does not establish
the object's physical size.

For sequential reuse, keep the original manifest, verify the export,
and upload it as a new input to a compatible task. Compare the new input
length and SHA-256 with the original artifact. Retain both manifests to
document the relationship. Matching bytes alone cannot identify a unique
parent job. This path grants no additional access and pins no prior result.

### Artifact downloads

The [artifact route](../crates/engine/src/http/results.rs) supports one byte
range per GET when the caller sends `Dissect3D-Artifact-Read: single-range-v1`.
Without that header, a range request still returns 400. A legacy engine can
ignore the selector and serve the whole object. The manifest and `rp-0.1`
result format stay unchanged.

The [API client](../crates/api/src/client/results.rs) keeps whole reads
available. For a 206 response, `Content-Range` describes the returned bytes.
The strong ETag and `X-Content-SHA256` identify the complete artifact.
Callers must verify the assembled length and digest against the manifest.

The [CLI](../crates/cli/src/commands/results.rs) starts with a whole read.
After an interruption it can request the remaining bytes once, provided the
server advertised byte ranges and the strong ETag matched the manifest.
A full 200 response replaces the private prefix. The CLI installs a verified
file only if the destination is still free. An incomplete download exits
with code 16 and leaves the engine job outcome unchanged.

### Storage lifecycle

[Local maintenance](../README.md#local-maintenance) uses the selected engine
binary and owner-protected root. It adds no HTTP grants. The
[Store removal handler](../crates/engine/src/store/preparation/removal.rs)
checks dependencies under the exclusive lease and commits deactivation
before reclaiming files. Preview reports logical file bytes, which may differ
from the change in free space. Rerun the same confirmed removal after
interruption. Historical records remain in Store v5. Prepare again to run
the removed model. Unloading a worker does not remove files.

The [retention policy](../crates/engine/src/store/retention.rs) uses
`input-retention.json` version 1. A missing policy on an existing store
preserves job-bound copies. Use `storage retention --keep --yes` to repair
an invalid policy after stopping the engine. A setting of 1–3650 days
applies to eligible existing copies as well as future ones. Changing to
`--keep` cannot undo a committed deletion. Unbound captures retain their
separate upload expiry. [Cleanup](../crates/engine/src/store/inputs.rs)
retains tombstones for referenced inputs and resumes interrupted deletions.
An existing receipt can still identify an accepted job after input expiry.

[Offline preparation](../README.md#offline-preparation) selects the
[local reader](../crates/engine/src/preparation/acquisition/local.rs)
at engine startup. The trusted catalog still owns identity, allowed files
and driver selection. The successful operation records `verified_local_set`
without the source path. The managed installation stays independent of
the external directory. A warm blob cache cannot replace a missing
file in a requested set.

The optional [storage lifecycle capability](../crates/api/src/storage_lifecycle.rs)
advertises `sl-0.1` and supported deletion kinds. The
[API client](../crates/api/src/client/storage_lifecycle.rs) checks both before
submitting a deletion. The native `storage.delete.v1` scope bundle grants
deletion access.

Use a matching client and engine when upgrading the pre-release
`0.1.0-dev` checkout to the storage lifecycle candidate. Earlier
`rp-0.1` clients with a closed availability enum can reject a whole list
page containing `availability: "deleted"`. The planned first published `0.1.0`
compatibility baseline includes this availability value. Manifest `1.0`
and its readers are unchanged. Review older readers before extending any
closed response enum after that baseline.

## Reading engine and worker state

An authenticated [engine info response](../crates/api/src/types.rs) can carry
`resource_probe_status: "pending"` while the first device probe runs. The
engine omits `resources` until it has a result. Older clients can ignore the
optional indicator. Missing inventory never establishes device availability.
The [probe report](../crates/api/src/resources.rs) still accepts only completed
outcomes. Engine readiness and accelerator availability are separate.

For a queued job, `device_reserved` means the engine verified an exclusive
reservation on the selected device. [Queue observations](../crates/engine/src/execution/scheduler.rs)
can change when that reservation clears, even at the same job revision. The
reason reveals no information about the holder.

An adapter can import `AdapterOutOfMemoryError` and `AdapterDeviceLostError`
from [dissect3d_adapter_host](../dissect3d_adapter_host/__init__.py) to report
an accelerator failure during `load` or `execute`. These optional exceptions
use the existing `out_of_memory` and `device_lost` codes. Package adapters
that import them with a host that exports them. [Pipe tests](../dissect3d_adapter_host/tests/test_adapter_failures.py)
cover the failure phases and redaction.

## Worker resolution limits

The `d3d-worker/1` control frame limit is 65,536 bytes including the LF.
The inherited effective parameters document has a separate 65,536-byte
limit. Old or unknown engine–host pairs support up to 65,536 bytes in the
inherited `ap-prepared-1.0` resolution document. Historical engines could
write larger documents. Their Python readers refused files above 65,536
bytes. Upgraded Python readers accept historical documents up to 1,048,576
bytes. The supported limit for the historical pairing stays at 65,536 bytes.

An upgraded engine allows up to 1,048,576 resolution bytes for a host whose
sealed six-file closure SHA-256 matches its compatibility allowlist. The
[file writer](../crates/engine/src/execution/attempt_files.rs) counts the
serialized bytes before writing. Immediately before launch, the engine
rechecks the selected installation, host closure and applicable limit.
The [host load path](../dissect3d_adapter_host/host.py) uses the bounded
[inherited file reader](../dissect3d_adapter_host/context.py). See the
[engine recheck](../crates/engine/src/execution/production_source.rs) and
[pair compatibility tests](../crates/engine/tests/worker_resolution_compatibility.rs).

## Local catalog selection

At startup the engine looks for `catalog-pin.json` beside its executable.
Obtain the pin from an authenticated deployment artifact supplied by the
maintainer independently of the package being checked. Only the deployment
owner should be able to change that directory and the pin. The
[loader](../crates/engine/src/support/intake.rs) checks the selected local
`index.json` against the pin and verifies each content-addressed declaration
against the index. These checks establish consistency with the local pin.
They do not authenticate a publisher or fetch a remote feed.

Only a missing pin selects the empty default. An unreadable or invalid
selection stops startup before the engine opens SQLite or publishes an
endpoint. Check `run/diagnostics.json` for `discovery_unavailable`. Correct
the deployment and restart the engine to load a new selection. Listing a
declaration does not establish hardware support or preparation readiness.

## Installed deployment checks

The [offline verifier](../crates/engine/src/deployment.rs) accepts an absent
pin for source builds with `--verify-deployment`. Installers use
`--verify-packaged-deployment` to require the catalog pin and its complete
declaration set, the platform binaries including `dissect3d-maintenance`,
and nonempty `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES` files under
`notices/`. These checks do not authenticate the publisher.

The [deployment guard](../crates/platform/src/installation_lock.rs) coordinates
all data roots using the same managed installation. The engine checks the
running image and the version in the installation receipt before serving.
If maintenance is pending, retry the same verified package or uninstaller.
Keep the lock file and pending marker intact. See the
[installer lifecycle](../packaging/README.md#installer-lifecycle).

The [offline data phase](../crates/engine/src/store/uninstall.rs) uses the
installed engine for reclamation and a separate [maintenance executable](../crates/engine/src/bin/dissect3d-maintenance.rs)
for full removal. Both require exclusive deployment and root access.
The [handoff](../crates/platform/src/uninstall.rs) binds the selected mode,
version, payload inventory digest and physical root identity. Retry with the
same installer inputs after interruption. Credentials revoked by reclamation
cannot regain access through an old profile. A newly enrolled owner can
[authorize access to retained results](#owner-access-and-recovery).

## Recorded verification and launch checks

After a failed or interrupted preparation, the engine
[cleans up private staging](../crates/engine/src/preparation/recovery.rs)
before reporting readiness. Large installations can take longer than the
CLI startup deadline. If `engine start` returns `engine_start_unconfirmed`,
wait and retry `engine start` with the same profile. It can confirm an
already running engine. Leave the data root and its locks in place.

Discovery reports the last recorded integrity check and current host scope.
Use `models verify` or `runtimes verify` to recheck installed files. An
installed model with missing or invalid readiness returns `not_prepared` on
fresh submission. Managed execution verifies the exact bound installed files
and directory contents again before starting a worker.

The `job_execution.limits.worker_load_ms` value in `/v1/info` reports
the dispatcher's load ceiling. Managed Windows CUDA workers can take up
to 120 seconds to load. Controlled CPU workers retain their 30-second
limit. A shorter remaining job deadline still applies.

## Managed Python modules

A hybrid runtime can declare a `python_module` alongside wheels and archives.
Use a matching engine and catalog. Older engines reject the new role during
catalog validation. Existing catalogs keep their original component pins.

The [catalog reader](../crates/engine/src/support/declarations/preparation_validation.rs)
requires a dotted package name, a matching Python filename, an HTTPS source,
length and SHA-256. Each module is limited to 1 MiB. The
[hybrid installer](../crates/engine/src/preparation/hybrid_realizer.rs)
places the verified file under the managed interpreter's site-packages before
import probes. A conflicting installed file fails preparation.

For offline preparation, include the publisher's exact file under its SHA-256
name in the recognized local set alongside all other declared components.
Only the pinned catalog chooses executable modules and destinations. A new
module changes the runtime identity and requires fresh verification.

## Model and runtime identities

Part-set catalog declarations can select
`dissect3d.png-alpha.opencv-4-11@1` as the validator for an `alpha_valid`
input constraint. For `alpha_crop`, the engine checks the captured PNG
against the pinned OpenCV area-resize and alpha histogram rules before it
accepts a job. Declarations using `dissect3d.part_set.validator@1` select
the original alpha assessment. Engines predating the OpenCV validator
report a required-feature blocker for declarations that select it. See
the [catalog constraint reader](../crates/engine/src/support/declarations/section_validation.rs)
and the [PNG regression vectors](../crates/engine/tests/fixtures/alpha-admission/PROVENANCE.md).

An exact [catalog selection](../crates/engine/src/support.rs) records the model
code revision, asset revisions and SHA-256 digests, adapter ID and revision,
adapter interface version, task ID and version, and runtime profile reference
and digest. The adapter's code revision and digest identify the implementation
of its interface. The task and runtime profile identify the requested work and
its execution environment. Use the exact combination when recording
qualification. Re-evaluate affected evidence when any binding changes, and
exercise the [catalog validation tests](../crates/engine/tests/preparation_catalog.rs)
when changing the binding rules.

## Change records

Review each changed format with its readers and tests. Add optional fields
only where existing readers allow them. Exercise supported prior inputs and
refusal of unsupported inputs. For an approved migration, expand readers first,
verify restart and recovery, and remove earlier support after its compatibility
window.

Identify each candidate by source revision, a source digest that includes local
changes, lockfile, toolchain, target, feature graph, and binary SHA-256 digests.
For verification results, also record the host, tested input profile, command,
and outcome. Fixture-host and controlled-catalog results apply to the tested
configuration. Record source revision, version, digest, and line-ending rule
for copied inputs. Preserve pinned bytes until a reviewed change updates the
corresponding revision and pins.

## License acceptance

For `prep-1.0`, the [declaration reader](../crates/api/src/preparation.rs)
recognizes a single versioned `Accept license: ` entry under
`rights[].access_prerequisites`. Include the integration name, revision,
restrictions and a reference to full terms. Use identical text on a restricted
runtime and each model that selects it. Change the revision when terms change.
Unmarked declarations retain their prior behavior. Pair marked catalogs with
a consent-aware engine because older engines treat prerequisites as prose.

A new prepare request needing consent returns HTTP 409
`license_acceptance_required` before acquisition. After explicit review, send
the exact notice as `options.license_acceptance` using the same idempotency
key. Stale or unsolicited acceptance is invalid. Exact operation replay never
grants consent for a new operation. The [Store](../crates/engine/src/store/preparation.rs)
records the notice and target in the accepting client's retained operation.
The public target, SQL schema and existing records are unchanged. Older
engines cannot read the extended internal target after acceptance. Do not
downgrade an affected Store. A new client or loss of its acceptance record
requires consent again. Verification and execution are unchanged.
