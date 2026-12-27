# Portable whole-mesh GLB

The controlled CPU reference task `dissect3d.mesh.glb-copy` version `1.0`
accepts and publishes a position-only GLB. The engine validates the captured
input, runs the adapter in a supervised worker, then validates the worker's
closed candidate independently. It publishes one mandatory `mesh.glb` and a
portable `manifest.json` after verifying that the candidate preserves the
input byte for byte. The manifest records the exact input digest, task,
selection, validator and runtime provenance.

## Geometry profile

The engine accepts at most 1 MiB. The GLB contains one embedded buffer, one
scene, one identity-transformed mesh node and one unindexed triangle primitive
with finite float32 `POSITION` values. The engine checks accessor bounds and
requires nonzero area for each triangle. [Profile validation](../crates/engine/src/domain/media/glb.rs).

The format declares right-handed axes with +Y up, +Z forward, −X right and
linear units in meters. The operation preserves topology, origin and axis
conventions without conversion, rescaling or repair. Physical scale is
unmeasured. The profile refuses separate resources, extensions, materials,
UVs, normals, vertex colors, arbitrary hierarchies, transforms, animations,
rigging and custom data. [Khronos glTF 2.0.1 specification, revision 8e798b02](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html#coordinate-system-and-units).

## Export, verify and recapture

The stock source build has an empty catalog. The
[test-only reference package](../adapters/reference/whole-mesh-glb/support.json)
is exercised by the managed fixture below. The ordinary client commands here
require an engine that advertises the task, a prepared selection and an
enrolled client with execution access. Use the model reference reported by
that engine in place of `MODEL_REF`. Keep the GLB and its manifest together
when moving the export.

```sh
dissect3d run --model MODEL_REF --task dissect3d.mesh.glb-copy --task-version 1.0 --typed-input mesh=model/gltf-binary=original.glb --output first-export
python -B scripts/reopen_portable_mesh.py first-export
dissect3d run --model MODEL_REF --task dissect3d.mesh.glb-copy --task-version 1.0 --typed-input mesh=model/gltf-binary=first-export/mesh.glb --output second-export
python -B scripts/reopen_portable_mesh.py first-export second-export
```

Use `python3` on hosts where that is the Python executable. The verifier
checks the stored length and SHA-256, decodes the local position data and
reports the triangle count. It reads only the two files in each export.
Keep the JSON output of the two-directory command with both manifests to
record the selected source result and artifact, the new capture and result,
and their content and manifest digests. The manifest supplied to the
verifier should be the one retrieved through the trusted engine connection.
Matching hashes establish byte identity. The pairing records your choice
among exports with the same content.

Recapture creates a separately owned input and a separately submitted job.
Use a fresh submission key. Engine-side artifact references and automatic
caching are outside this workflow. The exported copies and lineage can be
reopened without the engine, an enrolled account, runtime files, weights,
credentials or network access. A compatible GLB viewer can open `mesh.glb`
directly.

If a submission reply is lost, replay the same request and key before
starting more work. If the second job fails or is cancelled, stop the
sequence. The first result keeps its own access and retention rules.
To try again, check that the result is still available and compatible,
verify the export, then capture it again and submit with a new key.
An independent local copy can also be used as a new input.

## Controlled verification

The [managed scenarios](../crates/engine/src/execution/whole_mesh_composition_tests.rs)
use a disposable catalog and native CPython archive with a CPU fixture.
Set `DISSECT3D_MANAGED_PYTHON_ARCHIVE` to the archive's path and
`DISSECT3D_MANAGED_PYTHON_VERSION` to its exact version. On Unix build
`dissect3d-worker-guardian` in the same Cargo target directory first. On
Windows, use an independent terminal and set `TEMP` and `TMP` to a fresh,
short private path before the run. Deeply nested Windows data roots have
caused worker execution or model removal to fail in this fixture.
Run these commands from the repository root.

```sh
cargo test --locked -p dissect3d-engine --lib whole_mesh_profile
cargo test --locked -p dissect3d-engine --lib whole_mesh_composition_tests -- --ignored --test-threads=1
cargo test --locked -p dissect3d-engine --lib whole_mesh_recovery_tests -- --ignored --nocapture --test-threads=1
```

The tests cover typed input rejection, completed worker cleanup,
publication, verified download, explicit recapture, offline reopening after
engine shutdown and store removal, and rejection of modified worker output.
The [recovery tests](../crates/engine/src/execution/whole_mesh_recovery_tests.rs)
replay a lost receipt, interrupt the downstream job, then check that the
original export can still be used. The CPU fixture establishes the bounded
interchange behavior for this task.
