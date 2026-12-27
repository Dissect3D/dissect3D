# Whole-mesh triangle fixture

[`triangle.glb`](triangle.glb) is original synthetic geometry created on
2026-12-27 for the controlled whole-mesh profile. It encodes the vertices
`(0, 0, 0)`, `(1, 0, 0)` and `(0, 1, 0)` as nine little-endian float32
values in one BIN chunk. Its JSON chunk is compact UTF-8 padded with spaces
to a four-byte boundary. It declares glTF `2.0`, scene `0`, one root node
with mesh `0`, one triangle primitive using `POSITION` accessor `0`, one
36-byte buffer view and no indices. The accessor bounds are `[0, 0, 0]`
and `[1, 1, 0]`. See the [glTF 2.0.1 container specification](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html#glb-file-format-specification)
at revision `8e798b02`.

The 384-byte binary has SHA-256
`3cace8a7b35a60d93efc5ea0f6581eac5af0640c591dd508063ae482bb8cd7d6`.
It is covered by the repository license and checks out without line-ending
conversion. The [API manifest fixture](../../../../api/tests/fixtures/whole-mesh-manifest.json)
records this digest, size and media type.
