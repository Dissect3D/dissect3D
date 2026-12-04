# Pinned wire schemas

The conformance kit validates worker frames, part-set descriptions and
published manifests against these copies, so it runs from a clean clone without
the maintainers' private documentation checkout. `wire_schema.PINNED` records
each SHA-256 and the kit refuses a copy whose bytes differ. The relative layout
keeps the manifest schema's `$ref` to the durable-submission definitions
working. Line endings are pinned to LF in `.gitattributes`.

| File | Origin | SHA-256 |
| --- | --- | --- |
| `worker-execution/worker.schema.json` | FEAT-04 `d3d-worker/1` schema, `patompong-docs` `features/worker-execution/` at `96f722b` plus the accepted 2026-12-05 amendment widening `candidate.payload.files.maxItems` from 16 to 64 | `2882c0b5d8dc13b548e9458b8bf67de7021da582540892a3bc1de0e0c422895d` |
| `adapter-platform/part-set-description.schema.json` | FEAT-15 `part-set-description/1.0`, `features/adapter-platform/` at `96f722b` | `309844740550d5876cf90b3f7b2906ce1ddc3257d1f5dd4d760fb7f873284309` |
| `adapter-platform/part-set-manifest.schema.json` | FEAT-15 `part-set-1.0` manifest, `features/adapter-platform/` at `96f722b` | `5cdcbef2bfd57b14408e0f386bdff220ee9da1e6df4ed73b653d7568b7cc15ed` |
| `durable-submission/wire.schema.json` | Durable-submission wire definitions referenced by the manifest schema, `features/durable-submission/` at `96f722b` | `78c884acc765ef933c5769ab2a1ef22e899b89ec201f609b4cb1bcb8b5f2a63c` |

Copied 2026-12-05 byte for byte. A change to an accepted schema needs a new
copy, a new pin and, if it changes what the kit checks, a new kit version.
