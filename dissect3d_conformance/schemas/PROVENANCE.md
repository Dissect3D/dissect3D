# Pinned wire schemas

The conformance kit validates worker frames, part-set descriptions and
published manifests against these copies, so it runs from a clean clone without
the maintainers' private documentation checkout. `wire_schema.PINNED` records
each SHA-256 and the kit refuses a copy whose bytes differ. The relative layout
keeps the manifest schema's `$ref` to the durable-submission definitions
working. Line endings are pinned to LF in `.gitattributes`.

| File | Origin | SHA-256 |
| --- | --- | --- |
| `worker-execution/worker.schema.json` | FEAT-04 `d3d-worker/1` schema, `patompong-docs` `features/worker-execution/` (`96f722b` + 2026-12-05 `CR-WK-03` `candidate.payload.files.maxItems` 16→64 + 2026-12-08 `CR-WK-02` optional `load`/`execute` `device_grant` + 2026-12-11 `CR-WK-07` closed `release_failed` report and `CR-WK-08` correlated post-candidate `released`) | `680a5f1e422351559e89b8c195475d7b0ec59ecb036d324e365d734ed33b9517` |
| `adapter-platform/part-set-description.schema.json` | FEAT-15 `part-set-description/1.0`, `features/adapter-platform/` at `96f722b` | `309844740550d5876cf90b3f7b2906ce1ddc3257d1f5dd4d760fb7f873284309` |
| `adapter-platform/part-set-manifest.schema.json` | FEAT-15 `part-set-1.0` manifest, `features/adapter-platform/` at `96f722b` | `5cdcbef2bfd57b14408e0f386bdff220ee9da1e6df4ed73b653d7568b7cc15ed` |
| `durable-submission/wire.schema.json` | Durable-submission wire definitions referenced by the manifest schema, `features/durable-submission/` at `96f722b` | `78c884acc765ef933c5769ab2a1ef22e899b89ec201f609b4cb1bcb8b5f2a63c` |

Copied 2026-12-05 byte for byte; `worker.schema.json` updated 2026-12-08 for
already-approved `CR-WK-02` optional `device_grant` on `load`/`execute` (strictly
additive/compatible; does not alter kit 1.1 CPU checks or invalidate kit 1.1 CPU
foundation evidence, so that change kept `KIT_VERSION` at `1.1`). Kit 1.2 uses
these same copies. A change to an accepted
schema needs a new copy, a new pin and, if it changes what the kit checks, a new
kit version.
