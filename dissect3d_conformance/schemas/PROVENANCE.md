# Pinned wire schemas

The conformance kit validates worker frames, part-set descriptions and
published manifests against these copies in a clean public checkout.
[`wire_schema.PINNED`](../wire_schema.py) records
each SHA-256 and the kit refuses a copy whose bytes differ. The relative layout
keeps the manifest schema's `$ref` to the durable-submission definitions
working. Line endings are pinned to LF in `.gitattributes`.

| File | Origin | SHA-256 |
| --- | --- | --- |
| [`worker-execution/worker.schema.json`](worker-execution/worker.schema.json) | d3d-worker/1 worker frames, public commit `3a5c74eadcd3679f7497a963337404ec98626751` | `680a5f1e422351559e89b8c195475d7b0ec59ecb036d324e365d734ed33b9517` |
| [`adapter-platform/part-set-description.schema.json`](adapter-platform/part-set-description.schema.json) | part-set-description/1.0 input to the part-set validator, public commit `6f115ff9a41854f2c97806885883905fb8a9b76f` | `309844740550d5876cf90b3f7b2906ce1ddc3257d1f5dd4d760fb7f873284309` |
| [`adapter-platform/part-set-manifest.schema.json`](adapter-platform/part-set-manifest.schema.json) | part-set-1.0 published manifest, public commit `6f115ff9a41854f2c97806885883905fb8a9b76f` | `5cdcbef2bfd57b14408e0f386bdff220ee9da1e6df4ed73b653d7568b7cc15ed` |
| [`durable-submission/wire.schema.json`](durable-submission/wire.schema.json) | Durable-submission wire definitions referenced by the manifest schema, public commit `6f115ff9a41854f2c97806885883905fb8a9b76f` | `78c884acc765ef933c5769ab2a1ef22e899b89ec201f609b4cb1bcb8b5f2a63c` |
| [`adapter-platform/attempt-observation.schema.json`](adapter-platform/attempt-observation.schema.json) | Attempt observation 1.0 returned by [`GET /v1/jobs/{job_id}/observation`](../../crates/engine/src/http/jobs.rs) | `16e9b11ac740aa8b5946a57fcc25018732467dbb9cc347e9804b554bf6652f57` |

The worker schema limits a candidate to 64 files and permits an optional
`device_grant` on load and execute. It defines the closed `release_failed`
report and the correlated `released` message after a candidate. Kit 1.4
continues to use the copies above. A change to an accepted schema requires owning review
and a new pin. Advance the kit version when its checks change.
