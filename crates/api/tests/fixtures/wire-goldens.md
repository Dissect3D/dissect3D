# Public wire vectors

These synthetic compatibility records were frozen against `4061037` on
2026-12-22. They contain no live identities. Keep expected values independent
of production constants.

- `info-v1.json` extends `execution-info.json` with the current discovery,
  adapter, observation, deletion and required execution feature advertisements.
- `api-error.json` uses the unauthorized response in
  `error_response_compatibility.rs`.
- Manifest 1.0 uses the unchanged `complete_mesh_copy` entry in
  `result_publication.json`.
- `part-set-v1.json` captures a two-part example from `part_set_fixtures.rs`
  with its provenance.
