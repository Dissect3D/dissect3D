# Preparation fixtures

`readiness_v2_prior.jsonl` holds four readiness records serialized by the
engine that still wrote `offline_policy_revision` and
`offline_coverage_revision` into every readiness scope. They were captured on
2026-12-11 from a writer whose readiness types match public commit
`5ce17aca38e01e68913bffe48ebe9a29160f9309`. The fixture entered the public
repository at `b1341573d036da42cd375821de9a62ac3d6652b8`. The records use controlled
identities and the realization digest `2` repeated 64 times.

Schema v2 databases may contain such records, so current code must read them
and reproduce their fingerprints. The fixture uses LF checkout bytes
(SHA-256 `b418e5c35a964cb2ca599bfb3be2a1b8b27992d4729568c206d450b0e6c66681`). Keep the original bytes as an independent
witness when the writer changes.
