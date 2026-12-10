# Preparation fixtures

`readiness_v2_prior.jsonl` holds four readiness records serialized by the
engine that still wrote `offline_policy_revision` and
`offline_coverage_revision` into every readiness scope. They were captured on
2026-12-11 from the writer at Git tree
`9ef3cac122322cf1e582ef6a1d24d54bb7594ed4`, whose readiness types match commit
`5ce17aca38e01e68913bffe48ebe9a29160f9309`. The records use controlled
identities and the realization digest `2` repeated 64 times.

Schema v2 databases may contain such records, so current code must read them
and reproduce their fingerprints. Do not regenerate this file from current
code or edit it to match a changed type.
