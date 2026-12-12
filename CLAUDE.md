# Dissect3D repository guide

Start with [AGENTS.md](AGENTS.md) for the reading order and verification.
Use the [architecture map](ARCHITECTURE.md) to locate responsibility,
and check the [engineering rules](docs/engineering.md) and
[compatibility register](docs/compatibility.md) before changing a boundary.

## Architecture to preserve

| Boundary | Constraint |
| --- | --- |
| Engine | The Rust engine holds the exclusive lease for its data root, and owns support resolution, preparation, readiness, durable jobs, resource reservations and published results. |
| Clients | The CLI uses the authenticated loopback HTTPS API for engine operations. Clients and workers access engine state through their defined interfaces. |
| Persistence | The Store actor owns SQLite writes and durable transitions. Captured inputs, prepared components and result artifacts live in engine-owned files. |
| Execution | Supervised child processes run adapters through a bounded private protocol. The platform crate owns native process containment and the managed runtime supplies execution dependencies. |
| Access | Revocable per-client credentials govern access to control, jobs and artifacts. Preserve loopback binding and the Host and Origin checks. |

## Behavioral constraints

- Preserve declared input requirements and adapter behavior. Bind
  preparation to exact component and profile identities, stage and verify
  before activation, and keep the previous installation available if replacement
  fails. Track verified readiness, execution eligibility, authorization and
  loaded state independently.
- Acquire declared components during explicit preparation. Prepared execution
  uses local dependencies, the configured offline environment and the adapter
  host's Python socket guard. Keep support claims within that boundary.
- Commit the accepted request and its immutable inputs before dispatch.
  Preserve exact-request replay and explicit linked retry. When observation
  stops, the engine retains ownership of accepted work.
- Record cancellation intent, confirm process-tree cleanup, and account for
  resource reclamation before releasing reservations. During restart recovery,
  retain committed outcomes and account for interrupted attempts.
- Validate result geometry and structure before publication. Keep manifest
  integrity, part relationships, transforms and provenance consistent with the
  declared result format. Confine file access to authorized roots and keep
  credentials and request data out of diagnostics.

## Verification and handoff

Use the [developer commands](README.md#getting-started-today) for workspace
checks. Report each executed verification with its host, command and outcome,
and state which acceptance cases remain unverified. Preserve the recorded test
pins. For documentation, check relative links and anchors, review the claims
against source and run `git diff --check`.
