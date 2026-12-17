# Dissect3D agent guidance

1. Read the [README](README.md) for current capabilities and setup.
2. Read the [architecture map](ARCHITECTURE.md) for crate and module ownership,
   dependency directions, and test locations.
3. Read the [engineering rules](docs/engineering.md) and the affected
   [compatibility surfaces](docs/compatibility.md).
4. Inspect matching source and tests. Follow the workflow and skill
   instructions selected for the task.

Use the user's instructions and confirmed requirements to resolve scope.
Surface any material conflict between those requirements, the documentation
and the implementation before making changes that depend on it. Preserve
unrelated work.

The engine owns local state, runtime preparation, durable jobs and results.
Keep native operations in the platform crate, persistence under the Store
actor and worker execution in supervised child processes. See the
[architecture boundaries](CLAUDE.md#architecture-to-preserve).

Keep documentation usable from a clean checkout. Link to the source that
owns each rule or interface. Tie support claims to the exact host, profile and
behavior exercised. When upstream behavior matters, inspect the primary source
and record the revision or inspection date.

For code changes, use the [per-OS verification commands](README.md#getting-started-today).
Use the independent-host runner for Windows detached-engine tests. Keep protected
tests at their recorded paths and contents and add defect regressions in new
files. For documentation changes, check relative links, anchors, terminology
and consistency with the source. Report the checks run, their outcomes and
any material gaps in verification.
