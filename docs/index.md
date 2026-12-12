# Documentation

Dissect3D is a local service and CLI for 3D processing jobs. The normal
engine currently ships an empty catalog; see the [README](../README.md) for
capabilities and tested hosts.

- **Get started:** [Build, enroll and discover](getting-started.md).
- **Operate the local service:** use the walkthrough for startup and shutdown;
  run `dissect3d engine --help` and `dissect3d auth --help` for commands.
- **Troubleshoot:** see the walkthrough's [errors and recovery](getting-started.md#errors-and-recovery)
  and the [development store recovery procedure](../ARCHITECTURE.md#earlier-development-stores).
- **CLI and API reference:** use `dissect3d --help` and command-specific
  `--help`; shared API types and client code live in [crates/api](../crates/api/src/lib.rs).
  The [compatibility register](compatibility.md) identifies versioned surfaces.
- **Contribute:** read the [architecture map](../ARCHITECTURE.md),
  [engineering rules](engineering.md), and [compatibility register](compatibility.md).
- **Write documentation:** use the [page template](page-template.md).
