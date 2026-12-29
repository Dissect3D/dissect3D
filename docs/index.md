# Documentation

Dissect3D is a local service and CLI for 3D processing jobs. A source build
starts with an empty catalog unless the deployment [selects a local
catalog](compatibility.md#local-catalog-selection). See the [README](../README.md)
for capabilities and tested hosts.

- **Get started:** [Build, enroll and discover](getting-started.md).
- **Install, repair or uninstall:** see [installer behavior and recovery](../packaging/README.md#installer-lifecycle).
  The scripts in this checkout are development templates.
- **Prepare a model:** [select a catalog](compatibility.md#local-catalog-selection),
  review the [model terms](../README.md#additional-model-terms), and use
  `models prepare` or `runtimes prepare`. See [offline preparation](../README.md#offline-preparation)
  for local files.
- **Build an integration:** [Python and direct API access](independent-clients.md).
- **Operate the local service:** use the walkthrough for startup and shutdown.
  Run `dissect3d engine --help` and `dissect3d auth --help` for commands.
- **Manage local data:** review [retention and removal](../README.md#local-maintenance)
  and the [storage lifecycle](compatibility.md#storage-lifecycle).
- **Work with portable assets:** [export, reopen and recapture a controlled GLB](portable-mesh.md).
- **Troubleshoot:** see the walkthrough's [errors and recovery](getting-started.md#errors-and-recovery)
  and the [development store recovery procedure](../ARCHITECTURE.md#earlier-development-stores).
- **Report a problem:** use the [bug report template](../.github/ISSUE_TEMPLATE/bug_report.md).
  For vulnerabilities, follow the [security policy](../SECURITY.md).
- **CLI and API reference:** use `dissect3d --help` and command-specific
  `--help`; shared API types and client code live in [crates/api](../crates/api/src/lib.rs).
  The [compatibility register](compatibility.md) identifies versioned surfaces.
- **Contribute:** read the [architecture map](../ARCHITECTURE.md),
  [engineering rules](engineering.md), and [compatibility register](compatibility.md).
- **Write documentation:** use the [page template](page-template.md).
