# Changelog

All notable changes to Dissect3D are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
Dissect3D Core follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Local `dissect3d-engine` service with authenticated loopback HTTPS API (`/v1`),
  private same-owner bootstrap IPC, SQLite Store v5, and exclusive authority leases.
- `dissect3d` CLI for engine lifecycle, scoped enrollment/revocation, owner-wide
  read recovery, discovery, explicit runtime/model preparation (online and offline
  `DISSECT3D_OFFLINE_SET`), job submission/observation/cancellation/retry, verified
  artifact downloads, and local storage maintenance/retention.
- `dissect3d_client` standard-library Python client for independent local HTTPS
  integrations.
- Shared `dissect3d_adapter_host` (`d3d-worker/1`), CPU reference adapters,
  portable whole-mesh GLB export/recapture, and conformance kit `1.4`.
- PartCrafter object integration (`adapters/partcrafter/`) with pinned publisher
  transformer acquisition and local Windows CUDA FP16 evaluation.
- Development per-user installers and terminal scripts (`packaging/`), shared deployment
  locking (`installation_lock`), optional update checks, and
  GitHub Actions supply-chain/release workflows.

### Changed

- Dissect3D now uses Apache-2.0.
