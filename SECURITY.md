# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using GitHub Security Advisories for
this repository (`Security` → `Advisories` → `Report a vulnerability`).

Include as much of the following as practical:

- Affected component (`dissect3d-engine`, `dissect3d`, `dissect3d_adapter_host`,
  `dissect3d_client`, installer/scripts, or adapter packaging)
- Exact version (`dissect3d --version` / `dissect3d-engine --version`) and OS
- Clear reproduction steps or minimal proof of concept
- Impact assessment (e.g., privilege escalation, path traversal, credential
  exposure, or unintended network access during offline execution)

## Scope

In scope for Dissect3D Core:

- Loopback HTTPS authentication, Origin policy, bearer token and trust-pin handling
- Private native bootstrap IPC and same-owner authority leases
- Filesystem confinement (data root, input capture, staging, artifact export,
  and installer/uninstaller paths)
- Worker containment, process cleanup, and offline execution boundaries
- Release supply-chain integrity (checksums, SBOM, build attestations)

Out of scope:

- Vulnerabilities in third-party model weights or upstream Python ML frameworks
  (report those upstream; we will update pinned locks once fixes are available)
- Local attacks where an attacker already has full execution privileges as the
  same OS user account that owns the local Dissect3D installation

## Response

We aim to acknowledge reports within 5 business days and provide an assessment
and remediation plan once verified. Coordinated disclosure is preferred.
