# API protocol fixtures

The ds-0.1 submission vectors were reviewed on 2026-11-07. These public
copies supply literal expectations for API, CLI, and engine tests.
The hashes cover checkout bytes under the stated line-ending rules.

| Fixture | Purpose | Checkout | Public commit | SHA-256 |
| --- | --- | --- | --- | --- |
| [`submission-vectors.json`](submission-vectors.json) | ds-0.1 request and canonicalization vectors | LF | `3b9df195910b403d99b0953f34040b1a0e5220f2` | `82f89f1f88b6325d2db9b0727b2e0ef4db10efd4389af3dd931eeb4f11d1878f` |
| [`execution-info.json`](execution-info.json) | we-0.1 execution capability | CRLF | `22fccdd74e6506ca80582dc0cad8d568e5331503` | `f3386dbef6e089d63455baa56093e399b7a042d607c2310b37bd3bb799ade3ad` |
| [`execution-snapshot.json`](execution-snapshot.json) | we-0.1 job observation | CRLF | `22fccdd74e6506ca80582dc0cad8d568e5331503` | `e8f98b7c17c4b7f136d99d313f0fa03fdeac005f29a78b7cfd5ff0ba37788ccb` |
| [`result_publication.json`](result_publication.json) | rp-0.1 result publication | CRLF | `d4c73da4063cc2873291aaf916a94b958b9e77db` | `e9f6e5dab69561a5ef675d1b596e06a0464e5f0004cfb8847f2a7e7570d39a24` |

Changes to expected semantics require contract review. Keep the literal
expectations independent of the implementation.
