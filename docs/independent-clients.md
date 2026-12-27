# Independent clients

Use [noninteractive CLI output](getting-started.md#start-enroll-and-discover)
for subprocess automation, or use the local HTTPS API for requests and
streamed downloads. The [Python client](../dissect3d_client/__init__.py)
uses the standard library on Python 3.9 or newer with OpenSSL-backed TLS.
Install it from the repository root with `python -m pip install ./dissect3d_client`
in your development environment. To distribute the client separately, build
with `python -m pip wheel --no-deps --wheel-dir dist ./dissect3d_client`.
The wheel includes the handoff schema and has no runtime dependencies.
The trusted CLI and engine are separate native programs. The application
owns lifecycle and initial enrollment.

## Enroll a dedicated profile

Build the CLI and engine and start the engine as shown in
[Getting started](getting-started.md). Set `DISSECT3D_CONFIG_FILE` to an
absolute path for this integration's profile when invoking the CLI. Use the
same engine data root for each client that should connect to that installation.

```text
dissect3d --json config set connection.data_root ABSOLUTE_DATA_ROOT
dissect3d --json auth setup --execution-access
dissect3d --json auth authorize --preparation-access
```

Replace the placeholders before running the commands. For discovery alone,
use `auth setup` with its default grants. Add preparation access only for
clients that prepare or verify installed profiles. Use a matching built CLI
for the native handoff. The engine can run independently of its clients.
A fresh source checkout has an empty deployment catalog.

Use a profile dedicated to one **trusted** application. The handoff exposes
the profile's reusable bearer credential with all its current grants. Even
the default grant set includes engine shutdown. Granting owner read also
allows access to other clients' results. Keep management profiles private.
Use ordinary noninteractive CLI commands if the app should avoid handling
the bearer directly.

## Discover before preparing or submitting

Try the [standalone discovery example](../examples/list_models.py) from
outside the checkout after installing the wheel. Supply absolute paths to
the trusted CLI and the enrolled configuration file.

```text
python list_models.py ABSOLUTE_CLI_PATH ABSOLUTE_CONFIG_PATH
```

```python
from pathlib import Path
from dissect3d_client import Client

client = Client(Path("ABSOLUTE_CLI_PATH"), Path("ABSOLUTE_CONFIG_PATH"))
models = client.discover("models", limit=20)
for model in models["items"]:
    print(model["id"])
```

Discover a model's exact selection with
`client.discover("models", selector, task_id=task_id, task_version=task_version,
runtime_ref=runtime_ref, variant=variant)`. Discover tasks and runtimes with
`"tasks"` and `"runtimes"`. Follow `next_cursor` with the same query to read the
next page. Check the selection, readiness, input roles, effective parameters
and constraints in the public details. Check `granted_operations`, capabilities
and `limits` from engine info, along with any reported device constraints.
The [discovery records](../crates/api/src/discovery.rs) define the response
shape. The [conformance schemas](../dissect3d_conformance/schemas/PROVENANCE.md)
provide machine-readable submission, execution and result records.

For an explicit local preparation or verification operation, generate a key
and retain it with the exact request bytes. The request uses
`models.prepare`, `models.verify`, `runtimes.prepare` or `runtimes.verify`.
For example, to verify an already prepared model selected above:

```python
from uuid import uuid4
from dissect3d_client import encode_request

operation_key = str(uuid4())
verify_request = encode_request({
    "api_version": "1.0",
    "kind": "models.verify",
    "target": {"kind": "model", "selector": selector,
               "runtime_selector": runtime_ref, "variant": variant},
    "options": {},
    "required_features": [],
})
operation = client.prepare(operation_key, verify_request)
verified = client.wait_operation(operation["operation_id"])
print(verified["state"])
```

Persist the key and request before sending if you need recovery across
process restarts. For a new preparation, first review the selected profile
and authorize any downloads. For gated acquisition, obtain the upstream
credential through your application's secret input and pass it in memory
as `acquisition=(provider_id, secret)` to `client.prepare`. The secret uses
the authenticated acquisition header. Keep it out of arguments, saved requests
and logs. CLI callers can use its protected acquisition-credential inputs.
The [operation records](../crates/api/src/preparation.rs) define the wire types.

## Submit and recover

For a prepared selection with one `mesh` input and no required non-default
parameters, the following captures an OBJ and creates a replayable request.
Use the role, media type and parameters declared by your task.

```python
from pathlib import Path
from uuid import uuid4
from dissect3d_client import UncertainRequest, encode_request

capture = client.upload(Path("mesh.obj"), "model/obj")
request = encode_request({
    "api_version": "1.0",
    "support_ref": selector,
    "runtime_ref": runtime_ref,
    "variant": variant,
    "task": {"id": task_id, "version": task_version},
    "inputs": {"mesh": [{"input_id": capture["input_id"]}]},
    "parameters": {},
    "required_features": ["job_execution.we-0.1"],
    "evaluation_consent": False,
})
key = str(uuid4())
# Choose a new file per submission in an application-owned private directory.
private = Path("private")
private.mkdir(mode=0o700, exist_ok=True)
pending = private / (key + ".pending")
client.save_submission(pending, key, request)
try:
    receipt = client.submit(key, request)
except UncertainRequest:
    print("Submission outcome unknown. Resume from the saved record.")
else:
    print(receipt["job_id"])
```

On restart, open the same profile and call `client.resume_submission(pending)`
with the retained path. This sends the original key and exact bytes, so it
can admit work if the first request never arrived. A committed replay returns
the original job ID. A changed installation or CA stops recovery.
With a replacement profile on the same installation, the method only looks
up the existing receipt and requires explicit `auth authorize --owner-read --yes`.
See [owner recovery](compatibility.md#owner-access-and-recovery) for missing receipts.

The record contains client and installation identities, the CA digest, key
and request. Keep it private. Its checksum detects corruption. Only resume
your own trusted records because they authorize a request through your client.
This helper is for job submission. It does not read CLI-private files.

Use `client.wait_job(job_id)` or read `client.job(job_id)` in the
application's own loop. `wait_job` accepts an `observe` callback and a
timeout. Both wait methods have no overall deadline by default. Use
`timeout=600` for a ten-minute polling budget. An in-flight response or
callback can overrun the budget. Socket timeouts limit inactivity.
Polling can reconnect to a restarted engine under the same
installation, CA and client identity. Ctrl+C stops polling. Use
`client.cancel(job_id)` for an explicit cancellation, then observe the
job through its terminal state. If cancellation's reply was lost, inspect
the job before deciding whether to repeat the request.

```python
snapshot = client.wait_job(job_id)
if snapshot["state"] in ("succeeded", "partial"):
    result_id = snapshot["result_ids"][0]
    manifest, _ = client.manifest(result_id)
    artifact = manifest["files"][0]
    client.download(result_id, artifact["artifact_id"], Path("download.obj"))
```

Choose a new destination with an extension appropriate to the artifact.
The client checks the manifest's digest, advertised profile and file table.
The engine validates geometry, provenance and component semantics. The client
verifies the artifact's media type, length and SHA-256 before installing it. Installation
uses a hard link on the destination filesystem to refuse existing paths
even if another process creates one during download. Use an application-owned
output directory on a filesystem that supports hard links.

Handle `ApiError` using its `status`, `code`, `retryable`, and
`correlation_id`. `Incompatible` means check the chosen profile, CLI
generation, engine API and required capabilities before retrying.
`TransportError` can interrupt polling while the engine continues work.
`UncertainRequest` carries the separate recovery obligation for mutations.

## Direct API handoff

Explicitly set the child's `DISSECT3D_CONFIG_FILE` to the absolute path of
the enrolled profile. The CLI refuses implicit profile selection.
If the profile sets `connection.credential_file`, the app receives that
credential with all its grants. Prefer a dedicated enrollment for each app.
Start the trusted local CLI as a child process with a private stdout pipe and
capture `dissect3d --json auth connection --pipe` in memory. This is a
machine-only command. A normal successful connection handoff is one
UTF-8 JSON object followed by LF. An error exits nonzero and may emit
the ordinary CLI error envelope. Connect **only** after a successful exit.
The explicit pipe flag is the caller's assertion that it owns the receiving
pipe. Run the command through a subprocess API. Keep it out of shells,
logs, captured transcripts and files.

The [handoff writer](../crates/cli/src/commands/auth.rs) exports
`connection_version: "1.0"`, `base_url`, `installation_id`, `instance_id`,
`client_id`, `trust_anchor_der`, `trust_anchor_sha256` and `secret_hex`.
See the [handoff JSON Schema](../dissect3d_client/connection-handoff.schema.json).
The CA bytes and the 32-byte SHA-256 pin are arrays of octets. Check the
digest and use the supplied CA as the only trust anchor. Require verified
HTTPS on the supplied numeric loopback address and port. Use the
`Authorization: Bearer <client_id>.<secret_hex>` header only for that
connection. Disable ambient proxy and redirect behavior. Validate the
installation, instance, API version and client identity with `GET /v1/info`
and `GET /v1/auth/status`. On reconnect preserve the installation, CA
pin and client ID. Rediscover the instance again through the CLI.

After the handoff the [API client sources](../crates/api/src/client.rs)
describe the public routes and request headers. Negotiate the operation
before using its route. Execution uses `Dissect3D-Job-Contract: we-0.1`.
Submission and preparation use `Idempotency-Key` on their respective POSTs.
The API error code and response metadata remain available without parsing
human terminal output. Use `auth revoke` with the same profile to remove
its access. Re-enroll a separate profile when deliberately replacing it.

The controlled CPU equivalence check runs in both repository verification
runners with the explicit execution fixture. Its [integration witness](../dissect3d_client/tests/integration.py)
uses two enrolled clients and works from a clean checkout with built test
binaries. To check the wheel separately with pip and setuptools 77 or newer
already available, run `python -B dissect3d_client/tests/verify_install.py`.
It builds offline and installs into a temporary environment. Set
`DISSECT3D_TEST_CLI`, `DISSECT3D_TEST_EXECUTION_ENGINE` and
`DISSECT3D_TEST_EXECUTION_TOOL` to the absolute paths of the built CLI,
execution test host and fixture tool to also run the installed example
and CPU workflow.
