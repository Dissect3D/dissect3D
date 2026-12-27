"""Run the public client against the explicit test-support CPU engine."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from dissect3d_client import ApiError, Client, ClientError, TransportError, UncertainRequest, encode_request

_MODEL = "test.mesh-copy@fixture-r2"
_RUNTIME = "test.cpu@fixture-r2"
_TASK = "dissect3d.test.mesh-copy"
_MESH = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\n"


def cli(binary, profile, *args):
    result = subprocess.run(
        [binary, "--json", "--non-interactive", *args],
        env={**os.environ, "DISSECT3D_CONFIG_FILE": str(profile)},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=30, check=False,
    )
    assert result.returncode == 0, (args[:3], result.returncode)
    envelope = json.loads(result.stdout)
    assert envelope["ok"] is True
    return envelope["data"]


@contextmanager
def host(binary, root, *extra):
    process = subprocess.Popen([binary, "--data-root", root, *extra],
                               stdout=subprocess.DEVNULL)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=15)


def wait_ready(binary, profile, process):
    deadline = time.monotonic() + 20
    environment = {**os.environ, "DISSECT3D_CONFIG_FILE": str(profile)}
    while time.monotonic() < deadline and process.poll() is None:
        result = subprocess.run(
            [binary, "--json", "auth", "setup", "--execution-access"],
            env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
            check=False,
        )
        if result.returncode == 0:
            return
        assert result.returncode == 3, result.returncode
        time.sleep(0.05)
    raise RuntimeError(f"Controlled engine did not become ready (exit {process.poll()})")


def job_request(capture, *, hold=False):
    return encode_request({
        "api_version": "1.0", "support_ref": _MODEL, "runtime_ref": _RUNTIME,
        "variant": "fixture", "task": {"id": _TASK, "version": "1.0"},
        "inputs": {"mesh": [{"input_id": capture["input_id"]}]},
        "parameters": {"hold_before_candidate": True} if hold else {},
        "required_features": ["job_execution.we-0.1"], "evaluation_consent": False,
    })


def assert_status(code, call):
    try:
        call()
    except ApiError as error:
        assert error.status == code, (error.status, error.code)
    else:
        raise AssertionError(f"Expected HTTP status {code}")


def exercise(binary, engine, temp):
    root, profile, reader_profile = temp / "engine", temp / "creator.json", temp / "reader.json"
    mesh = temp / "tetra.obj"
    mesh.write_bytes(_MESH)
    for config in (profile, reader_profile):
        cli(binary, config, "config", "set", "connection.data_root", str(root))
    with host(engine, root, "--pre-receipt-hold-ms", "1500") as process:
        wait_ready(binary, profile, process)
        creator = Client(binary, profile)
        initial = creator.info()
        direct = creator.discover("models")
        assert isinstance(creator.discover("models", loaded=False)["items"], list)
        reported = cli(binary, profile, "models", "list")
        assert direct["catalog_revision"] == reported["catalog_revision"]
        direct_models = [(item["id"], item["support_ref"]) for item in direct["items"]]
        cli_models = [(item["id"], item["support_ref"]) for item in reported["items"]]
        assert direct_models == cli_models and any(ref == _MODEL for _, ref in direct_models)
        if sys.flags.isolated:
            example = Path(__file__).resolve().parents[2] / "examples" / "list_models.py"
            listing = subprocess.check_output(
                [sys.executable, "-I", "-B", example, binary, profile], timeout=30,
            )
            assert _MODEL.encode() in listing
        assert creator.discover("models", _MODEL, task_id=_TASK, task_version="1.0",
                                runtime_ref=_RUNTIME, variant="fixture")["item"]
        assert creator.discover("runtimes")["items"]
        assert creator.discover("tasks")["items"]

        # A file redirection receives only a safe error, even with a live credential.
        with (temp / "redirected.json").open("w+b") as output:
            result = subprocess.run(
                [binary, "--json", "auth", "connection", "--pipe"],
                env={**os.environ, "DISSECT3D_CONFIG_FILE": str(profile)},
                stdout=output, stderr=subprocess.DEVNULL, timeout=8, check=False,
            )
            assert result.returncode == 2
            output.seek(0)
            rejection = json.load(output)
            assert rejection["error"]["category"] == "usage_error" and not rejection.get("data")

        captured = creator.upload(mesh, "application/octet-stream")
        body, key = job_request(captured), str(uuid4())
        pending = temp / "submission"
        creator.save_submission(pending, key, body)
        impatient = Client(binary, profile, timeout=0.75)
        try:
            impatient.submit(key, body)
        except UncertainRequest:
            pass
        else:
            raise AssertionError("Held submission unexpectedly returned a receipt")
        replay = creator.submit(key, body)
        assert replay["replayed"], "The original submission did not survive the missing reply"
        job_id = replay["job_id"]
        resumed = Client(binary, profile).resume_submission(pending)
        assert resumed["replayed"] and resumed["job_id"] == job_id
        completed = creator.wait_job(job_id, timeout=30)
        assert completed["state"] == "succeeded", completed["state"]
        assert cli(binary, profile, "jobs", "show", job_id)["state"] == completed["state"]
        result_id, = completed["result_ids"]
        manifest, _ = creator.manifest(result_id)
        artifact_id = manifest["files"][0]["artifact_id"]
        direct_file = creator.download(result_id, artifact_id, temp / "direct.obj")
        assert direct_file.read_bytes() == _MESH
        assert direct_file == temp / "direct.obj"
        try:
            creator.download(result_id, artifact_id, direct_file)
        except FileExistsError:
            assert direct_file.read_bytes() == _MESH
        else:
            raise AssertionError("Verified download overwrote an existing file")
        cli(binary, profile, "results", "download", result_id, "--output", str(temp / "cli"))
        assert (temp / "cli" / "mesh.obj").read_bytes() == direct_file.read_bytes()

        cli(binary, reader_profile, "auth", "setup", "--execution-access")
        reader = Client(binary, reader_profile)
        assert_status(404, lambda: reader.job(job_id))
        assert_status(403, lambda: reader.recover(creator.client_id, key))
        assert_status(403, lambda: reader.resume_submission(pending))
        cli(binary, reader_profile, "auth", "authorize", "--owner-read", "--yes")
        reader.reconnect()
        assert reader.recover(creator.client_id, key)["job_id"] == job_id
        assert reader.resume_submission(pending)["job_id"] == job_id
        assert reader.job(job_id)["state"] == "succeeded"
        assert_status(404, lambda: reader.cancel(job_id))

        held = creator.submit(str(uuid4()), job_request(captured, hold=True))["job_id"]
        try:
            creator.wait_job(held, timeout=0.25)
        except TransportError:
            pass
        else:
            raise AssertionError("Held fixture unexpectedly reached a terminal state")
        assert creator.job(held)["state"] in ("queued", "running")
        creator.cancel(held)
        assert creator.wait_job(held, timeout=30)["state"] == "canceled"
        cli(binary, profile, "engine", "stop")
        assert process.wait(timeout=15) == 0
    with host(engine, root) as process:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and process.poll() is None:
            try:
                current = creator.reconnect()
                break
            except TransportError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Python client did not reconnect after restart")
        assert current["instance_id"] != initial["instance_id"]
        assert current["installation_id"] == initial["installation_id"]
        assert creator.job(job_id)["state"] == "succeeded"
        assert creator.download(result_id, artifact_id, temp / "restart.obj").read_bytes() == _MESH
        cli(binary, reader_profile, "auth", "revoke")
        try:
            reader.reconnect()
        except ClientError:
            pass
        else:
            raise AssertionError("Revoked client reconnected")
        cli(binary, profile, "engine", "stop")
        assert process.wait(timeout=15) == 0


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    engine = Path(os.environ["DISSECT3D_TEST_EXECUTION_ENGINE"]).resolve(strict=True)
    tool = Path(os.environ["DISSECT3D_TEST_EXECUTION_TOOL"]).resolve(strict=True)
    suffix = engine.suffix
    with tempfile.TemporaryDirectory(prefix="d3d-cli-") as directory:
        temp = Path(directory).resolve(strict=True)
        prepare = [tool, "prepare", "--data-root", temp / "engine", "--worker",
                   tool.with_name("execution_fixture_worker" + suffix)]
        if os.name != "nt":
            prepare.extend(["--guardian", tool.parent.parent / "dissect3d-worker-guardian"])
        subprocess.run(prepare, timeout=35, check=True)
        exercise(binary, engine, temp)
    print("Independent client controlled CPU workflow passed")


if __name__ == "__main__":
    main()
