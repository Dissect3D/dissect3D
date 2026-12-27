from contextlib import ExitStack
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dissect3d_client import ApiError, Client, TransportError, _Connection, encode_request
from dissect3d_client.tests.test_client import Response


_JOB_ID = "job_" + "a" * 32
_OPERATION_ID = "op_" + "b" * 32
_INSTALLATION = "ins_" + "c" * 32
_INSTANCE = "eng_" + "d" * 32
_RESTARTED_INSTANCE = "eng_" + "f" * 32
_CLIENT = "cli_" + "e" * 32
_JOB_PATH = f"/v1/jobs/{_JOB_ID}"
_OPERATION_PATH = f"/v1/operations/{_OPERATION_ID}"


class ObservationTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.clock = 0.0
        clock = stack.enter_context(patch("dissect3d_client.time"))
        clock.monotonic.side_effect = lambda: self.clock
        clock.sleep.side_effect = self.advance
        self.https = stack.enter_context(patch("dissect3d_client.http.client.HTTPSConnection"))
        self.http = self.https.return_value
        self.http.getresponse.side_effect = self.response
        anchor = b"fixture-certificate"
        self.pin = hashlib.sha256(anchor).digest()
        self.packet = encode_request({
            "connection_version": "1.0", "base_url": "https://127.0.0.1:34567",
            "installation_id": _INSTALLATION, "instance_id": _RESTARTED_INSTANCE,
            "client_id": _CLIENT, "trust_anchor_der": list(anchor),
            "trust_anchor_sha256": list(self.pin), "secret_hex": "a" * 64,
        })
        self.rediscover = stack.enter_context(patch(
            "dissect3d_client.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=self.packet),
        ))
        stack.enter_context(patch("dissect3d_client.ssl.SSLContext"))
        self.client = object.__new__(Client)
        self.client._command = [str(Path.cwd() / "dissect3d")]
        self.client._env = {}
        self.client._timeout = 5.0
        self.client._connection = _Connection(
            _INSTALLATION, _INSTANCE, _CLIENT, self.pin, 34566, None, "fixture-secret",
        )
        self.requests = []
        self.terminal_at = 61.0
        self.restart = False
        self.restart_grants = ["jobs.show"]
        self.restart_info_busy = False

    def advance(self, seconds):
        self.clock += seconds

    def response(self):
        method, path = self.http.request.call_args.args
        self.assertEqual(method, "GET")
        self.requests.append(path)
        document = {"api_version": "1.0"}
        restarted = self.https.call_args.args[1] == 34567
        if path == "/v1/info":
            if restarted and self.restart_info_busy:
                self.restart_info_busy = False
                document["error"] = {"code": "engine_recovering", "retryable": True,
                                     "correlation_id": "corr_" + "a" * 32}
                return self.json_response(document, status=503)
            document.update(
                installation_id=_INSTALLATION,
                instance_id=_RESTARTED_INSTANCE if restarted else _INSTANCE,
                required_features=[],
                granted_operations=self.restart_grants if restarted else ["jobs.show"],
                job_execution={"contract_version": "we-0.1", "operations": ["jobs.show"],
                               "required_features": ["job_execution.we-0.1"],
                               "dispatch_enabled": True},
                submission={"version": "1.0", "dispatch_enabled": True},
            )
        elif path == "/v1/auth/status":
            document.update(installation_id=_INSTALLATION, instance_id=_RESTARTED_INSTANCE,
                            client_id=_CLIENT, active=True)
        elif path == _JOB_PATH:
            if self.restart and not restarted:
                raise ConnectionResetError
            document.update(job_id=_JOB_ID, job_contract="we-0.1",
                            state="succeeded" if self.clock >= self.terminal_at else "running")
        elif path == _OPERATION_PATH:
            document.update(operation_id=_OPERATION_ID,
                            state="succeeded" if self.clock >= self.terminal_at else "running")
        else:
            self.fail(f"Unexpected observation request {path}")
        return self.json_response(document)

    @staticmethod
    def json_response(document, *, status=200):
        body = encode_request(document)
        response = Response(body, {"Content-Length": str(len(body)), "Content-Type": "application/json"})
        response.status = status
        return response

    def test_job_wait_observes_past_one_minute_with_one_capability_check(self):
        states = []
        snapshot = self.client.wait_job(_JOB_ID, observe=lambda value: states.append(value["state"]))

        self.assertEqual(snapshot["state"], "succeeded")
        self.assertEqual((states[0], states[-1]), ("running", "succeeded"))
        self.assertGreater(self.clock, 60.0)
        self.assertEqual(self.requests.count("/v1/info"), 1)
        self.assertTrue(all(0 < call.kwargs["timeout"] <= 5.0 for call in self.https.call_args_list))

    def test_operation_wait_observes_past_one_minute(self):
        snapshot = self.client.wait_operation(_OPERATION_ID)

        self.assertEqual(snapshot["state"], "succeeded")
        self.assertGreater(self.clock, 60.0)
        self.assertEqual(set(self.requests), {_OPERATION_PATH})

    def test_explicit_deadline_bounds_job_polls(self):
        with self.assertRaisesRegex(TransportError, "deadline elapsed"):
            self.client.wait_job(_JOB_ID, timeout=0.3)

        self.assertAlmostEqual(self.clock, 0.3)
        self.assertEqual(self.requests, ["/v1/info", _JOB_PATH, _JOB_PATH])
        timeouts = [call.kwargs["timeout"] for call in self.https.call_args_list]
        self.assertTrue(all(0 < timeout <= 0.3 for timeout in timeouts))
        self.assertAlmostEqual(timeouts[-1], 0.05)
        self.rediscover.assert_not_called()

    def test_interruption_stops_observation(self):
        def interrupt(_):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.client.wait_job(_JOB_ID, observe=interrupt)

        self.assertEqual(self.requests, ["/v1/info", _JOB_PATH])
        self.rediscover.assert_not_called()

    def test_verified_reconnect_refreshes_capability_once(self):
        self.restart = True
        self.terminal_at = 0.5

        self.assertEqual(self.client.wait_job(_JOB_ID)["state"], "succeeded")

        self.rediscover.assert_called_once()
        self.assertEqual(self.requests, ["/v1/info", _JOB_PATH, "/v1/info", "/v1/auth/status",
                                         _JOB_PATH, _JOB_PATH])

    def test_reconnect_recovers_after_temporary_engine_recovery_error(self):
        self.restart = True
        self.restart_info_busy = True
        self.terminal_at = 0.5

        self.assertEqual(self.client.wait_job(_JOB_ID)["state"], "succeeded")

        self.assertEqual(self.rediscover.call_count, 2)

    def test_reconnect_refuses_missing_grant_before_resuming_job_reads(self):
        self.restart = True
        self.restart_grants = []

        with self.assertRaises(ApiError) as caught:
            self.client.wait_job(_JOB_ID)

        self.assertEqual(caught.exception.code, "forbidden")
        self.rediscover.assert_called_once()
        self.assertEqual(self.requests, ["/v1/info", _JOB_PATH, "/v1/info", "/v1/auth/status"])
