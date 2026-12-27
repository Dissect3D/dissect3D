from contextlib import contextmanager
from email.message import Message
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from dissect3d_client import Client, ClientError, Incompatible, TransportError, UncertainRequest
from dissect3d_client import _Connection, _manifest_files, _record, encode_request

_RESULT = "res_" + "a" * 32
_ARTIFACT = "art_" + "b" * 32
_INSTALLATION = "ins_" + "c" * 32
_INSTANCE = "eng_" + "d" * 32
_CLIENT = "cli_" + "e" * 32


class Response(io.BytesIO):
    status = 200

    def __init__(self, data, headers):
        super().__init__(data)
        self.headers = Message()
        for name, value in headers.items():
            self.headers[name] = value


class ClientTests(unittest.TestCase):
    def test_foreign_endpoint_refused_before_https(self):
        anchor = b"fixture-certificate"
        credential = "f" * 64
        packet = encode_request({
            "connection_version": "1.0", "base_url": "https://127.0.0.1.attacker.test:443",
            "installation_id": _INSTALLATION, "instance_id": _INSTANCE, "client_id": _CLIENT,
            "trust_anchor_der": list(anchor),
            "trust_anchor_sha256": list(hashlib.sha256(anchor).digest()),
            "secret_hex": credential,
        })
        with patch("dissect3d_client.subprocess.run", return_value=SimpleNamespace(
            returncode=0, stdout=packet,
        )), patch("dissect3d_client.http.client.HTTPSConnection") as connect:
            with self.assertRaises(Incompatible) as caught:
                Client(Path.cwd() / "dissect3d", Path.cwd() / "profile")
            connect.assert_not_called()
            self.assertNotIn(credential, str(caught.exception))

    def test_changed_pin_refused_before_using_new_endpoint(self):
        anchor = b"replacement-certificate"
        packet = encode_request({
            "connection_version": "1.0", "base_url": "https://127.0.0.1:34567",
            "installation_id": _INSTALLATION, "instance_id": _INSTANCE, "client_id": _CLIENT,
            "trust_anchor_der": list(anchor),
            "trust_anchor_sha256": list(hashlib.sha256(anchor).digest()), "secret_hex": "f" * 64,
        })
        client = object.__new__(Client)
        client._command, client._env, client._timeout = [], {}, 5
        old = _Connection(_INSTALLATION, _INSTANCE, _CLIENT, b"original", 34566, None, "private")
        client._connection = old
        with patch("dissect3d_client.subprocess.run", return_value=SimpleNamespace(
            returncode=0, stdout=packet,
        )), patch("dissect3d_client.ssl.SSLContext"), patch.object(client, "info") as info:
            with self.assertRaises(Incompatible):
                client.reconnect()
            info.assert_not_called()
            self.assertIs(client._connection, old)
            self.assertNotIn("private", repr(old))

    def test_malformed_json_is_rejected_without_document_in_error(self):
        with self.assertRaises(ClientError) as caught:
            _record(b'{"key":"private","key":"duplicate"}')
        self.assertNotIn("private", str(caught.exception))

    def test_ambiguous_mutation_is_not_retried(self):
        client = object.__new__(Client)
        with patch.object(client, "_require"), patch.object(
            client, "_request", side_effect=TransportError("network")
        ) as request:
            with self.assertRaises(UncertainRequest):
                client.submit("retained:key", b"{}")
        request.assert_called_once()

    def test_preparation_receipt_accepts_resolved_target_on_accept_and_replay(self):
        client = object.__new__(Client)
        operation_id = "op_" + "a" * 32
        body = encode_request({"api_version": "1.0", "kind": "models.prepare",
                               "target": {"kind": "model", "selector": "alias"}})
        for status in (201, 200):
            @contextmanager
            def request(*_args, **_kwargs):
                encoded = encode_request({"api_version": "1.0", "operation_id": operation_id,
                                          "accepted": True, "replayed": status == 200,
                                          "target": {"kind": "model", "selector": "model@revision",
                                                     "runtime_selector": "runtime@revision",
                                                     "variant": "fixture"}})
                response = Response(encoded, {"Content-Type": "application/json",
                                              "Content-Length": str(len(encoded))})
                response.status = status
                yield response

            with self.subTest(status=status), patch.object(client, "_require"), patch.object(
                client, "_request", request
            ):
                self.assertEqual(client.prepare("retained", body)["operation_id"], operation_id)

    def test_corrupt_download_preserves_destination_and_removes_private_staging(self):
        client = object.__new__(Client)
        expected = hashlib.sha256(b"expected").hexdigest()
        manifest = {"files": [{"artifact_id": _ARTIFACT, "sha256": expected,
                               "byte_length": 8, "media_type": "model/obj"}]}

        @contextmanager
        def request(*_args, **_kwargs):
            yield Response(b"tampered", {"X-Content-SHA256": expected,
                                        "Content-Type": "model/obj", "Content-Length": "8"})

        with tempfile.TemporaryDirectory() as directory, patch.object(client, "_require"), patch.object(
            client, "manifest", return_value=(manifest, b"")
        ), patch.object(client, "_request", request):
            destination = Path(directory) / "artifact.obj"
            with self.assertRaisesRegex(ClientError, "integrity"):
                client.download(_RESULT, _ARTIFACT, destination)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_download_file_table_refuses_wrong_profile_and_duplicate_artifact(self):
        file = {"artifact_id": _ARTIFACT, "filename": "mesh.glb", "format": "glb",
                "media_type": "model/gltf-binary", "role": "mesh", "mandatory": True,
                "availability": "available", "fidelity": "byte_preserving_copy",
                "sha256": "a" * 64, "byte_length": 128}
        whole_mesh = "result_publication.whole-mesh-1.0"
        _manifest_files([file], whole_mesh)
        for change in ({"format": "obj", "media_type": "model/obj"},
                       {"byte_length": 1_048_577}, {"sha256": "unknown"}):
            with self.subTest(change=change), self.assertRaises(Incompatible):
                _manifest_files([{**file, **change}], whole_mesh)
        with self.assertRaises(Incompatible):
            _manifest_files([file, {**file, "filename": "other.glb"}],
                            "result_publication.part-set-1.0")

    def test_preparation_secret_goes_only_in_explicit_header(self):
        client = object.__new__(Client)
        body = encode_request({"api_version": "1.0", "kind": "models.prepare",
                               "target": {"kind": "model", "selector": "alias"}})
        secret = "controlled-secret"
        with patch.object(client, "_require"), patch.object(client, "_mutation") as mutate:
            client.prepare("retained", body, acquisition=("fixture", secret))
        args = mutate.call_args.args
        self.assertNotIn(secret.encode(), args[1])
        self.assertEqual(_record(args[2]["Dissect3D-Acquisition-Auth"].encode()),
                         {"provider_id": "fixture", "secret": secret})


if __name__ == "__main__":
    unittest.main()
