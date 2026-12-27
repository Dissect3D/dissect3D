"""An application can restart without changing the identity of a submission."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dissect3d_client import Client, ClientError, Incompatible, _Connection


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "pending"
        self.body = b'{ "api_version": "1.0" }\n'
        self.original = self.client()
        self.original.save_submission(self.path, "job-1", self.body)

    @staticmethod
    def client(identity="a", installation="b", pin=b"x"):
        client = object.__new__(Client)
        client._connection = _Connection("ins_" + installation * 32, "eng_" + "c" * 32,
                                         "cli_" + identity * 32, pin * 32, 443, None, "SECRET")
        return client

    def test_restart_preserves_exact_bytes_and_never_overwrites(self):
        with self.assertRaises(FileExistsError):
            self.original.save_submission(self.path, "different", b"{}")
        self.assertNotIn(b"SECRET", self.path.read_bytes())
        with patch.object(Client, "submit") as submit:
            self.client().resume_submission(self.path)
        submit.assert_called_once_with("job-1", self.body)

    def test_replacement_only_looks_up_original_receipt(self):
        with patch.object(Client, "submit") as submit, patch.object(Client, "recover") as recover:
            self.client(identity="d").resume_submission(self.path)
        submit.assert_not_called()
        recover.assert_called_once_with(self.original.client_id, "job-1")

    def test_changed_installation_or_ca_never_sends_a_request(self):
        with patch.object(Client, "_request") as request:
            for client in (self.client(installation="e"), self.client(pin=b"y")):
                with self.assertRaises(Incompatible):
                    client.resume_submission(self.path)
            request.assert_not_called()

    def test_partial_or_corrupt_record_never_submits(self):
        raw = self.path.read_bytes()
        with patch.object(Client, "submit") as submit:
            for damaged in (raw[:10], raw.replace(b"job-1", b"job-2")):
                self.path.write_bytes(damaged)
                with self.assertRaises(ClientError):
                    self.original.resume_submission(self.path)
            submit.assert_not_called()
