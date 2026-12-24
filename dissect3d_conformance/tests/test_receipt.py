"""Qualification receipt shape and refusal checks."""

import copy
import json
from dataclasses import replace
from pathlib import Path
import unittest

from dissect3d_conformance import CHECK_IDS, KIT_VERSION, checks
from dissect3d_conformance.receipt import (
    ConnectedCheckReport,
    ReceiptError,
    build_conformance_receipt,
    encode_conformance_receipt,
)

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "crates/engine/tests/fixtures/evidence_attachment_v1.json"
)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.wire_bytes = FIXTURE.read_bytes()
        self.wire = json.loads(self.wire_bytes)
        self.package = self.wire.copy()
        self.host = self.package.pop("host_scope")
        self.observed_at = self.package.pop("observed_at")
        for field in ("receipt_version", "conformance_kit_version", "required_checks"):
            del self.package[field]
        self.report = ConnectedCheckReport(
            checks=tuple(checks.result(check, True, []) for check in CHECK_IDS),
            conformance_kit_version=KIT_VERSION,
            test_only=False,
            only_checks=None,
        )

    def test_complete_connected_checks_match_the_rust_intake_fixture(self):
        args = (self.report, self.package, self.host, self.observed_at)
        self.assertEqual(build_conformance_receipt(*args),
                         dict(self.wire, conformance_kit_version="1.4"))
        expected = self.wire_bytes.replace(b'"conformance_kit_version":"1.3"',
                                           b'"conformance_kit_version":"1.4"', 1)
        self.assertEqual(encode_conformance_receipt(*args), expected)

    def test_refuses_fixture_scope_and_detached_reports(self):
        detached = checks.build_report({}, self.report.checks)
        for report in (replace(self.report, test_only=True), detached):
            with self.subTest(report=type(report)), self.assertRaises(ReceiptError):
                build_conformance_receipt(report, self.package, self.host, self.observed_at)

    def test_refuses_selected_incomplete_failed_and_duplicate_checks(self):
        failed = checks.result(CHECK_IDS[-1], False, [])
        alternatives = (
            replace(self.report, only_checks=CHECK_IDS),
            replace(self.report, only_checks=(CHECK_IDS[0],)),
            replace(self.report, checks=self.report.checks[:-1]),
            replace(self.report, checks=(*self.report.checks[:-1], failed)),
            replace(self.report, checks=(*self.report.checks[:-1], self.report.checks[0])),
            replace(self.report, conformance_kit_version="1.2"),
            replace(self.report, conformance_kit_version="1.3"),
        )
        for report in alternatives:
            with self.subTest(report=report), self.assertRaises(ReceiptError):
                build_conformance_receipt(report, self.package, self.host, self.observed_at)

    def test_refuses_fields_outside_the_closed_receipt_and_malformed_identity(self):
        for key, value in (
            ("api_token", "must-not-be-serialized"),
            ("support_doc_sha256", "BAD"),
            ("asset_digests", ["a" * 64] * 2),
            ("adapter", ["not-an-object"]),
        ):
            package = dict(self.package, **{key: value})
            with self.subTest(key=key), self.assertRaises(ReceiptError):
                build_conformance_receipt(self.report, package, self.host, self.observed_at)
        for host, observed_at in (
            (dict(self.host, physical_uuid="private"), self.observed_at),
            (dict(self.host, pci_vendor_id="0x1"), self.observed_at),
            (self.host, "2026-02-30T00:00:00Z"),
        ):
            with self.subTest(host=host, observed_at=observed_at), self.assertRaises(ReceiptError):
                build_conformance_receipt(self.report, self.package, host, observed_at)

    def test_mps_receipt_requires_exact_host_class_fields(self):
        host = {
            "accelerator_kind": "apple_mps",
            "os": "macos",
            "os_build": "24G830",
            "arch": "aarch64",
            "soc_model": "Apple M1",
        }
        receipt = build_conformance_receipt(self.report, self.package, host, self.observed_at)
        self.assertEqual(receipt["host_scope"], host)
        host["driver_version"] = "552.0"
        with self.assertRaises(ReceiptError):
            build_conformance_receipt(self.report, self.package, host, self.observed_at)

    def test_receipt_owns_its_identity_payload(self):
        package = copy.deepcopy(self.package)
        receipt = build_conformance_receipt(self.report, package, self.host, self.observed_at)
        package["adapter"]["sha256"] = "f" * 64
        self.assertEqual(receipt["adapter"]["sha256"], self.wire["adapter"]["sha256"])
