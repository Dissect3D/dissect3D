"""Closed version 1.0 receipt encoding for connected qualification observations."""

from calendar import monthrange
from dataclasses import dataclass
import json
import re

from . import CHECK_IDS, KIT_VERSION

RECEIPT_VERSION = "1.0"
_PACKAGE_FIELDS = {
    "support_ref", "support_doc_sha256", "runtime_ref", "runtime_doc_sha256",
    "variant", "task_id", "task_version", "adapter", "asset_digests",
    "runtime_component_digests",
}
_ADAPTER_FIELDS = {"id", "revision", "sha256", "interface_version"}
_HOST_FIELDS = {"accelerator_kind", "os", "os_build", "arch"}
_PCI_FIELDS = {"pci_vendor_id": 4, "pci_device_id": 4, "pci_subsystem_id": 8}
_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_TASK_VERSION = re.compile(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})")
_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?Z"
)


class ReceiptError(ValueError):
    """The observations cannot be encoded as a production receipt."""


@dataclass(frozen=True)
class ConnectedCheckReport:
    """Check observations supplied by the installed-engine qualification caller."""

    checks: tuple
    conformance_kit_version: str
    test_only: bool
    only_checks: tuple | None


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _name(value):
    return _matches(_NAME, value) and value not in {".", ".."}


def _ref(value):
    return isinstance(value, str) and len(value.split("@")) == 2 and all(
        _name(part) for part in value.split("@")
    )


def _text(value, limit):
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:
        return False


def _host_text(value):
    return (
        _text(value, 128)
        and value.strip() == value
        and all(not (ord(char) < 32 or 127 <= ord(char) <= 159) for char in value)
    )


def _digest_list(values):
    return (
        isinstance(values, list)
        and len(values) <= 1024
        and all(_matches(_DIGEST, value) for value in values)
        and len(values) == len(set(values))
    )


def _validate_package(package):
    if not isinstance(package, dict) or package.keys() != _PACKAGE_FIELDS:
        raise ReceiptError("invalid receipt package fields")
    adapter = package["adapter"]
    task_id = package["task_id"]
    task_version = package["task_version"]
    if not (
        _ref(package["support_ref"]) and _ref(package["runtime_ref"])
        and _matches(_DIGEST, package["support_doc_sha256"])
        and _matches(_DIGEST, package["runtime_doc_sha256"])
        and _name(package["variant"]) and _name(task_id)
        and not task_id.startswith(("mdl_", "rtp_", "tsk_"))
        and _matches(_TASK_VERSION, task_version)
        and all(int(part) <= 65535 for part in task_version.split("."))
        and isinstance(adapter, dict) and adapter.keys() == _ADAPTER_FIELDS
        and _name(adapter["id"]) and _name(adapter["interface_version"])
        and _text(adapter["revision"], 128) and _matches(_DIGEST, adapter["sha256"])
        and _digest_list(package["asset_digests"])
        and _digest_list(package["runtime_component_digests"])
    ):
        raise ReceiptError("invalid receipt package identity")


def _validate_host(host):
    if not isinstance(host, dict) or not _host_text(host.get("os_build")):
        raise ReceiptError("invalid receipt host scope")
    kind = host.get("accelerator_kind")
    os_arch = (host.get("os"), host.get("arch"))
    if kind == "nvidia_cuda":
        if (
            host.keys() == _HOST_FIELDS | _PCI_FIELDS.keys() | {"driver_version"}
            and os_arch == ("windows", "x86_64")
            and _host_text(host["driver_version"])
            and _matches(re.compile(r"[0-9]+(?:\.[0-9]+)*"), host["driver_version"])
            and all(_matches(re.compile(rf"0x[0-9a-fA-F]{{{width}}}"), host[key])
                    for key, width in _PCI_FIELDS.items())
        ):
            return
    if kind == "apple_mps":
        if (
            host.keys() == _HOST_FIELDS | {"soc_model"}
            and os_arch == ("macos", "aarch64")
            and _host_text(host["soc_model"])
        ):
            return
    raise ReceiptError("invalid receipt host scope")


def _validate_observed_at(observed_at):
    if not _text(observed_at, 4096) or (match := _TIMESTAMP.fullmatch(observed_at)) is None:
        raise ReceiptError("invalid receipt observation time")
    year, month, day, hour, minute, second = map(int, match.groups())
    if not (
        1 <= month <= 12 and 1 <= day <= monthrange(year, month)[1]
        and hour <= 23 and minute <= 59 and second <= 60
    ):
        raise ReceiptError("invalid receipt observation time")


def build_conformance_receipt(report, package_digests, host_scope, observed_at):
    """Encode a passing, full connected check run as a closed receipt object."""
    if not isinstance(report, ConnectedCheckReport) or report.test_only is not False:
        raise ReceiptError("receipt requires connected production observations")
    if report.only_checks is not None or report.conformance_kit_version != KIT_VERSION:
        raise ReceiptError("receipt requires the full active conformance kit")
    if not isinstance(report.checks, tuple) or len(report.checks) != len(CHECK_IDS):
        raise ReceiptError("receipt requires every check to pass exactly once")

    verdicts = {}
    for check in report.checks:
        if not isinstance(check, dict):
            raise ReceiptError("invalid receipt check")
        check_id = check.get("id")
        if (
            not isinstance(check_id, str) or check_id not in CHECK_IDS or check_id in verdicts
            or check.get("passed") is not True or check.get("status") != "passed"
        ):
            raise ReceiptError("receipt requires every check to pass exactly once")
        verdicts[check_id] = "pass"

    _validate_package(package_digests)
    _validate_host(host_scope)
    _validate_observed_at(observed_at)
    return {
        **package_digests,
        "adapter": dict(package_digests["adapter"]),
        "asset_digests": list(package_digests["asset_digests"]),
        "runtime_component_digests": list(package_digests["runtime_component_digests"]),
        "receipt_version": RECEIPT_VERSION,
        "host_scope": dict(host_scope),
        "conformance_kit_version": KIT_VERSION,
        "required_checks": verdicts,
        "observed_at": observed_at,
    }


def encode_conformance_receipt(report, package_digests, host_scope, observed_at):
    """Return deterministic UTF-8 JSON bytes for a content-addressed attachment."""
    receipt = build_conformance_receipt(report, package_digests, host_scope, observed_at)
    return (
        json.dumps(receipt, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
