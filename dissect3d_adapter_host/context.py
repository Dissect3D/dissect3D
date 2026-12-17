"""Attempt-scoped adapter services."""

import hashlib
import json
import os
from pathlib import Path
import re
import socket
from threading import Event, Lock

from .protocol import adopt

# The guard reports whether each offline setting was enabled at both observations.
_OFFLINE = {
    "hf_hub_offline": "HF_HUB_OFFLINE",
    "transformers_offline": "TRANSFORMERS_OFFLINE",
    "offline_mode": "DISSECT3D_OFFLINE_MODE",
    "network_denied": "DISSECT3D_NETWORK_DENIED",
}
_LOGGABLE = frozenset({
    "DISSECT3D_WORKER_SESSION", "PYTORCH_ENABLE_MPS_FALLBACK", "CUDA_VISIBLE_DEVICES",
    "PYTHONUTF8", "DISSECT3D_DISALLOW_UNDECLARED_FALLBACK", *_OFFLINE.values(),
})


class UndeclaredFallbackError(RuntimeError):
    pass


class NetworkDeniedError(RuntimeError):
    pass


class OfflineDependencyMissingError(RuntimeError):
    """A local asset, weight or import the adapter needs is not prepared."""


def diagnostic_environment(environment):
    return {key: value if key in _LOGGABLE else "[REDACTED]"
            for key, value in environment.items()}


def _offline_environment():
    return {field: os.environ.get(name) == "1" for field, name in _OFFLINE.items()}


class NetworkDenials:
    """Count outbound Python socket connections intercepted in this process."""

    def __init__(self):
        self.count = 0
        self._lock = Lock()
        self._initial = _offline_environment()
        self._reported = False

    def record(self):
        with self._lock:
            self.count += 1

    def is_set(self):
        return self.count > 0

    def report(self):
        """Write the one guard line to diagnostics before the final report."""
        if self._reported:
            return
        self._reported = True
        current = _offline_environment()
        line = json.dumps({**{field: initial and current[field]
                              for field, initial in self._initial.items()},
                           "intercepted": self.count})
        try:
            # Start on a fresh line: adapter output may not end with one.
            os.write(2, f"\ndissect3d-offline-guard {line}\n".encode("ascii"))
        except OSError:
            pass  # Closed diagnostics leave no observation, which fails closed.


def deny_network():
    observed = NetworkDenials()

    def denied(*args, **kwargs):
        observed.record()
        raise NetworkDeniedError("outbound connection denied")

    socket.socket.connect = denied
    socket.socket.connect_ex = denied
    socket.create_connection = denied
    return observed


class AttemptInputs:
    def __init__(self):
        self.inherited = "DISSECT3D_WORKER_CONTROL" in os.environ
        self.sources = {}
        listed = os.environ.get("DISSECT3D_WORKER_INPUTS", "")
        if self.inherited and listed:
            handles = listed.split(",")
            if (len(handles) > 18 or len(set(handles)) != len(handles)
                    or any(not re.fullmatch(r"[1-9][0-9]{0,19}", handle) for handle in handles)):
                raise ValueError("invalid inherited input list")
            if set(handles) & set(os.environ["DISSECT3D_WORKER_CONTROL"].split(":")):
                raise ValueError("input overlaps control pipe")
            try:
                for handle in handles:
                    self.sources[handle] = adopt(handle, "rb")
            except (OSError, ValueError, OverflowError):
                self.close()
                raise

    def close(self):
        while self.sources:
            _, source = self.sources.popitem()
            source.close()

    def read(self, handle, limit, *, read_ahead=True):
        if self.inherited:
            if handle not in self.sources:
                raise ValueError("input handle is not available")
            source = self.sources.pop(handle)
        else:
            source = Path(handle).open("rb")
        with source:
            if read_ahead:
                data = source.read(limit + 1)
            else:
                # Buffered read() can consume more bytes than it returns.
                chunks = []
                remaining = limit + 1
                while remaining:
                    chunk = source.read1(remaining)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                data = b"".join(chunks)
        if len(data) > limit:
            raise ValueError("input exceeds its bound")
        return data


class AdapterContext:
    def __init__(self, scratch_dir, declared_fallbacks, inputs):
        self.cancel_event = Event()
        self.scratch_dir = scratch_dir
        self.staging_dir = None
        self.device_grant = None
        # The host sets "cuda:0" once a loaded CUDA grant matches the bound device.
        self.logical_device = None
        self.disallow_undeclared_fallback = (
            os.environ.get("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK") == "1"
        )
        self._declared_fallbacks = frozenset(declared_fallbacks)
        self.denied_fallback = False
        self.fallbacks = []
        self._inputs = inputs
        self.roles = {}
        self._cache = {}
        self.progress = None

    def read_input(self, role, index=None):
        members = self.roles.get(role)
        if members is None:
            raise ValueError("unknown input role")
        if index is None:
            if len(members) != 1:
                raise ValueError("repeated input role requires an index")
            index = 0
        if type(index) is not int or not 0 <= index < len(members):
            raise ValueError("input member index is out of range")
        key = (role, index)
        if key not in self._cache:
            entry = members[index]
            data = self._inputs.read(entry["handle"], entry["byte_length"])
            if len(data) != entry["byte_length"]:
                raise ValueError("input length mismatch")
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError("input digest mismatch")
            self._cache[key] = data
        return self._cache[key]

    def is_canceled(self):
        return self.cancel_event.is_set()

    def report_progress(self, stage, fraction):
        if not isinstance(stage, str) or not re.fullmatch(r"[a-z0-9_.]{1,128}", stage):
            raise ValueError("invalid progress stage")
        if fraction is not None and (type(fraction) not in (int, float)
                                     or not 0 <= fraction <= 1):
            raise ValueError("invalid progress fraction")
        if self.progress is not None and not self.is_canceled():
            self.progress(stage, fraction)

    def record_fallback(self, op, reason):
        if self.disallow_undeclared_fallback and op not in self._declared_fallbacks:
            self.denied_fallback = True
            raise UndeclaredFallbackError("undeclared CPU fallback")
        if op not in self.fallbacks:
            self.fallbacks.append(op)
