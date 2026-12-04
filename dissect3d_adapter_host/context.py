"""Attempt-scoped adapter services."""

import os
from pathlib import Path
import re
import socket
from threading import Event

from .protocol import adopt

_LOGGABLE = frozenset({
    "DISSECT3D_WORKER_SESSION", "PYTORCH_ENABLE_MPS_FALLBACK", "CUDA_VISIBLE_DEVICES",
    "PYTHONUTF8", "DISSECT3D_OFFLINE_MODE", "DISSECT3D_DISALLOW_UNDECLARED_FALLBACK",
})


class UndeclaredFallbackError(RuntimeError):
    pass


class NetworkDeniedError(RuntimeError):
    pass


def diagnostic_environment(environment):
    return {key: value if key in _LOGGABLE else "[REDACTED]"
            for key, value in environment.items()}


def deny_network():
    observed = Event()

    def denied(*args, **kwargs):
        observed.set()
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
            if len(handles) > 18 or len(set(handles)) != len(handles):
                raise ValueError("invalid inherited input list")
            if set(handles) & set(os.environ["DISSECT3D_WORKER_CONTROL"].split(":")):
                raise ValueError("input overlaps control pipe")
            for handle in handles:
                self.sources[handle] = adopt(handle, "rb")

    def read(self, handle, limit):
        if self.inherited:
            if handle not in self.sources:
                raise ValueError("input handle is not available")
            source = self.sources.pop(handle)
        else:
            source = Path(handle).open("rb")
        with source:
            data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input exceeds its bound")
        return data


class AdapterContext:
    def __init__(self, scratch_dir, declared_fallbacks, inputs):
        self.cancel_event = Event()
        self.scratch_dir = scratch_dir
        self.staging_dir = None
        self.device_grant = None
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

    def read_input(self, role):
        if role not in self._cache:
            entry = self.roles[role]
            data = self._inputs.read(entry["handle"], entry["byte_length"])
            if len(data) != entry["byte_length"]:
                raise ValueError("input length mismatch")
            self._cache[role] = data
        return self._cache[role]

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
