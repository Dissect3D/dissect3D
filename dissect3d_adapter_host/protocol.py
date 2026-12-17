"""Binary d3d-worker/1 transport."""

import json
import math
import os
import re
import sys
from threading import Lock
from uuid import uuid4

VERSION = "d3d-worker/1"
FRAME_BYTES = 65536
RESOLUTION_BYTES = 1_048_576
BUFFERED_FRAMES = 32


def is_id(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + "[0-9a-f]{32}", value)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("invalid JSON constant")

def _finite_float(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_invalid_constant, parse_float=_finite_float)


def read_frame(stream):
    data = stream.readline(FRAME_BYTES)
    if not data:
        return None
    if not data.endswith(b"\n"):
        raise ValueError("incomplete or oversized frame")
    value = decode(data)
    if not isinstance(value, dict):
        raise ValueError("invalid frame")
    return value


def adopt(value, mode):
    if not re.fullmatch("[0-9]+", value) or int(value) <= 2:
        raise ValueError("invalid inherited handle")
    fd = int(value)
    if os.name == "nt":
        import msvcrt

        flags = os.O_RDONLY if mode == "rb" else os.O_WRONLY
        fd = msvcrt.open_osfhandle(fd, flags | os.O_BINARY)
    os.set_inheritable(fd, False)
    return os.fdopen(fd, mode)


def open_control():
    inherited = os.environ.get("DISSECT3D_WORKER_CONTROL")
    if inherited is None:
        commands = os.fdopen(os.dup(0), "rb")
        reports = os.fdopen(os.dup(1), "wb")
    else:
        read_handle, write_handle = inherited.split(":")
        commands = adopt(read_handle, "rb")
        reports = adopt(write_handle, "wb")
    if os.name == "nt":
        import msvcrt

        for stream in (commands, reports):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    if inherited is None:
        # Only the stdio transport needs fd 1 redirected after opening reports.
        # The native launcher already owns both diagnostics streams when control is private.
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(2, 1)
    return commands, reports


class Reporter:
    def __init__(self, stream, session):
        self.stream = stream
        self.session = session
        self.lock = Lock()

    def send(self, kind, payload, *, reply=None, assignment=None):
        frame = dict(protocol_version=VERSION, session_id=self.session,
                     message_id="msg_" + uuid4().hex, kind=kind, payload=payload)
        if reply is not None:
            frame["in_reply_to"] = reply
        if assignment is not None:
            frame["job_id"], frame["attempt_id"] = assignment
        data = json.dumps(frame, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8") + b"\n"
        if len(data) > FRAME_BYTES:
            raise ValueError("oversized report")
        with self.lock:
            self.stream.write(data)
            self.stream.flush()
