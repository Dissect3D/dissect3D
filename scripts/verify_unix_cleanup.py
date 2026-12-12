"""Find surviving processes for one verifier suite without signaling by name."""

import argparse
import ctypes
import json
import os
import posixpath
import re
import select
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath


def linux_identity(proc):
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return None if fields[0] in {"Z", "X"} else fields[19]


def scoped_path(value, scope):
    if not value.startswith(b"/"):
        return False
    path = posixpath.normpath(value)
    return path == scope or path.startswith(scope + b"/")


def scoped_argv(argv, scope):
    for argument in argv:
        if re.match(rb"^--?[a-zA-Z0-9_-]+=", argument):
            argument = argument.split(b"=", 1)[1]
        if scoped_path(argument, scope):
            return True
    return False


def scoped_env(environ, scope):
    for entry in environ:
        name, _, value = entry.partition(b"=")
        if name == b"TMPDIR" or name.startswith((b"D3D_", b"DISSECT3D_")):
            if scoped_path(value, scope):
                return True
    return False


def worker_fixture_args(argv):
    return any(argv[index:index + 3] == [b"--exact", b"worker_child", b"--nocapture"] for index in range(len(argv)))


def worker_fixture_image(image, debug_dir):
    return image == debug_dir / "dissect3d-worker-guardian" or (
        image.parent == debug_dir / "deps" and re.fullmatch(r"worker_containment-[0-9a-f]+", image.name)
    )


def linux_processes(baseline, scope, debug_dir):
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal() or int(proc.name) == os.getpid():
            continue
        pid = int(proc.name)
        try:
            if proc.stat().st_uid != os.getuid():
                continue
            start = linux_identity(proc)
            if start is None:
                continue
            identity = (pid, start)
            if baseline is None:
                yield identity, ""
                continue
            if identity in baseline:
                continue
            argv = (proc / "cmdline").read_bytes().split(b"\0")
            if scoped_argv(argv, scope):
                yield identity, "owned"
                continue
            env = (proc / "environ").read_bytes().split(b"\0")
            if scoped_env(env, scope):
                yield identity, "owned"
                continue
            if worker_fixture_args(argv):
                image = Path(os.readlink(proc / "exe").removesuffix(" (deleted)"))
                if worker_fixture_image(image, debug_dir):
                    yield identity, "inconclusive"
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            # A new, same-user process could not be checked for our marker.
            if baseline is None:
                raise
            yield (pid, "?"), "inconclusive"


def parse_darwin_arguments(data):
    # KERN_PROCARGS2 gives argc, the executable path, NUL padding, argv and
    # the NUL-separated initial environment.
    (argc,) = struct.unpack_from("@i", data)
    image, delimiter, tail = data[struct.calcsize("@i"):].partition(b"\0")
    fields = tail.lstrip(b"\0").split(b"\0")
    if not delimiter or argc < 1 or argc >= len(fields):
        raise ValueError("incomplete process arguments")
    env = fields[argc:]
    if b"" not in env:
        raise ValueError("unterminated process environment")
    return PurePosixPath(os.fsdecode(image)), fields[:argc], env[:env.index(b"")]


def darwin_arguments(pid):
    # Same query used by Apple's ps. Keep NUL boundaries, which ps flattens.
    ctl_kern, kern_procargs2 = 1, 49
    mib = (ctypes.c_int * 3)(ctl_kern, kern_procargs2, pid)
    limit = ctypes.c_size_t(os.sysconf("SC_ARG_MAX"))
    buffer = ctypes.create_string_buffer(limit.value)
    sysctl = ctypes.CDLL(None, use_errno=True).sysctl
    sysctl.argtypes = (
        ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t,
    )
    if sysctl(mib, len(mib), buffer, ctypes.byref(limit), None, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return parse_darwin_arguments(buffer.raw[:limit.value])


def darwin_processes(baseline, scope, debug_dir):
    # BSD ps -E appends the initial environment to an unlimited command column.
    ps = subprocess.Popen(
        ["/bin/ps", "-Eww", "-U", str(os.getuid()), "-o", "pid=,stat=,lstart=,command="],
        stdout=subprocess.PIPE,
        env=dict(os.environ, LC_ALL="C"),
    )
    output, _ = ps.communicate()
    if ps.returncode:
        raise RuntimeError(f"ps exited {ps.returncode}")
    for line in output.splitlines():
        fields = line.split(None, 7)
        # An argv/environment value can contain a literal newline.
        if len(fields) < 7 or not fields[0].isdigit():
            continue
        pid = int(fields[0])
        if pid in {os.getpid(), ps.pid} or fields[1].startswith(b"Z"):
            continue
        identity = (pid, b" ".join(fields[2:7]).decode("ascii"))
        if baseline is None:
            yield identity, ""
        elif identity not in baseline:
            command = fields[7] if len(fields) == 8 else b""
            # Apple ps falls back to a parenthesized process name when it
            # cannot read argv or the initial environment.
            if not command or command.startswith(b"[") or (command.startswith(b"(") and command.endswith(b")")):
                yield identity, "inconclusive"
            elif scope in command or (
                os.fsencode(debug_dir) in command and b"--exact worker_child --nocapture" in command
            ):
                try:
                    image, argv, env = darwin_arguments(pid)
                except (OSError, ValueError, struct.error):
                    yield identity, "inconclusive"
                    continue
                if scoped_argv(argv, scope) or scoped_env(env, scope):
                    yield identity, "owned"
                elif worker_fixture_args(argv) and worker_fixture_image(image, debug_dir):
                    yield identity, "inconclusive"
                elif scope in command and not any(scope in field for field in (*argv, *env)):
                    # ps saw the marker but the structured view did not
                    # expose the field. Ownership is still unconfirmed.
                    yield identity, "inconclusive"


def stop_linux(pid, start):
    # pidfd binds signaling and waiting to one process instance, even on PID reuse.
    fd = os.pidfd_open(pid)
    try:
        if linux_identity(Path("/proc") / str(pid)) != start:
            return
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        if not select.select([fd], [], [], 0.5)[0]:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            if not select.select([fd], [], [], 2)[0]:
                raise RuntimeError("process did not exit after SIGKILL")
    finally:
        os.close(fd)


def stop_darwin(identity, owned_processes):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        # BSD provides no pidfd. Check the start time and unique scope again
        # immediately before each signal.
        if identity not in owned_processes():
            return
        os.kill(identity[0], sig)
        deadline = time.monotonic() + (0.5 if sig == signal.SIGTERM else 2)
        while time.monotonic() < deadline:
            if identity not in owned_processes():
                return
            time.sleep(0.05)
    raise RuntimeError("process did not exit after SIGKILL")


def run(action, directory, target, snapshot):
    scanner = linux_processes if sys.platform == "linux" else darwin_processes
    debug_dir = target.resolve() / "debug"
    scope = posixpath.normpath(os.fsencode(directory))
    if action == "snapshot":
        snapshot.write_text(json.dumps([identity for identity, _ in scanner(None, scope, debug_dir)]))
        return 0

    baseline = {tuple(identity) for identity in json.loads(snapshot.read_text())}

    def scan():
        return dict(scanner(baseline, scope, debug_dir))

    observed = False
    attempted = set()
    reported_inconclusive = set()
    # A child can become visible during a stop. Keep cleanup bounded even if
    # new processes continue to appear.
    for sweep_pass in range(3):
        processes = scan()
        observed |= bool(processes)
        attempted_this_pass = False
        for identity, status in processes.items():
            pid, start = identity
            if status == "inconclusive":
                if identity not in reported_inconclusive:
                    print(f"inconclusive PID {pid}; process was not signaled")
                    reported_inconclusive.add(identity)
                continue
            if identity in attempted:
                continue
            attempted.add(identity)
            attempted_this_pass = True
            try:
                if sys.platform == "linux":
                    stop_linux(pid, start)
                else:
                    stop_darwin(identity, lambda: {key for key, value in scan().items() if value == "owned"})
                print(f"stopped PID {pid}")
            except (FileNotFoundError, ProcessLookupError):
                print(f"PID {pid} exited before stop")
            except (AttributeError, OSError, RuntimeError) as exc:
                print(f"could not stop PID {pid}: {exc}")
        if sweep_pass > 0 and not attempted_this_pass:
            remaining = processes
            break
    else:
        remaining = scan()
    if not observed and not remaining:
        print("no leaked processes")
        return 0
    print(f"{len(remaining)} scoped or inconclusive processes remain after stop")
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("snapshot", "sweep"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    try:
        sys.exit(run(args.action, args.directory, args.target, args.snapshot))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"process verification inconclusive: {error}", file=sys.stderr)
        sys.exit(1)
