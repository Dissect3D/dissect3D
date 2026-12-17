import base64
import importlib.util
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path, PurePosixPath
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "verify_unix_cleanup.py"
WINDOWS_SCRIPT = SCRIPT.with_name("verify-windows.ps1")


class DarwinProcessScan(unittest.TestCase):
    def test_darwin_uses_structured_path_boundaries_and_reports_unavailable_details(self):
        spec = importlib.util.spec_from_file_location("verify_unix_cleanup", SCRIPT)
        cleanup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cleanup)
        output = (
            b"61001 S Mon Dec  7 12:34:56 2026 (fixture-worker)\n"
            b"61002 S Mon Dec  7 12:34:56 2026 (preexisting-worker)\n"
            b"61003 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 TMPDIR=/private/tmp/d3d.scope\n"
            b"61005 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 TMPDIR=/private/tmp/d3d.scope unrelated\n"
            b"61006 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 TMPDIR=/private/tmp/d3d.scope\n"
            b"61007 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 TMPDIR=/private/tmp/d3d.scope\n"
            b"61008 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 /private/tmp/d3d.scope unrelated\n"
            b"61009 S Mon Dec  7 12:34:56 2026 /bin/sleep 30 /private/tmp/d3d.scope/owned dir\n"
            b"61010 S Mon Dec  7 12:34:56 2026 /tmp/target/debug/dissect3d-worker-guardian --exact worker_child --nocapture\n"
        )
        scope = b"/private/tmp/d3d.scope"
        header = struct.pack("@i", 2) + b"/bin/sleep\0\0\0sleep\x0030\0"
        records = (
            cleanup.parse_darwin_arguments(header + b"TMPDIR=" + scope + b"\0\0"),
            cleanup.parse_darwin_arguments(header + b"TMPDIR=" + scope + b" unrelated\0\0"),
            cleanup.parse_darwin_arguments(header + b"\0"),
            PermissionError("arguments inaccessible"),
            cleanup.parse_darwin_arguments(struct.pack("@i", 3) + header[4:] + scope + b" unrelated\0\0"),
            cleanup.parse_darwin_arguments(struct.pack("@i", 3) + header[4:] + scope + b"/owned dir\0\0"),
            (
                PurePosixPath("/tmp/target/debug/dissect3d-worker-guardian"),
                [b"guardian", b"--exact", b"worker_child", b"--nocapture"],
                [],
            ),
        )
        with (
            patch.object(cleanup.os, "getuid", return_value=501, create=True),
            patch.object(cleanup.os, "getpid", return_value=61000),
            patch.object(cleanup.subprocess, "Popen") as create_ps,
            patch.object(cleanup, "darwin_arguments", side_effect=records),
        ):
            create_ps.return_value.pid = 61004
            create_ps.return_value.returncode = 0
            create_ps.return_value.communicate.return_value = (output, None)
            start = "Mon Dec 7 12:34:56 2026"
            observed = dict(cleanup.darwin_processes({(61002, start)}, scope, PurePosixPath("/tmp/target/debug")))
        self.assertEqual(observed, {
            (61001, start): "inconclusive",
            (61003, start): "owned",
            (61006, start): "inconclusive",
            (61007, start): "inconclusive",
            (61009, start): "owned",
            (61010, start): "inconclusive",
        })


class UnixCleanupRescans(unittest.TestCase):
    def test_rescans_stop_new_owned_processes_and_leave_ambiguous_processes_unsignaled(self):
        spec = importlib.util.spec_from_file_location("verify_unix_cleanup", SCRIPT)
        cleanup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cleanup)
        first = (61001, "100")
        late = (61002, "200")
        last = (61003, "300")
        ambiguous = (61004, "400")
        beyond_stop_budget = (61005, "500")
        scans = [
            [(first, "owned"), (ambiguous, "inconclusive")],
            [(late, "owned"), (ambiguous, "inconclusive")],
            [(last, "owned"), (ambiguous, "inconclusive")],
            [(beyond_stop_budget, "owned"), (ambiguous, "inconclusive")],
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot = root / "baseline"
            snapshot.write_text("[]")
            output = io.StringIO()
            with (
                patch.object(cleanup.sys, "platform", "linux"),
                patch.object(cleanup, "linux_processes", side_effect=scans) as scan,
                patch.object(cleanup, "stop_linux") as stop,
                redirect_stdout(output),
            ):
                self.assertEqual(cleanup.run("sweep", root, root, snapshot), 1)
        self.assertEqual([call.args for call in stop.call_args_list], [first, late, last])
        self.assertEqual(scan.call_count, len(scans))
        self.assertEqual(output.getvalue().count(f"inconclusive PID {ambiguous[0]}; process was not signaled"), 1)
        self.assertIn("2 scoped or inconclusive processes remain after stop", output.getvalue())


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "Unix process scan")
class UnixCleanup(unittest.TestCase):
    def verify(self, directory, target, action, snapshot):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), action, str(directory), str(target), str(snapshot)],
            capture_output=True,
            text=True,
            check=False,
        )

    def start_sleep(self, **kwargs):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)

        def stop():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)

        self.addCleanup(stop)
        return process

    def test_inherited_tmpdir_fails_cleanup_without_stopping_another_scope(self):
        with tempfile.TemporaryDirectory(prefix="d3d-") as directory:
            snapshot = Path(directory) / "baseline"
            target = Path(directory) / "target"
            before = self.verify(directory, target, "snapshot", snapshot)
            self.assertEqual(before.returncode, 0, before.stderr)
            unrelated = self.start_sleep(env=dict(os.environ, TMPDIR=f"{directory} unrelated"))
            leaked = self.start_sleep(env=dict(os.environ, TMPDIR=directory), start_new_session=True)
            result = self.verify(directory, target, "sweep", snapshot)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(f"stopped PID {leaked.pid}", result.stdout)
            self.assertIsNotNone(leaked.poll())
            self.assertIsNone(unrelated.poll())

    @unittest.skipUnless(sys.platform == "linux", "worker_containment runs on Linux and Windows")
    def test_pathless_worker_is_inconclusive_without_scope_and_baseline_excludes_existing(self):
        with tempfile.TemporaryDirectory(prefix="d3d-") as directory:
            root = Path(directory)
            snapshot = root / "baseline"
            target = root / "target"
            binary = target / "debug" / "deps" / "worker_containment-1234567890abcdef"
            binary.parent.mkdir(parents=True)
            shutil.copyfile(sys.executable, binary)
            binary.chmod(0o700)
            # Preserve the known child signature in argv while keeping the test
            # independent of compiled Rust artifacts.
            args = [sys.executable, "-c", "import time; time.sleep(30)", "--exact", "worker_child", "--nocapture"]
            guardian = target / "debug" / "dissect3d-worker-guardian"
            os.link(binary, guardian)
            existing = subprocess.Popen(args, executable=binary, env={})
            try:
                before = self.verify(root, target, "snapshot", snapshot)
                self.assertEqual(before.returncode, 0, before.stderr)
                for image in (binary, guardian):
                    with self.subTest(image=image.name):
                        leaked = subprocess.Popen(args, executable=image, env={})
                        try:
                            result = self.verify(root, target, "sweep", snapshot)
                            self.assertEqual(result.returncode, 1, result.stderr)
                            self.assertIn(f"inconclusive PID {leaked.pid}", result.stdout)
                            self.assertNotIn(f"PID {existing.pid}", result.stdout)
                            self.assertIsNone(leaked.poll())
                            self.assertIsNone(existing.poll())
                        finally:
                            leaked.kill()
                            leaked.wait(timeout=5)
            finally:
                existing.kill()
                existing.wait(timeout=5)


@unittest.skipUnless(sys.platform == "win32", "Windows process scan")
class WindowsCleanup(unittest.TestCase):
    def test_worker_target_detection_and_owned_process_cleanup(self):
        # Exercise the native sweep without running Rust or bypassing the
        # verifier's outside-Job requirement at its normal entry point.
        script = r"""
            $ErrorActionPreference = 'Stop'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:VERIFY_SCRIPT, [ref]$null, [ref]$null)
            foreach ($definition in $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
            }, $true)) {
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            if (Get-Command InitializeVerifyHost -ErrorAction SilentlyContinue) { InitializeVerifyHost }
            $results = New-Object System.Collections.Generic.List[object]
            $target = Join-Path $env:TEMP 'smoke-target'
            $workerDir = Join-Path $target 'debug\deps'
            $worker = [PSCustomObject]@{
                ProcessId = 12
                CreationDate = [datetime]::new(637000000000000000)
                Name = 'worker_containment-a23d.exe'
                ExecutablePath = (Join-Path $workerDir 'worker_containment-a23d.exe')
                CommandLine = 'worker_containment-a23d.exe --exact worker_child --nocapture'
            }
            if ((ProcessScope $worker 'scope-marker' $workerDir @{}) -ne 'inconclusive') {
                throw 'Target-local pathless worker was not detected'
            }
            $baseline = @{}
            $baseline[(ProcessIdentity $worker)] = $true
            if (ProcessScope $worker 'scope-marker' $workerDir $baseline) {
                throw 'Pre-existing worker was misclassified'
            }
            $worker.ExecutablePath = Join-Path $target 'another-target\worker_containment-a23d.exe'
            if (ProcessScope $worker 'scope-marker' $workerDir @{}) {
                throw 'Another target worker was misclassified'
            }
            $marker = Join-Path $target 'scope-marker'
            $worker.CommandLine = 'fixture.exe "{0}{1}"' -f $marker, [char]0x00ad
            if (ProcessScope $worker @($marker) $workerDir @{}) {
                throw 'A distinct path with a soft hyphen was misclassified'
            }
            if ($marker -match '^[A-Za-z]:') {
                $worker.CommandLine = 'fixture.exe "{0}"' -f $marker.Substring(2)
                if (ProcessScope $worker @($marker) $workerDir @{}) {
                    throw 'A path rooted at an unknown drive was misclassified'
                }
            }
            $firstScan = ProcessTable
            $verifier = $firstScan[[uint32]$PID]
            $started = $verifier.CreationDate.ToUniversalTime().AddSeconds(1)
            $baseline = @{}
            $baseline[(ProcessIdentity $verifier)] = $true
            $firstScan = @{ ([uint32]$PID) = $verifier }
            $lastScan = $firstScan.Clone()
            $firstScan[[uint32]61001] = [PSCustomObject]@{
                ProcessId = 61001; ParentProcessId = $PID; CreationDate = $started.AddSeconds(1)
            }
            $lastScan[[uint32]61002] = [PSCustomObject]@{
                ProcessId = 61002; ParentProcessId = 61001; CreationDate = $started.AddSeconds(2)
            }
            $lastScan[[uint32]61003] = [PSCustomObject]@{
                ProcessId = 61003; ParentProcessId = 61002; CreationDate = $started.AddSeconds(3)
            }
            $remaining = @(RemainingProcesses $firstScan $lastScan @($marker) $workerDir $baseline $started)
            if ((($remaining.ProcessId | Sort-Object) -join ',') -cne '61002,61003') {
                throw 'The final scan missed a new descendant of an observed parent'
            }
            $remembered = $firstScan.Clone()
            foreach ($id in $lastScan.Keys) { $remembered[$id] = $lastScan[$id] }
            foreach ($id in @(61002, 61003)) {
                $scope = CleanupProcessScope $lastScan[[uint32]$id] @($marker) $workerDir $baseline $lastScan $remembered $started
                if ($scope -cne 'inconclusive') {
                    throw 'A chain through an exited parent must only establish ambiguity'
                }
            }
            $probe = $null
            $lateProbe = $null
            $realProcessTable = ${function:ProcessTable}
            $script:hideLateProbe = $true
            function ProcessTable {
                $observed = & $realProcessTable
                # Model a child that first becomes visible during another stop.
                if ($script:lateProbe -and $script:hideLateProbe) {
                    $observed.Remove([uint32]$script:lateProbe.Id)
                    $script:hideLateProbe = $false
                }
                return $observed
            }
            $outerTmpdir = $env:TMPDIR
            try {
                ScopedStep 'owned process leak' {
                    $marker = $env:TEMP
                    $pythonTemp = & $env:VERIFY_PYTHON -B -c 'import tempfile; print(tempfile.gettempdir())'
                    if ($LASTEXITCODE -ne 0 -or $pythonTemp -cne $marker) {
                        throw 'Python did not select the suite temporary directory'
                    }
                    $script:probe = Start-Process -PassThru -WindowStyle Hidden $env:VERIFY_PYTHON -ArgumentList @(
                        '-c', '"import time; time.sleep(30)"'
                    )
                    $script:lateProbe = Start-Process -PassThru -WindowStyle Hidden $env:VERIFY_PYTHON -ArgumentList @(
                        '-c', '"import time; time.sleep(30)"'
                    )
                    Set-Content -LiteralPath "$env:VERIFY_NEIGHBOR_PATH.tmp" -Value $marker
                    Move-Item -LiteralPath "$env:VERIFY_NEIGHBOR_PATH.tmp" -Destination $env:VERIFY_NEIGHBOR_PATH
                    $deadline = [datetime]::UtcNow.AddSeconds(5)
                    while (!(Test-Path -LiteralPath "$env:VERIFY_NEIGHBOR_PATH.ready")) {
                        if ([datetime]::UtcNow -ge $deadline) { throw 'Unrelated probe did not start' }
                        Start-Sleep -Milliseconds 20
                    }
                    $global:LASTEXITCODE = 0
                }
                if ($env:TMPDIR -cne $outerTmpdir) { throw 'Outer TMPDIR was not restored' }
                if (!$probe.WaitForExit(1000)) { throw 'Scoped process survived' }
                if (!$lateProbe.WaitForExit(1000)) { throw 'Late scoped process survived' }
                if (($results.Status -join '|') -cne 'PASS|FAIL') { throw 'Leak missed in cleanup status' }
            } finally {
                foreach ($child in @($probe, $lateProbe)) {
                    if (!$child) { continue }
                    if (!$child.HasExited) { $child.Kill() }
                    $child.Dispose()
                }
            }
        """
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        with tempfile.TemporaryDirectory() as outer:
            marker_file = Path(outer) / "neighbor-path"
            neighbor = []
            marked_process = []
            done = threading.Event()

            def start_neighbor():
                while not marker_file.exists():
                    if done.wait(0.025):
                        return
                # Spawn from the Python test runner, outside the verifier tree.
                owned = marker_file.read_text().strip()
                sleeper = [sys.executable, "-c", "import time; time.sleep(30)"]
                marked_process.append(subprocess.Popen([*sleeper, owned]))
                sibling = owned + " unrelated"
                neighbor.append(subprocess.Popen(
                    [*sleeper, sibling],
                    env=dict(os.environ, TMPDIR=sibling, TMP=sibling, TEMP=sibling),
                ))
                marker_file.with_suffix(".ready").touch()

            observer = threading.Thread(target=start_neighbor)
            observer.start()
            try:
                result = subprocess.run(
                    ["powershell.exe", "-NoProfile", "-EncodedCommand", encoded],
                    env=dict(
                        os.environ,
                        VERIFY_SCRIPT=str(WINDOWS_SCRIPT),
                        VERIFY_PYTHON=sys.executable,
                        VERIFY_NEIGHBOR_PATH=str(marker_file),
                        TMPDIR=outer,
                    ),
                    timeout=20,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(neighbor), 1)
                self.assertIsNone(neighbor[0].poll())
                self.assertEqual(len(marked_process), 1)
                marked_process[0].wait(timeout=1)
                self.assertIn(f"stopped PID {marked_process[0].pid}", result.stdout)
            finally:
                done.set()
                observer.join(timeout=5)
                for process in (*neighbor, *marked_process):
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
        self.assertIn("stopped PID", result.stdout)
        self.assertIn("temporary directory removed", result.stdout)
