"""Process lifetime for the kit's direct protocol diagnostic."""

from contextlib import closing
import os
import signal
import subprocess
import sys
import time


class DirectProcess:
    def __init__(self, command, deadline, **options):
        self.job = None
        if os.name != "nt":
            self.process = subprocess.Popen(command, start_new_session=True, **options)
            return

        from .windows_job import CREATE_SUSPENDED, Job, resume_primary_thread

        self.job = Job()
        try:
            self.process = subprocess.Popen(command, creationflags=CREATE_SUSPENDED, **options)
        except BaseException:
            self.job.close()
            raise
        try:
            # A Windows Python redirector can spawn before any Python code runs.
            self.job.assign(self.process.pid)
            resume_primary_thread(self.process.pid, deadline)
        except BaseException:
            try:
                self.terminate(time.monotonic() + 1)
            finally:
                self.process.stdin.close()
                self.process.stdout.close()
            raise

    def wait_for_exit(self, deadline):
        """Wait without reaping a Unix group leader whose PID we still own."""
        process = self.process
        if process.returncode is not None:
            return
        if self.job is not None:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        elif sys.platform == "darwin":
            import select

            event = select.kevent(process.pid, filter=select.KQ_FILTER_PROC,
                                  flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                  fflags=select.KQ_NOTE_EXIT)
            with closing(select.kqueue()) as events:
                try:
                    ready = events.control([event], 1, max(0, deadline - time.monotonic()))
                except ProcessLookupError:
                    # Darwin can refuse registration once this unreaped child exits.
                    return
                if not ready:
                    raise subprocess.TimeoutExpired(process.args, 0)
        else:
            while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                delay = deadline - time.monotonic()
                if delay <= 0:
                    raise subprocess.TimeoutExpired(process.args, 0)
                time.sleep(min(0.01, delay))

    def terminate(self, deadline):
        process = self.process
        if self.job is not None:
            job = self.job
            try:
                job.terminate(deadline)
            finally:
                try:
                    job.close()
                    self.job = None
                finally:
                    # Also reap a suspended root whose assignment failed.
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=max(0, deadline - time.monotonic()))
            return process.returncode
        elif os.name != "nt" and process.returncode is None:
            # Signal before reaping, even if the leader has already exited.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                if sys.platform != "darwin":
                    raise
                # Darwin also returns EPERM for groups whose members are exiting.
                self.wait_for_exit(deadline)
        return process.wait(timeout=max(0, deadline - time.monotonic()))
