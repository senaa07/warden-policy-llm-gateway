"""Entrypoint of the pyexec sandbox: runs one code file and reports everything on stdout.

The code runs as a child process with its working directory /work. The runner captures the child's
stdout and stderr (capped), collects /work/out (capped) and prints ONE result line on its own
stdout, `WARDEN_RESULT <json>`. Nothing is read back with `docker cp`: /work is a tmpfs, which the
host cannot see under gVisor. The manager does not trust this line: it caps and validates it again.

Usage: runner.py <code file> [work dir] [in dir]
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import json
import os
import resource
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import IO, Any

STREAM_CAP = 1 << 20  # stdout and stderr, 1 MiB each
MAX_FILES = 10
FILE_CAP = 5 << 20  # per file in /work/out
# Under gVisor the container's pids limit counts the sandbox's own host threads, about three per
# task, so a fork bomb would take the whole sandbox down (no output at all) well before 64 tasks.
# RLIMIT_NPROC makes fork fail with EAGAIN first, which the runner can report as WARDEN_PIDS_LIMIT.
NPROC_LIMIT = 16
MARKER = "WARDEN_RESULT "
PIDS_MARKER = "WARDEN_PIDS_LIMIT"
# What Python prints when fork/clone fails on pids.max.
_PIDS_SIGNS = ("BlockingIOError", "Resource temporarily unavailable", "can't start new thread")


class _Capture(threading.Thread):
    """Reads a pipe to EOF, keeping at most STREAM_CAP bytes (the rest is drained and dropped)."""

    def __init__(self, pipe: IO[bytes]) -> None:
        super().__init__(daemon=True)
        self.pipe, self.buf, self.truncated = pipe, bytearray(), False

    def run(self) -> None:
        while chunk := self.pipe.read(65536):
            room = STREAM_CAP - len(self.buf)
            if room > 0:
                self.buf += chunk[:room]
            if len(chunk) > room:
                self.truncated = True


def collect_files(out_dir: Path) -> tuple[list[dict[str, str]], bool]:
    """Regular files directly or nested under out_dir: at most MAX_FILES, each at most FILE_CAP."""
    files: list[dict[str, str]] = []
    truncated = False
    if not out_dir.is_dir():
        return files, False
    for p in sorted(out_dir.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue  # a symlink could point at /in or /proc; only real files are carried
        if len(files) >= MAX_FILES or p.stat().st_size > FILE_CAP:
            truncated = True
            continue
        files.append(
            {
                "name": p.relative_to(out_dir).as_posix(),
                "b64": base64.b64encode(p.read_bytes()).decode(),
            }
        )
    return files, truncated


def _forbid_proc_access() -> None:
    """PR_SET_DUMPABLE=0: the runner is PID 1 and shares the code's uid, so without this the code
    could open /proc/1/fd/1 and write to the container's real stdout or stderr (the result channel
    and the Docker log), past every cap. A non-dumpable process's /proc entries belong to root."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")


def run(code: str, work: str = "/work", in_dir: str = "/in") -> dict[str, Any]:
    out_dir = Path(work) / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": work,
        "MPLBACKEND": "Agg",
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "WARDEN_IN": in_dir,
        "WARDEN_OUT": str(out_dir),
    }
    # The readers start first, so a fork bomb that uses up RLIMIT_NPROC cannot stop the runner from
    # reporting (a thread cannot be created once the limit is hit).
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    cap_out, cap_err = (
        _Capture(os.fdopen(out_r, "rb", buffering=0)),
        _Capture(os.fdopen(err_r, "rb", buffering=0)),
    )
    cap_out.start()
    cap_err.start()
    start_error = b""
    exit_code = 1
    try:
        child = subprocess.Popen(
            [sys.executable, code],
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out_w,
            stderr=err_w,
            start_new_session=True,  # its own process group: stragglers are killed with it
        )
    except OSError as e:  # e.g. EAGAIN at the process limit: report a crash, do not hang
        start_error = f"sandbox runner could not start the code: {e}\n".encode()
        child = None
    finally:
        # The readers see EOF only when every write end is closed.
        os.close(out_w)
        os.close(err_w)
    if child is not None:
        exit_code = child.wait()
        # Processes the code left behind (a fork bomb's children, a background job) would hold the
        # pipes open forever: end them, then the readers see EOF.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(child.pid, signal.SIGKILL)
    cap_out.join()
    cap_err.join()
    stderr = bytes(cap_err.buf) + start_error
    pids = exit_code != 0 and any(s.encode() in stderr for s in _PIDS_SIGNS)
    if pids:
        stderr += f"\n{PIDS_MARKER}\n".encode()
    files, files_truncated = collect_files(out_dir)
    return {
        "exit_code": exit_code,
        "stdout_b64": base64.b64encode(bytes(cap_out.buf)).decode(),
        "stderr_b64": base64.b64encode(stderr).decode(),
        "files": files,
        "truncated": cap_out.truncated or cap_err.truncated or files_truncated,
        "pids_limit": pids,
    }


def _write_all(fd: int, data: bytes) -> None:
    """os.write may write less than asked (a pipe under gVisor takes 64 KiB at a time): loop."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: runner.py <code file> [work dir] [in dir]", file=sys.stderr)
        return 2
    resource.setrlimit(resource.RLIMIT_NPROC, (NPROC_LIMIT, NPROC_LIMIT))
    _forbid_proc_access()
    result = run(argv[1], *argv[2:4])
    _write_all(1, ("\n" + MARKER + json.dumps(result) + "\n").encode())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
