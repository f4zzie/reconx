"""Run one external command with a deadline that is really enforced.

The command runs in its own process group. Whatever ends the run (exit, timeout,
Ctrl-C, SIGTERM or SIGHUP), the group is gone before :func:`execute` returns.
Commands are argument lists; no shell is involved.

Limits: a program that moves itself into another session escapes the group, and
SIGKILL to ReconX leaves no chance to clean up.
"""

from __future__ import annotations

import codecs
import io
import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

# Between SIGTERM and SIGKILL. Long enough for ffuf to write its results.
TERMINATE_GRACE = 1.0
# How long to keep reading after the tool has exited, in case a child that
# inherited its stdout never closes it.
DRAIN_GRACE = 0.5
MAX_LINE = 64 * 1024
TAIL_CHARS = 2000

LineCallback = Callable[[str], None]


class LaunchError(Exception):
    """The command could not be started."""


@dataclass(slots=True)
class ProcessOutcome:
    return_code: int
    duration: float
    timed_out: bool
    lines: int
    tail: str  # end of stderr if there was any, else of stdout


class _LineSplitter:
    """Bytes to lines: invalid UTF-8 is replaced; \\n, \\r and \\r\\n end a line."""

    def __init__(self, emit: LineCallback) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._decoder = io.IncrementalNewlineDecoder(decoder, translate=True)
        self._emit = emit
        self._pending = ""

    def feed(self, data: bytes, final: bool = False) -> None:
        *lines, self._pending = (self._pending + self._decoder.decode(data, final)).split("\n")
        for line in lines:
            self._emit(line)
        while len(self._pending) > MAX_LINE:
            line, self._pending = self._pending[:MAX_LINE], self._pending[MAX_LINE:]
            self._emit(line)
        if final and self._pending:
            line, self._pending = self._pending, ""
            self._emit(line)


def _signal_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    # start_new_session made the child's pid its group id. It stays reserved
    # until the child is reaped, so this cannot hit an unrelated process.
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, sig)


def _has_exited(proc: subprocess.Popen[bytes]) -> bool:
    """Whether the tool exited, without reaping it (see _signal_group)."""

    if proc.returncode is not None:
        return True
    if not hasattr(os, "waitid"):
        return proc.poll() is not None
    try:
        return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


@contextmanager
def _signals_as_exceptions() -> Iterator[None]:
    """Let SIGTERM and SIGHUP unwind the stack so that the tool is stopped."""

    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    replaced = [s for s in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(s) is signal.SIG_DFL]
    for signum in replaced:
        signal.signal(signum, stop)
    try:
        yield
    finally:
        for signum in replaced:
            signal.signal(signum, signal.SIG_DFL)


def execute(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: float,
    on_line: LineCallback,
    stdin_data: str | None = None,
    merge_stderr: bool = True,
    capture_to: Path | None = None,
) -> ProcessOutcome:
    """Run ``cmd`` and return once it, and everything it started, has ended.

    ``on_line`` receives each stdout line (and stderr when merged).
    ``capture_to`` receives the same output as raw bytes. Raises LaunchError
    when the command cannot be started.
    """

    with _signals_as_exceptions():
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if stdin_data else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                cwd=str(cwd),
                start_new_session=True,
                bufsize=0,
            )
        except FileNotFoundError:
            raise LaunchError(f"Binary not found: {cmd[0]}") from None
        except OSError as exc:
            raise LaunchError(f"Cannot run {cmd[0]}: {exc.strerror or exc}") from exc
        capture: IO[bytes] | None = None
        try:
            if capture_to is not None:
                capture = capture_to.open("wb")
            return _pump(proc, start, timeout, on_line, (stdin_data or "").encode(), capture)
        finally:
            _signal_group(proc, signal.SIGKILL)
            proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr, capture):
                if stream is not None:
                    with suppress(OSError):
                        stream.close()


def _pump(
    proc: subprocess.Popen[bytes],
    start: float,
    timeout: float,
    on_line: LineCallback,
    stdin: bytes,
    capture: IO[bytes] | None,
) -> ProcessOutcome:
    deadline = start + timeout
    stop_at: float | None = None  # set once the tool exited or was told to stop
    timed_out = False
    lines = 0
    # Last output for error messages, by source; stderr explains failures best.
    tails = {"stdout": "", "stderr": ""}

    def out_line(line: str) -> None:
        nonlocal lines
        # A flood of output must not postpone the deadline while it is printed.
        if not timed_out and time.monotonic() < deadline:
            lines += 1
            on_line(line)

    def add_tail(source: str, line: str) -> None:
        if line.strip():
            tails[source] = f"{tails[source]}\n{line.strip()}"[-TAIL_CHARS:]

    def on_stdout(line: str) -> None:
        add_tail("stdout", line)
        out_line(line)

    def on_stderr(line: str) -> None:
        add_tail("stderr", line)

    pending = memoryview(stdin)
    with selectors.DefaultSelector() as selector:
        if proc.stdout is not None:
            selector.register(proc.stdout, selectors.EVENT_READ, _LineSplitter(on_stdout))
        if proc.stderr is not None:
            selector.register(proc.stderr, selectors.EVENT_READ, _LineSplitter(on_stderr))
        if proc.stdin is not None:
            os.set_blocking(proc.stdin.fileno(), False)
            selector.register(proc.stdin, selectors.EVENT_WRITE, None)

        def close_stdin() -> None:
            if proc.stdin is not None and not proc.stdin.closed:
                selector.unregister(proc.stdin)
                proc.stdin.close()

        while True:
            now = time.monotonic()
            exited = _has_exited(proc)
            if exited:
                close_stdin()
                if not selector.get_map():
                    break
            if stop_at is None and exited:
                stop_at = now + DRAIN_GRACE
            elif stop_at is None and now >= deadline:
                timed_out = True
                _signal_group(proc, signal.SIGTERM)
                stop_at = now + TERMINATE_GRACE
            if stop_at is not None and now >= stop_at:
                break

            # Wake regularly: a silent exit does not make any pipe ready.
            limit = stop_at if stop_at is not None else deadline
            wait = max(0.0, min(limit - now, 0.05))
            if not selector.get_map():
                time.sleep(wait)
                continue
            for key, _ in selector.select(wait):
                if key.fileobj is proc.stdin:
                    try:
                        pending = pending[os.write(key.fd, pending[:65536]):]
                    except BlockingIOError:
                        continue
                    except OSError:  # the tool closed its stdin
                        pending = pending[:0]
                    if not pending:
                        close_stdin()
                    continue
                data = os.read(key.fd, 65536)
                if capture is not None and key.fileobj is proc.stdout:
                    capture.write(data)
                key.data.feed(data, final=not data)
                if not data:
                    selector.unregister(key.fileobj)

        for key in list(selector.get_map().values()):
            if key.data is not None:
                key.data.feed(b"", final=True)

    _signal_group(proc, signal.SIGKILL)
    return_code = proc.wait()
    tail = (tails["stderr"] or tails["stdout"]).strip()
    return ProcessOutcome(return_code, time.monotonic() - start, timed_out, lines, tail)
