"""Use the response bodies ffuf saves with ``-od``, without keeping them.

ffuf writes one file per result into a private directory and names that file in
the result's ``resultfile`` field. The name is the MD5 of the file's content,
which also tells when a file has been written completely. A worker thread turns
finished files into :class:`BodyEvidence` and deletes them while the scan runs,
so disk use stays small however many results there are.

The directory is removed when the context ends, whatever ended it. Only SIGKILL
or a crash of ReconX itself can leave it behind, inside the scan workspace.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from urllib.parse import unquote_to_bytes

from reconx.core.body_features import MAX_FEATURE_BYTES, extract_features, extract_title
from reconx.core.ffuf_classification import BodyEvidence, ResponseClassifier
from reconx.runners.process import signals_as_exceptions

DIRECTORY_PREFIX = ".ffuf-bodies-"
# The extra room is for the request and response headers in the same file.
MAX_FILE_BYTES = MAX_FEATURE_BYTES + 64 * 1024
# ffuf has no disk limit of its own, so the directory is measured repeatedly.
# Files are dropped above a quarter of the limit; the rest is room for what ffuf
# writes between two measurements.
MAX_TOTAL_BYTES = 64 * 1024 * 1024
POLL = 0.02

_SEPARATOR = "\n---- ↑ Request ---- Response ↓ ----\n\n".encode()
_NAME = re.compile(r"[0-9a-f]{32}")
_STATUS = re.compile(rb"HTTP/[0-9.]+ ([0-9]{3})\b")
_HOST = re.compile(rb"^host:[ \t]*([^\r\n]+)", re.I | re.M)


def _dechunk(data: bytes) -> bytes | None:
    """Undo chunked transfer encoding, which ffuf leaves in the saved response."""

    parts: list[bytes] = []
    position = 0
    while True:
        end = data.find(b"\r\n", position, position + 1024)
        if end < 0:
            return None
        try:
            size = int(data[position:end].partition(b";")[0], 16)
        except ValueError:
            return None
        if size == 0:
            return b"".join(parts)
        start = end + 2
        if size < 0 or data[start + size:start + size + 2] != b"\r\n":
            return None
        parts.append(data[start:start + size])
        position = start + size + 2


def parse_exchange(raw: bytes, vhost_domain: str | None = None) -> tuple[str, int, bytes] | None:
    """Split a saved file into the requested word, the status and the body."""

    request, separator, response = raw.partition(_SEPARATOR)
    head, blank, body = response.partition(b"\r\n\r\n")
    status = _STATUS.match(head)
    line = request.split(b"\r\n", 1)[0].split(b" ")
    if not separator or not blank or status is None or len(line) != 3:
        return None
    word = unquote_to_bytes(line[1].removeprefix(b"/")).decode("utf-8", "replace")
    if vhost_domain:
        host = _HOST.search(request)
        name = host.group(1).decode("latin-1").partition(":")[0] if host else ""
        word = name.removesuffix(f".{vhost_domain}")
    if b"\r\ntransfer-encoding: chunked" in head.lower():
        decoded = _dechunk(body)
        if decoded is None:
            return None
        body = decoded
    return word, int(status.group(1)), body


class BodyCapture:
    """Evidence from one ffuf run, keyed by ``resultfile``."""

    def __init__(self, path: Path | None, classifier: ResponseClassifier, vhost_domain: str | None) -> None:
        self.path = path  # None when no directory could be created
        self.evidence: dict[str, BodyEvidence] = {}
        self._classifier = classifier
        self._vhost_domain = vhost_domain
        self._incomplete: dict[str, int] = {}  # size at which a file was found unfinished
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._work, name="ffuf-bodies", daemon=True)
        if path is not None:
            self._worker.start()

    def finish(self) -> dict[str, BodyEvidence]:
        """Process what is left after ffuf has ended."""

        self.stop()
        if self.path is not None:
            self._sweep(final=True)
        return self.evidence

    def stop(self) -> None:
        self._stop.set()
        if self._worker.is_alive():
            self._worker.join()

    def _work(self) -> None:
        while not self._stop.wait(POLL):
            while self._sweep(final=False) and not self._stop.is_set():
                pass

    def _sweep(self, *, final: bool) -> bool:
        """Process files; True when it stopped early to measure again."""

        started = time.monotonic()
        pending = self._enforce_limits()
        measured = time.monotonic()
        # Measuring many small files takes time as well; do not only measure.
        working_time = max(POLL, 2 * (measured - started))
        for name, size in pending:
            if not final:
                if time.monotonic() - measured > working_time:
                    return True
                if self._incomplete.get(name) == size:
                    continue
            self._process(name, size, final=final)
        return False

    def _enforce_limits(self) -> list[tuple[str, int]]:
        """Drop oversized files, then whatever exceeds the total limit."""

        assert self.path is not None
        kept: list[tuple[str, int]] = []
        total = 0
        try:
            with os.scandir(self.path) as entries:
                for entry in entries:
                    if not _NAME.fullmatch(entry.name):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        self._drop(entry.name, "response body unreadable: not a regular file")
                    elif info.st_size > MAX_FILE_BYTES:
                        self._drop(entry.name, "response body not compared: larger than the per-file limit")
                    elif total + info.st_size > MAX_TOTAL_BYTES // 4:
                        self._drop(entry.name, "response body not compared: total disk limit reached")
                    else:
                        total += info.st_size
                        kept.append((entry.name, info.st_size))
        except OSError:
            pass  # what was listed so far is still usable
        return kept

    def _process(self, name: str, size: int, *, final: bool) -> None:
        assert self.path is not None
        try:
            # The file is ours, but never follow a link or block on a pipe.
            fd = os.open(self.path / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            self._drop(name, f"response body unreadable: {exc.strerror}")
            return
        if not final and hashlib.md5(raw, usedforsecurity=False).hexdigest() != name:
            self._incomplete[name] = size
            return
        self._incomplete.pop(name, None)
        exchange = parse_exchange(raw, self._vhost_domain)
        if exchange is None:
            self._drop(name, "response body missing or malformed in ffuf's file")
            return
        word, status, body = exchange
        digest = hashlib.sha256(body).hexdigest()
        comparison = None
        if not self._classifier.is_baseline_body(status, digest):  # else there is nothing left to compare
            comparison = self._classifier.compare_body(status, extract_features(body), word)
        self._drop(name, evidence=BodyEvidence(
            status=status, length=len(body), sha256=digest, title=extract_title(body), comparison=comparison))

    def _drop(self, name: str, note: str | None = None, *, evidence: BodyEvidence | None = None) -> None:
        assert self.path is not None
        self.evidence[name] = evidence or BodyEvidence(note=note)
        with suppress(OSError):
            os.unlink(self.path / name)


@contextmanager
def capture_bodies(
    workspace: Path, classifier: ResponseClassifier, *, vhost_domain: str | None = None
) -> Iterator[BodyCapture]:
    """A private directory for ``-od``, removed when the block ends."""

    # SIGTERM and SIGHUP must unwind through here even when no tool is running.
    with signals_as_exceptions():
        try:
            # Mode 0700. Also removed at interpreter exit, should a second
            # Ctrl-C cut the cleanup below short.
            directory = tempfile.TemporaryDirectory(
                prefix=DIRECTORY_PREFIX, dir=workspace.absolute(), ignore_cleanup_errors=True)
        except OSError:
            yield BodyCapture(None, classifier, vhost_domain)
            return
        try:
            capture = BodyCapture(Path(directory.name), classifier, vhost_domain)
            try:
                yield capture
            finally:
                capture.stop()
        finally:
            directory.cleanup()
