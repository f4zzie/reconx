"""Capture of ffuf response bodies: evidence, limits and cleanup."""

from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest

from reconx.core.body_features import BodyComparison
from reconx.core.ffuf_classification import BodyEvidence, Classification, ResponseClassifier
from reconx.recon.pipeline import ReconPipeline, ReconResult
from reconx.recon.target import parse_target
from reconx.runners import body_capture
from reconx.runners.body_capture import DIRECTORY_PREFIX, capture_bodies, parse_exchange
from tests.ffuf_labs import LABS, Lab, LabSite, lab_words, page
from tests.test_ffuf_baseline import baseline
from tests.test_ffuf_live import STUB_NMAP

FFUF = shutil.which("ffuf")
needs_ffuf = pytest.mark.skipif(FFUF is None, reason="ffuf is not installed")
SEPARATOR = "\n---- ↑ Request ---- Response ↓ ----\n\n".encode()


def saved(word: str, body: bytes, status: int = 200, headers: bytes = b"") -> bytes:
    """A file as real ffuf writes it (its format is checked by the ffuf tests below)."""

    return (f"GET /{word} HTTP/1.1\r\nHost: h\r\n\r\n".encode() + SEPARATOR
            + f"HTTP/1.1 {status} OK\r\nServer: x\r\n".encode() + headers + b"\r\n" + body)


def put(directory: Path | None, raw: bytes, name: str | None = None) -> str:
    assert directory is not None
    name = name or hashlib.md5(raw).hexdigest()
    (directory / name).write_bytes(raw)
    return name


@pytest.fixture
def no_polling(monkeypatch: pytest.MonkeyPatch) -> None:
    """Leave every file to finish(), so that tests can place them undisturbed."""

    monkeypatch.setattr(body_capture, "POLL", 3600)


SOFT = ResponseClassifier(baseline=baseline(lambda _t: (200, page("Gone", "nothing here", 9), None)))


class TestParsing:
    def test_word_status_and_body(self) -> None:
        assert parse_exchange(saved("a%20b", b"x\r\n\r\ny", 403)) == ("a b", 403, b"x\r\n\r\ny")

    def test_vhost_word_comes_from_the_host_header(self) -> None:
        raw = saved("", b"x").replace(b"Host: h", b"Host: dev.box.htb:8080")
        assert parse_exchange(raw, "box.htb") == ("dev", 200, b"x")

    def test_chunked_body_is_decoded(self) -> None:
        chunked = b"Transfer-Encoding: chunked\r\n"
        good = b"3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"
        assert parse_exchange(saved("a", good, headers=chunked)) == ("a", 200, b"abcde")
        for bad in (b"zz\r\nabc", b"5\r\nabc\r\n0\r\n\r\n", b"-1\r\n", b""):
            assert parse_exchange(saved("a", bad, headers=chunked)) is None

    @pytest.mark.parametrize("raw", [b"", b"\x00\xff" * 50, SEPARATOR, saved("a", b"").split(SEPARATOR)[0] + SEPARATOR])
    def test_garbage_is_rejected(self, raw: bytes) -> None:
        assert parse_exchange(raw) is None


class TestCapture:
    def test_files_become_evidence_and_disappear_during_the_run(self, tmp_path: Path) -> None:
        with capture_bodies(tmp_path, SOFT) as bodies:
            assert bodies.path is not None and bodies.path.stat().st_mode & 0o777 == 0o700
            name = put(bodies.path, saved("a", page("Gone", "something here", 9)))
            deadline = time.monotonic() + 5
            while (bodies.path / name).exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert name in bodies.evidence and not (bodies.path / name).exists()
        assert bodies.evidence[name].title == "Gone" and bodies.evidence[name].comparison is not None
        assert list(tmp_path.iterdir()) == []

    def test_half_written_file_waits_until_the_end(self, tmp_path: Path) -> None:
        raw = saved("a", page("Gone", "nothing here", 9))
        name = hashlib.md5(raw).hexdigest()
        with capture_bodies(tmp_path, SOFT) as bodies:
            put(bodies.path, raw[:-20], name)
            time.sleep(0.2)
            assert bodies.evidence == {}
            put(bodies.path, raw, name)
            assert bodies.finish()[name].length == len(page("Gone", "nothing here", 9))

    def test_bad_files_leave_a_note(self, tmp_path: Path, no_polling: None) -> None:
        secret = tmp_path / "secret"
        secret.write_text("<title>private</title>")
        with capture_bodies(tmp_path, SOFT) as bodies:
            assert bodies.path is not None
            put(bodies.path, b"garbage", "a" * 32)
            put(bodies.path, saved("big", b"x" * body_capture.MAX_FILE_BYTES), "b" * 32)
            (bodies.path / ("c" * 32)).symlink_to(secret)
            os.mkfifo(bodies.path / ("d" * 32))
            put(bodies.path, saved("a", b"x"), "e" * 32)
            (bodies.path / ("e" * 32)).chmod(0)
            put(bodies.path, b"other", "not-a-result")
            evidence = bodies.finish()
        notes = {name[0]: item.note or "" for name, item in evidence.items()}
        assert set(notes) == set("abcde")
        assert "malformed" in notes["a"] and "per-file limit" in notes["b"] and "not a regular file" in notes["c"]
        assert "not a regular file" in notes["d"] and ("unreadable" in notes["e"] or os.getuid() == 0)
        assert secret.read_text() == "<title>private</title>"  # the link was removed, not its target
        assert [p.name for p in tmp_path.iterdir()] == ["secret"]

    def test_total_limit(self, tmp_path: Path, no_polling: None, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(body_capture, "MAX_TOTAL_BYTES", 40_000)
        with capture_bodies(tmp_path, SOFT) as bodies:
            names = [put(bodies.path, saved(f"w{i}", b"y" * 3000)) for i in range(10)]
            evidence = bodies.finish()
        assert set(evidence) == set(names)
        assert sum(e.note is None for e in evidence.values()) == 3
        assert sum("total disk limit" in (e.note or "") for e in evidence.values()) == 7

    @pytest.mark.parametrize("error", [RuntimeError, KeyboardInterrupt, SystemExit])
    def test_removed_after_any_exception(self, tmp_path: Path, error: type[BaseException]) -> None:
        with pytest.raises(error), capture_bodies(tmp_path, SOFT) as bodies:
            put(bodies.path, saved("a", b"x"))
            raise error
        assert list(tmp_path.iterdir()) == []

    def test_without_a_directory_the_scan_goes_on(self, tmp_path: Path) -> None:
        with capture_bodies(tmp_path / "missing", SOFT) as bodies:
            assert bodies.path is None and bodies.finish() == {}


def test_evidence_survives_serialisation_and_rejects_junk() -> None:
    comparison = BodyComparison(6, True, True, 0, 1, 0, 2, 9, True, False)
    evidence = BodyEvidence(200, 5, "ab", "T", comparison)
    assert BodyEvidence.from_dict(json.loads(json.dumps(evidence.to_dict()))) == evidence
    assert BodyEvidence.from_dict("x").note
    assert BodyComparison.from_dict({**comparison.to_dict(), "missing": "0"}) is None


# ── With real ffuf ─────────────────────────────────────────────────────────

# Runs the real tool, then damages what it saved.
TAMPER = """
import os, pathlib, subprocess, sys
code = subprocess.run([{ffuf!r}, *sys.argv[1:]]).returncode
for path in pathlib.Path(sys.argv[sys.argv.index("-od") + 1]).iterdir():
    {action}
sys.exit(code)
"""


@pytest.fixture
def site(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    running: list[LabSite] = []

    def start(lab: Lab) -> LabSite:
        running.append(LabSite(lab))
        return running[-1]

    yield start
    for item in running:
        item.close()


def scan(tmp_path: Path, port: int, words: list[str]) -> tuple[ReconPipeline, ReconResult]:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("\n".join(words))
    pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path / "ws", wordlist=str(wordlist))
    result = ReconResult(pipe.target, pipe.workspace, web_ports=[port])
    pipe._phase_dir_enum(result)
    return pipe, result


def recorded(result: ReconResult) -> dict[str, dict[str, Any]]:
    data = json.loads(result.output_files[0].with_suffix(".evidence").read_text())
    return {item["word"]: item for item in data["results"]}


@needs_ffuf
@pytest.mark.parametrize(("action", "note"), [
    ("path.unlink()", "missing"),
    ("path.write_bytes(b'junk')", "malformed"),
    ("path.write_bytes(path.read_bytes()[:-9])", "does not match"),
    ("path.chmod(0)", "unreadable"),
    ("path.open('ab').truncate(3_000_000)", "per-file limit"),
], ids=["missing", "malformed", "truncated", "unreadable", "oversized"])
def test_damaged_bodies_never_break_or_overstate_a_scan(
    action: str, note: str, site: Any, install_stub: Callable[[str, str], Path], tmp_path: Path, no_polling: None,
) -> None:
    if note == "unreadable" and os.getuid() == 0:
        pytest.skip("root can read everything")
    install_stub("ffuf", TAMPER.format(ffuf=FFUF, action=action))
    lab = LABS["varying_soft_404"]
    _, result = scan(tmp_path, site(lab).port, lab_words(lab, random.Random(7)))
    items = recorded(result)
    assert result.failures == [] and set(lab.real) <= set(items)
    # Sizes prove nothing on this site, so without bodies nothing is certain.
    assert {item["classification"] for item in items.values()} == {Classification.INCONCLUSIVE}
    assert all(note in item["body_note"] for item in items.values())
    assert not list((tmp_path / "ws").glob(f"{DIRECTORY_PREFIX}*"))


@needs_ffuf
def test_each_result_gets_its_own_body(site: Any, hermetic_path: Path, tmp_path: Path) -> None:
    """Titles and hashes land on the right word, for words that need escaping too."""

    assert FFUF is not None
    (hermetic_path / "ffuf").symlink_to(FFUF)
    names = ["a", "b.php", "c d", "é", "x%41"]
    real = {unquoted: (200, page(f"Page {i}", f"text {i}", i + 5), None)
            for i, unquoted in enumerate(["a", "b.php", "c d", "é", "xA"])}
    _, result = scan(tmp_path, site(Lab("own", lambda _w: (404, b"", None), real=real)).port, names)
    items = recorded(result)
    for i, name in enumerate(names):
        assert items[name]["title"] == f"Page {i}"
        assert items[name]["body_sha256"] == hashlib.sha256(page(f"Page {i}", f"text {i}", i + 5)).hexdigest()


@needs_ffuf
def test_disk_use_stays_within_the_limit(
    site: Any, hermetic_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Twice the default limit passes through the directory."""

    assert FFUF is not None
    (hermetic_path / "ffuf").symlink_to(FFUF)
    lab = Lab("bulk", lambda w: (200, w.encode() + b" filler" * 57_000, None), real={})
    peak, done = 0, threading.Event()

    def watch() -> None:
        nonlocal peak
        while not done.wait(0.005):
            used = 0
            for path in (tmp_path / "ws").glob(f"{DIRECTORY_PREFIX}*/*"):
                with suppress(OSError):
                    used += path.stat().st_size
            peak = max(peak, used)

    monkeypatch.setattr("reconx.runners.ffuf_runner.FfufRunner.build_command", _without_calibration())
    watcher = threading.Thread(target=watch)
    watcher.start()
    try:
        _, result = scan(tmp_path, site(lab).port, [f"w{i}" for i in range(340)])
    finally:
        done.set()
        watcher.join()
    items = recorded(result)
    assert len(items) == 340 and result.failures == []
    assert sum(item["length"] for item in items.values()) > 2 * body_capture.MAX_TOTAL_BYTES
    print(f"peak {peak / 1e6:.1f} MB")  # noqa: T201
    assert 0 < peak <= body_capture.MAX_TOTAL_BYTES
    assert not list((tmp_path / "ws").glob(f"{DIRECTORY_PREFIX}*"))


def _without_calibration() -> Any:
    from reconx.runners.ffuf_runner import FfufRunner

    original = FfufRunner.build_command
    return lambda self, target, **kw: original(self, target, **{**kw, "auto_calibrate": False})


@needs_ffuf
@pytest.mark.parametrize("how", ["SIGINT", "SIGTERM", "SIGHUP", "timeout"])
def test_interrupted_scan_leaves_no_bodies(
    how: str, site: Any, install_stub: Callable[[str, str], Path], hermetic_path: Path, tmp_path: Path
) -> None:
    """A real ReconX process with real ffuf, stopped while bodies are being captured."""

    assert FFUF is not None
    (hermetic_path / "ffuf").symlink_to(FFUF)

    def slow(word: str) -> tuple[int, bytes, str | None]:
        time.sleep(0.3)
        return 200, page(f"Page {word}", word, random.randint(5, 50)), None

    server = site(Lab("slow", slow, real={}))
    install_stub("nmap", STUB_NMAP.format(
        ports=f'<port protocol="tcp" portid="{server.port}"><state state="open"/><service name="http"/></port>'))
    words, ws = tmp_path / "words.txt", tmp_path / "ws"
    words.write_text("\n".join(f"w{i}" for i in range(20_000)))
    extra = ["--tool-timeout", "4"] if how == "timeout" else []
    process = subprocess.Popen(
        [sys.executable, "-m", "reconx.cli.main", "scan", "127.0.0.1", "--wordlist", str(words),
         "--output-dir", str(ws), *extra],
        cwd=Path(__file__).parent.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        # A background job inherits an ignored SIGINT, which Python would keep.
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    try:
        deadline = time.monotonic() + 15
        while len(server.hits) < 80 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(list(ws.glob(f"{DIRECTORY_PREFIX}*"))) == 1, "capture was not running"
        if how != "timeout":
            process.send_signal(getattr(signal, how))
        output, _ = process.communicate(timeout=20)
    finally:
        process.kill()
    assert not list(ws.glob(f"{DIRECTORY_PREFIX}*")), output.decode()
    hits = len(server.hits)
    time.sleep(0.5)
    assert len(server.hits) == hits, "ffuf is still running"
