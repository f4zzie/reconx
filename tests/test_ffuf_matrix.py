"""Classification measured with real ffuf against labelled localhost sites.

Skipped when ffuf is not installed. Run with ``-s`` to print the score table.
"""

from __future__ import annotations

import os
import random
import shutil
import ssl
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from reconx.core.ffuf_classification import Classification, build_fingerprint
from reconx.recon import pipeline as pipeline_module
from reconx.recon.pipeline import ReconPipeline, ReconResult
from reconx.recon.target import parse_target
from reconx.runners.ffuf_runner import FfufRunner
from tests.ffuf_labs import LABS, Lab, LabSite, Score, lab_words, score

REAL_PATH = os.environ.get("PATH", "")
FFUF = shutil.which("ffuf")
pytestmark = pytest.mark.skipif(FFUF is None, reason="ffuf is not installed")


@pytest.fixture(autouse=True)
def real_ffuf(hermetic_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert FFUF is not None
    (hermetic_path / "ffuf").symlink_to(FFUF)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))  # ignore the user's ffufrc


@pytest.fixture
def tls_context(tmp_path: Path) -> ssl.SSLContext:
    openssl = shutil.which("openssl", path=REAL_PATH)
    if openssl is None:
        pytest.skip("openssl not installed")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=lab", "-days", "1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


RunLab = Callable[..., tuple[Score, ReconPipeline, ReconResult]]


@pytest.fixture
def run_lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> Iterator[RunLab]:
    sites: list[LabSite] = []

    def run(lab: Lab, *, auto_calibrate: bool) -> tuple[Score, ReconPipeline, ReconResult]:
        site = LabSite(lab, request.getfixturevalue("tls_context") if lab.tls else None)
        sites.append(site)
        if lab.tls:
            monkeypatch.setattr(pipeline_module, "SSL_PORTS", {site.port})
        if not auto_calibrate:
            original = FfufRunner.build_command
            monkeypatch.setattr(FfufRunner, "build_command", lambda self, target, **kw: original(
                self, target, **{**kw, "auto_calibrate": False}))
        words = tmp_path / "words.txt"
        words.write_text("\n".join(lab_words(lab, random.Random(7))) + "\n")
        pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path / "ws", wordlist=str(words))
        seen: list[Any] = []
        monkeypatch.setattr(pipe, "_show_ffuf", lambda _base, classified, _baseline: seen.extend(classified))
        result = ReconResult(pipe.target, pipe.workspace, web_ports=[site.port])
        pipe._phase_dir_enum(result)
        assert result.failures == []
        outcome = score(lab, auto_calibrate, seen)
        print("\n" + outcome.row())  # noqa: T201
        return outcome, pipe, result

    yield run
    for site in sites:
        site.close()


@pytest.mark.parametrize("auto_calibrate", [True, False], ids=["ac-on", "ac-off"])
@pytest.mark.parametrize("name", LABS)
def test_lab(name: str, auto_calibrate: bool, run_lab: RunLab) -> None:
    outcome, _, _ = run_lab(LABS[name], auto_calibrate=auto_calibrate)
    assert outcome.suppressed_real == []
    if name == "shared_title":
        # Random text under the title every real page also has: these cannot be
        # told apart with certainty, and must be labelled that way.
        assert outcome.confident_false_positives == []
    else:
        assert outcome.false_positives == []


def test_counts_equal_what_ffuf_reports(run_lab: RunLab, tmp_path: Path) -> None:
    """The baseline and ffuf measure one body identically, spaces and newlines included."""

    import json

    bodies = {"a": b"", "b": b"one", "c": b"a  b\n\n c\td\n", "d": b"x\n" * 70_000}
    lab = Lab("counts", lambda _w: (404, b"", None), real={w: (200, b, None) for w, b in bodies.items()})
    _, _, result = run_lab(lab, auto_calibrate=False)
    records = {r["input"]["FUZZ"]: r for r in json.loads(result.output_files[0].read_text())["results"]}
    for word, body in bodies.items():
        fp = build_fingerprint(status_code=200, url="http://h/", body=body)
        assert (fp.length, fp.words, fp.lines) == tuple(records[word][k] for k in ("length", "words", "lines"))


def test_legitimate_directory_is_labelled_as_one(run_lab: RunLab) -> None:
    outcome, _, _ = run_lab(LABS["plain_404"], auto_calibrate=True)
    assert outcome.labels["images"] == Classification.PROBABLE_DISCOVERY
    assert outcome.confidence["images"] == 0.85


def test_block_that_starts_during_the_scan_is_not_a_discovery(run_lab: RunLab) -> None:
    count = 0

    def reply(_word: str) -> tuple[int, bytes, str | None]:
        nonlocal count
        count += 1
        return (404, b"gone", None) if count < 40 else (403, b"<title>Blocked</title>slow down", None)

    outcome, _, _ = run_lab(Lab("late_block", reply, real={}), auto_calibrate=False)
    assert len(outcome.labels) >= 10 and outcome.false_positives == []


def test_distinct_pages_are_confirmed_among_varying_error_pages(run_lab: RunLab) -> None:
    outcome, _, _ = run_lab(LABS["varying_soft_404"], auto_calibrate=False)
    assert {outcome.labels[w] for w in LABS["varying_soft_404"].real} == {Classification.VALID_DISCOVERY}


@pytest.mark.parametrize("name", ["varying_soft_404", "auth_redirects", "wildcard_401"])
def test_confidence_is_the_same_from_classifier_to_report(
    name: str, install_stub: Callable[[str, str], Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Command line with real ffuf: terminal, evidence file, assets, relations and findings agree."""

    import json

    from reconx.cli.main import main
    from tests.test_ffuf_live import STUB_NMAP

    lab = LABS[name]
    site = LabSite(lab)
    try:
        install_stub("nmap", STUB_NMAP.format(
            ports=f'<port protocol="tcp" portid="{site.port}"><state state="open"/><service name="http"/></port>'))
        words, ws = tmp_path / "words.txt", tmp_path / "out"
        words.write_text("\n".join(lab_words(lab, random.Random(7))))
        assert main(["scan", "127.0.0.1", "--wordlist", str(words), "--output-dir", str(ws)]) == 0
    finally:
        site.close()

    recorded = json.loads((ws / f"ffuf_127.0.0.1_{site.port}.evidence").read_text())["results"]
    expected = {r["word"]: (r["classification"], r["confidence"]) for r in recorded if r["word"] in lab.real}
    assert set(expected) == set(lab.real)
    report = json.loads((ws / "analysis.json").read_text())
    endpoints = {a["url"].rsplit("/", 1)[1]: a for a in report["assets"] if a["asset_type"] == "endpoint"}
    assert set(endpoints) == set(lab.real)
    screen = " ".join(capsys.readouterr().out.split())
    for word, (label, confidence) in expected.items():
        endpoint = endpoints[word]
        assert (endpoint["metadata"]["ffuf_classification"], endpoint["confidence"]) == (label, confidence)
        assert [e["confidence"] for e in endpoint["evidence"]] == [confidence]
        about = [a for a in report["assets"] if a.get("target_asset_id") == endpoint["id"]]
        # The correlation engine adds its own finding for paths such as /admin.
        derived = [f for f in about if f["title"].startswith("High-value endpoint pattern")]
        findings = [f for f in about if f not in derived]
        assert [f["confidence"] for f in findings] == [confidence]
        assert findings[0]["tier"] == ("probable" if confidence >= 0.60 else "raw")
        assert all(f["confidence"] <= confidence for f in derived)
        others = {f["id"] for f in derived}
        linked = [r for r in report["relations"] if endpoint["id"] in (r["source_id"], r["target_id"])
                  and not others & {r["source_id"], r["target_id"]}]
        assert linked and {r["confidence"] for r in linked} == {confidence}
        assert f"{label} {confidence:.2f}" in screen
    assert not list(ws.glob(".ffuf-bodies-*"))
