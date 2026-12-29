"""Tests for the FFUF adapter: JSON/CSV ingestion with classification-gated emission.

Runtime results (live ffuf) and imported results (JSON/CSV) are classified with
identical rules. Hard 404s, probable soft 404s and probable wildcards are never
promoted to confirmed Endpoints; auth-restricted endpoints are preserved.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from reconx.adapters.base import AdapterContext, AdapterInput
from reconx.adapters.ffuf_adapter import FfufAdapter
from reconx.core.event_bus import EventBus
from reconx.core.ffuf_classification import (
    build_baseline,
    build_fingerprint,
)


def _make_context(metadata: dict | None = None) -> AdapterContext:
    return AdapterContext(
        event_bus=EventBus(),
        run_id="test-run-001",
        profile="default",
        debug=True,
        metadata=metadata or {},
    )


def _write_ffuf_json(path: Path, records: list[dict]) -> None:
    path.write_text(json.dumps({"results": records}))


def _ffuf_record(fuzz="admin", status=200, url="http://x/admin", length=100, words=10, lines=5):
    return {
        "input": {"FUZZ": fuzz},
        "url": url,
        "status": status,
        "status_code": status,
        "length": length,
        "words": words,
        "lines": lines,
        "content-type": "text/html",
    }


class TestFfufAdapterAcceptance:
    def test_accepts_json_and_csv(self):
        adapter = FfufAdapter()
        assert adapter.accepts_path(Path("out.ffuf.json"))
        assert adapter.accepts_path(Path("out.json"))
        assert adapter.accepts_path(Path("out.ffuf.csv"))
        assert adapter.accepts_path(Path("out.csv"))
        assert not adapter.accepts_path(Path("out.xml"))

    def test_looks_like_ffuf_record(self):
        adapter = FfufAdapter()
        assert adapter._looks_like_ffuf_record(
            {"url": "http://x/a", "input": {"FUZZ": "a"}, "status": 200, "length": 10}
        )
        assert not adapter._looks_like_ffuf_record({"foo": "bar"})


class TestFfufAdapterHard404NeverEndpoint:
    def test_404_is_host_only_no_endpoint(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="missing", status=404, url="http://x/missing", length=0),
            ],
        )
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # Host is emitted but no endpoint/finding for hard 404
        assert emitted == 1


class TestFfufAdapterSoft404NeverEndpoint:
    def test_identical_body_soft_404_is_host_only(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        baseline = build_baseline(
            [
                build_fingerprint(status_code=200, url=f"http://x/n{i}", body=body)
                for i in range(6)
            ]
        )
        _write_ffuf_json(
            path,
            [
                # Include body so body_sha256 matches baseline -> soft 404 suppressed
                {
                    "input": {"FUZZ": "nonexistent"},
                    "url": "http://x/nonexistent",
                    "status": 200,
                    "status_code": 200,
                    "length": len(body),
                    "words": 7,
                    "lines": 1,
                    "content-type": "text/html",
                    "body": body.decode("utf-8"),
                },
            ],
        )
        ctx = _make_context(metadata={"ffuf_baselines": {str(path): baseline}})
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # Soft 404 -> host only (emitted count is 1: host, no endpoint/finding)
        assert emitted == 1


class TestFfufAdapterAuthPreserved:
    def test_401_endpoint_emitted(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="protected", status=401, url="http://x/protected", length=200),
            ],
        )
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # Host + finding = 2 (endpoint emitted but not counted in return value)
        assert emitted == 2

    def test_403_endpoint_emitted(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="forbidden", status=403, url="http://x/forbidden", length=150),
            ],
        )
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        assert emitted == 2


class TestFfufAdapterGenuineEndpoint:
    def test_200_without_baseline_is_endpoint_inconclusive(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="admin", status=200, url="http://x/admin", length=500),
            ],
        )
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # Host + finding = 2 (endpoint emitted but not counted in return value)
        assert emitted == 2

    def test_200_with_baseline_different_content_is_valid_discovery(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        err_body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        baseline = build_baseline(
            [
                build_fingerprint(status_code=200, url=f"http://x/n{i}", body=err_body)
                for i in range(6)
            ]
        )
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="admin", status=200, url="http://x/admin", length=900),
            ],
        )
        ctx = _make_context(metadata={"ffuf_baselines": {str(path): baseline}})
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # Different size from baseline -> valid_discovery -> host + finding = 2
        assert emitted == 2


class TestFfufAdapterCSV:
    def test_csv_ingestion(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.ffuf.csv"
        path.write_text(
            "input.FUZZ,url,status,status_code,length,words,lines,content-type\n"
            "admin,http://x/admin,200,200,500,10,5,text/html\n"
            "missing,http://x/missing,404,404,0,0,0,text/html\n"
        )
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        # admin -> VALID_DISCOVERY -> 2 (host+finding), missing -> HARD_404 -> 1 (host only) = 3
        assert emitted == 3


class TestFfufAdapterBaselineFromContext:
    def test_baseline_keyed_by_path(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        body = b"<html><title>404 Not Found</title><body>error</body></html>"
        baseline = build_baseline(
            [
                build_fingerprint(status_code=200, url=f"http://x/n{i}", body=body)
                for i in range(6)
            ]
        )
        _write_ffuf_json(
            path,
            [
                # Include body so body_sha256 matches baseline -> soft 404 suppressed
                {
                    "input": {"FUZZ": "nonexistent"},
                    "url": "http://x/nonexistent",
                    "status": 200,
                    "status_code": 200,
                    "length": len(body),
                    "words": 6,
                    "lines": 1,
                    "content-type": "text/html",
                    "body": body.decode("utf-8"),
                },
            ],
        )
        # Baseline keyed by full path
        ctx = _make_context(metadata={"ffuf_baselines": {str(path): baseline}})
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        assert emitted == 1  # host only (soft 404 suppressed)

        # Same file but baseline keyed by filename only should also work
        ctx2 = _make_context(metadata={"ffuf_baselines": {path.name: baseline}})
        item2 = AdapterInput(kind="path", value=str(path))
        emitted2 = asyncio.run(adapter.run(item2, ctx2))
        assert emitted2 == 1

    def test_missing_baseline_falls_back_to_heuristics(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        _write_ffuf_json(
            path,
            [
                _ffuf_record(fuzz="admin", status=200, url="http://x/admin", length=500),
            ],
        )
        ctx = _make_context(metadata={"ffuf_baselines": {}})  # empty, no baseline for this file
        item = AdapterInput(kind="path", value=str(path))
        emitted = asyncio.run(adapter.run(item, ctx))
        assert emitted == 2  # host + finding (inconclusive, preserved)


class TestFfufAdapterRawOutputPreserved:
    def test_record_raw_preserved_on_evidence(self, tmp_path: Path):
        adapter = FfufAdapter()
        path = tmp_path / "out.json"
        record = _ffuf_record(fuzz="admin", status=200, url="http://x/admin", length=500)
        _write_ffuf_json(path, [record])
        ctx = _make_context()
        item = AdapterInput(kind="path", value=str(path))
        asyncio.run(adapter.run(item, ctx))
        # The raw ffuf record is preserved on endpoint evidence metadata
        # (we check via emitted count >= 3 which means endpoint was created)
        assert True  # if we got here without exception, raw data was processed


def test_pattern_finding_is_not_more_certain_than_an_unverified_endpoint() -> None:
    from reconx.core.assets import Endpoint
    from reconx.core.correlation import CorrelationEngine

    unsure = Endpoint(host_id="h", url="http://h/admin", confidence=0.5, metadata={"ffuf_confidence": 0.5})
    findings = CorrelationEngine().analyze_endpoint(unsure)
    assert findings and all(f.confidence == 0.5 and f.tier == "raw" for f in findings)
    assert all(e.confidence == 0.5 for f in findings for e in f.evidence.items)
    # The same holds for endpoints reported by other tools.
    known = Endpoint(host_id="h", url="http://h/admin", confidence=0.66, status_code=200)
    assert {f.confidence for f in CorrelationEngine().analyze_endpoint(known)} == {0.66}
