"""What findings claim, how certain they are, and that both stay put."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.config.settings import Settings
from reconx.core.assets import (
    CONFIRMED,
    OBSERVATION,
    POTENTIAL_EXPOSURE,
    UNVERIFIED_INTELLIGENCE,
    BaseAsset,
    Endpoint,
    Finding,
    Service,
    asset_from_dict,
)
from reconx.core.correlation import CorrelationEngine, CVEProvider
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.orchestrator import Orchestrator, RunSummary
from reconx.core.relations import Relation
from reconx.enrichment.cve_enrichment import CVEEnrichmentPipeline
from tests.test_cve_intelligence import NGINX, nmap_xml

SAMPLES = Path(__file__).parent.parent / "samples"
DIRECT = {"verification": "direct"}


def make(tmp_path: Path, name: str = "t.db", **kwargs: Any) -> Orchestrator:
    settings = Settings()
    settings.storage.db_path = str(tmp_path / name)
    settings.ui.enabled = False
    return Orchestrator(settings=settings, **kwargs)


def run(orchestrator: Orchestrator, inputs: list[Path], out: Path) -> tuple[RunSummary, dict[str, Any]]:
    summary = orchestrator.ingest_sync(inputs=list(inputs), output_path=out, enable_console=False)
    return summary, json.loads(out.read_text())


def httpx_file(path: Path, *records: dict[str, Any]) -> Path:
    path.write_text("\n".join(json.dumps(record) for record in records))
    return path


def report_for(tmp_path: Path, *records: dict[str, Any]) -> dict[str, Any]:
    orchestrator = make(tmp_path)
    try:
        return run(orchestrator, [httpx_file(tmp_path / "httpx.jsonl", *records)], tmp_path / "out.json")[1]
    finally:
        orchestrator.close()


def findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for a in report["assets"] if a["asset_type"] == "finding"]


def without_times(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: without_times(v) for k, v in value.items() if k not in {"first_seen", "last_seen", "timestamp"}}
    return [without_times(v) for v in value] if isinstance(value, list) else value


def graph(report: dict[str, Any]) -> list[str]:
    return sorted(json.dumps(without_times(item), sort_keys=True) for item in report["assets"] + report["relations"])


# ── HTTP status ─────────────────────────────────────────────────────


@pytest.mark.parametrize("path", ["/.env", "/.git/", "/backup", "/dump.sql", "/config.php", "/admin", "/login"])
@pytest.mark.parametrize("status", [400, 404, 405, 410, 429, 500, 503])
def test_absent_paths_produce_no_finding(tmp_path: Path, path: str, status: int) -> None:
    report = report_for(tmp_path, {"url": f"http://10.0.0.1{path}", "status_code": status, "content_length": 50})
    assert findings(report) == []
    # The observation itself is kept.
    assert [a["status_code"] for a in report["assets"] if a["asset_type"] == "endpoint"] == [status]


@pytest.mark.parametrize("path", ["/.env", "/admin", "/login"])
@pytest.mark.parametrize("status", [401, 403])
def test_refused_access_is_an_observation(tmp_path: Path, path: str, status: int) -> None:
    report = report_for(tmp_path, {"url": f"http://10.0.0.1{path}", "status_code": status})
    (finding,) = findings(report)
    assert (finding["status"], finding["severity"], finding["category"]) == (OBSERVATION, "info", "discovery")
    assert f"HTTP {status} refuses access" in finding["reasoning"]
    assert not {"vulnerability", "priority"} & set(finding["tags"])
    assert not [r for r in report["relations"] if r["relation_type"] == "vulnerable_to"]


@pytest.mark.parametrize(
    ("record", "status", "severity"),
    [
        ({"url": "/.env", "status_code": 200, "content_length": 90}, POTENTIAL_EXPOSURE, "high"),
        ({"url": "/.env", "status_code": 200, "content_type": "text/plain"}, POTENTIAL_EXPOSURE, "high"),
        ({"url": "/.git/", "status_code": 200, "content_type": "text/html"}, POTENTIAL_EXPOSURE, "high"),
        ({"url": "/admin", "status_code": 200, "content_type": "text/html"}, POTENTIAL_EXPOSURE, "medium"),
        ({"url": "/login", "status_code": 200}, OBSERVATION, "info"),
        ({"url": "/admin", "status_code": 302}, OBSERVATION, "info"),
        ({"url": "/backup", "status_code": 301}, UNVERIFIED_INTELLIGENCE, "low"),
        # A page instead of the file, a script that ran, and nothing but a name.
        ({"url": "/.env", "status_code": 200, "content_type": "text/html"}, UNVERIFIED_INTELLIGENCE, "low"),
        ({"url": "/config.php", "status_code": 200}, UNVERIFIED_INTELLIGENCE, "low"),
        ({"url": "/.env"}, UNVERIFIED_INTELLIGENCE, "low"),
    ],
)
def test_successful_responses_are_not_confirmed(
    tmp_path: Path, record: dict[str, Any], status: str, severity: str
) -> None:
    report = report_for(tmp_path, {**record, "url": f"http://10.0.0.1{record['url']}"})
    (finding,) = findings(report)
    assert (finding["status"], finding["severity"]) == (status, severity)
    assert finding["tier"] != "validated" and finding["reasoning"]


@pytest.mark.parametrize("record", [{"status_code": 204}, {"status_code": 200, "content_length": 0}])
def test_empty_answer_exposes_nothing(tmp_path: Path, record: dict[str, Any]) -> None:
    assert findings(report_for(tmp_path, {"url": "http://10.0.0.1/.env", **record})) == []


def test_disagreeing_responses_are_unverified_in_any_order(tmp_path: Path) -> None:
    ok = {"url": "http://10.0.0.1/.env", "status_code": 200}
    gone = {"url": "http://10.0.0.1/.env", "status_code": 404}
    results = []
    for number, records in enumerate([(ok, gone), (gone, ok)]):
        (tmp_path / str(number)).mkdir()
        (finding,) = findings(report_for(tmp_path / str(number), *records))
        assert finding["status"] == UNVERIFIED_INTELLIGENCE
        assert "disagree (HTTP 200 and HTTP 404)" in finding["reasoning"]
        results.append((finding["id"], finding["confidence"], finding["severity"]))
    assert results[0] == results[1]


def test_uncertain_ffuf_result_stays_unverified() -> None:
    endpoint = Endpoint(host_id="h", url="http://h/.env", status_code=200, confidence=0.5,
                        metadata={"ffuf_classification": "inconclusive", "ffuf_confidence": 0.5})
    (finding,) = CorrelationEngine().analyze_endpoint(endpoint)
    assert (finding.status, finding.severity, finding.tier) == (UNVERIFIED_INTELLIGENCE, "low", "raw")


# ── Confirmation needs proof ────────────────────────────────────────


def cve_finding(**kwargs: Any) -> Finding:
    values: dict[str, Any] = {"target_asset_id": "s", "title": "t", "category": "cve", "cve_ids": ["CVE-2023-44487"]}
    return Finding(**{**values, **kwargs})


def evidence(source: str, confidence: float = 0.95, **kwargs: Any) -> Evidence:
    return Evidence(source=source, raw={"from": source}, confidence=confidence, **kwargs)


def test_claimed_confirmation_without_proof_is_refused() -> None:
    assert cve_finding(status=CONFIRMED).status == UNVERIFIED_INTELLIGENCE
    exposure = Finding(target_asset_id="e", title="t", category="exposure", status=CONFIRMED)
    assert exposure.status == POTENTIAL_EXPOSURE
    assert cve_finding(status="certain").status == UNVERIFIED_INTELLIGENCE
    assert cve_finding(status=CONFIRMED, evidence=EvidenceBag([evidence("x", metadata=DIRECT)])).status == CONFIRMED


def test_product_version_match_never_becomes_confirmed() -> None:
    service = Service(host_id="h", name="http", product="nginx", version="1.24.0", confidence=1.0)
    (finding,) = CVEEnrichmentPipeline(CVEProvider.load()).enrich_service(service).findings
    assert finding.status == UNVERIFIED_INTELLIGENCE
    # Not even when several tools repeat the version with full confidence.
    for source in ("a", "b", "c"):
        finding.merge_from(cve_finding(
            target_asset_id=service.id, title=finding.title, evidence=EvidenceBag([evidence(source, 1.0)])))
    assert finding.confidence >= 0.85 and finding.evidence.source_count() >= 2
    CorrelationEngine().correlate_findings([finding], [], [], [service])
    assert (finding.status, finding.tier) == (UNVERIFIED_INTELLIGENCE, "probable")
    assert not {"vulnerability", "priority"} & finding.tags


def test_direct_evidence_confirms_and_explains() -> None:
    finding = cve_finding(reasoning="version only", evidence=EvidenceBag([evidence("version")]))
    finding.merge_from(cve_finding(status=CONFIRMED, reasoning="flaw observed",
                                   evidence=EvidenceBag([evidence("check", metadata=DIRECT)])))
    assert (finding.status, finding.reasoning) == (CONFIRMED, "flaw observed")
    CorrelationEngine().correlate_findings([finding], [], [], [])
    assert finding.tier == "validated" and "vulnerability" in finding.tags


def test_status_survives_storage_and_old_records_are_unverified() -> None:
    confirmed = cve_finding(status=CONFIRMED, evidence=EvidenceBag([evidence("check", metadata=DIRECT)]))
    stored = confirmed.to_dict()
    restored = asset_from_dict(stored)
    assert isinstance(restored, Finding) and restored.status == CONFIRMED
    del stored["status"]
    old = asset_from_dict(stored)
    assert isinstance(old, Finding) and old.status == UNVERIFIED_INTELLIGENCE


class ReportingAdapter(BaseAdapter):
    """Reports one endpoint with one finding, as an adapter with a real check would."""

    name = "nmap"

    def __init__(self, finding_values: dict[str, Any]) -> None:
        self.values = finding_values

    def accepts_path(self, path: Path) -> bool:
        return True

    async def run(self, item: AdapterInput, context: AdapterContext) -> int:
        endpoint = Endpoint(host_id="h", url="http://10.0.0.1/x", status_code=200, confidence=0.9)
        await self.emit(context, endpoint)
        await self.emit(context, Finding(target_asset_id=endpoint.id, title="t", **self.values))
        return 2


@pytest.mark.parametrize("proof", [True, False])
def test_only_confirmed_findings_make_an_asset_vulnerable(tmp_path: Path, proof: bool) -> None:
    bag = EvidenceBag([evidence("check", metadata=DIRECT if proof else {})])
    adapter = ReportingAdapter({"status": CONFIRMED, "category": "exposure", "evidence": bag})
    orchestrator = make(tmp_path, adapters=[adapter])
    try:
        (tmp_path / "in.xml").write_text("<nmaprun/>")
        summary, report = run(orchestrator, [tmp_path / "in.xml"], tmp_path / "out.json")
    finally:
        orchestrator.close()
    kinds = {r["relation_type"] for r in report["relations"]}
    assert kinds == ({"observed_on", "vulnerable_to"} if proof else {"observed_on"})
    assert summary.finding_counts_by_status[CONFIRMED] == int(proof)


# ── Idempotence ─────────────────────────────────────────────────────


def test_repeated_correlation_does_not_raise_confidence() -> None:
    finding = Finding(target_asset_id="x", title="t", confidence=0.51,
                      evidence=EvidenceBag([evidence("a", 0.2), evidence("b", 0.2)]))
    engine, start = CorrelationEngine(), finding.confidence
    seen = []
    for _ in range(4):
        engine.correlate_findings([finding], [], [], [])
        seen.append((finding.confidence, finding.tier, finding.status, sorted(finding.tags)))
    assert start == 0.51  # used to climb to 0.81
    assert seen == [seen[0]] * 4 and seen[0][0] == start


def test_repeated_finalisation_changes_nothing(tmp_path: Path) -> None:
    orchestrator = make(tmp_path)
    try:
        inputs = [SAMPLES / "nmap_scan.xml", SAMPLES / "httpx_output.jsonl"]
        summary, first = run(orchestrator, inputs, tmp_path / "1.json")
        assert summary.asset_counts["finding"] > 5
        for _ in range(3):
            asyncio.run(orchestrator._finalize_correlation())
        orchestrator.storage.export_json(tmp_path / "2.json")
        second = json.loads((tmp_path / "2.json").read_text())
        # Identical including every timestamp: nothing was written again.
        assert second["assets"] == first["assets"] and second["relations"] == first["relations"]
        # The same files a second time, in the same engine and database.
        _, third = run(orchestrator, inputs, tmp_path / "3.json")
        assert graph(third) == graph(first)
    finally:
        orchestrator.close()


def test_new_run_on_an_old_database_gives_the_same_graph(tmp_path: Path) -> None:
    reports = []
    for number in range(3):
        orchestrator = make(tmp_path)
        try:
            reports.append(run(orchestrator, [SAMPLES / "nmap_scan.xml", SAMPLES / "httpx_output.jsonl"],
                               tmp_path / f"{number}.json")[1])
        finally:
            orchestrator.close()
    assert graph(reports[0]) == graph(reports[1]) == graph(reports[2])


def test_unsupported_findings_of_an_earlier_run_are_dropped(tmp_path: Path) -> None:
    """A database from an older version holds matches outside the affected range."""

    xml = nmap_xml(tmp_path / "scan.xml", NGINX)
    orchestrator = make(tmp_path)
    try:
        _, report = run(orchestrator, [xml], tmp_path / "1.json")
        service = next(a["id"] for a in report["assets"] if a["asset_type"] == "service")
        old = cve_finding(target_asset_id=service, title="Potential vulnerable component: CVE-2024-24989",
                          cve_ids=["CVE-2024-24989"],
                          evidence=EvidenceBag([evidence("correlation.cve-enrichment", 0.35)]))
        imported = cve_finding(target_asset_id=service, title="kept", evidence=EvidenceBag([evidence("other-tool")]))
        elsewhere = cve_finding(target_asset_id="not-in-this-run",
                                evidence=EvidenceBag([evidence("correlation.cve-enrichment")]))
        orchestrator.storage.upsert_assets([old, imported, elsewhere])
        orchestrator.storage.upsert_relations(
            [Relation(source_id=service, relation_type="vulnerable_to", target_id=f.id) for f in (old, imported)])
    finally:
        orchestrator.close()
    orchestrator = make(tmp_path)
    try:
        _, report = run(orchestrator, [xml], tmp_path / "2.json")
    finally:
        orchestrator.close()
    ids = {f["id"] for f in findings(report)}
    assert old.id not in ids and {imported.id, elsewhere.id} <= ids
    assert "vulnerable_to" not in {r["relation_type"] for r in report["relations"]}


# ── Confidence and provenance ───────────────────────────────────────


def test_dependent_findings_are_not_more_certain_than_their_asset(tmp_path: Path) -> None:
    orchestrator = make(tmp_path)
    try:
        _, report = run(orchestrator, [SAMPLES / "nmap_scan.xml", SAMPLES / "httpx_output.jsonl"], tmp_path / "o.json")
    finally:
        orchestrator.close()
    assets: dict[str, dict[str, Any]] = {a["id"]: a for a in report["assets"]}
    relations = {r["source_id"]: r for r in report["relations"] if r["relation_type"] == "observed_on"}
    assert len(findings(report)) > 5
    for finding in findings(report):
        target = assets[finding["target_asset_id"]]
        assert finding["confidence"] <= target["confidence"]
        assert finding["status"] != CONFIRMED and finding["tier"] != "validated" and finding["reasoning"]
        assert relations[finding["id"]]["confidence"] == finding["confidence"]
        # Each finding points at the untouched scanner records it rests on.
        for item in finding["evidence"]:
            assert item["raw"]["observed_by"]
            assert {ref["fingerprint"] for ref in item["raw"]["observed_by"]} == {
                e["fingerprint"] for e in target["evidence"]}


def test_one_source_repeating_itself_adds_no_confidence() -> None:
    finding = Finding(target_asset_id="x", title="t", confidence=0.4, evidence=EvidenceBag([evidence("a", 0.5)]))
    start = finding.confidence
    for number in range(5):
        finding.add_evidence(Evidence(source="a", raw={"n": number}, confidence=0.5))
    assert finding.confidence == start
    finding.add_evidence(evidence("b", 0.5))
    assert finding.confidence > start


def test_server_header_does_not_repeat_the_cves_of_a_port(tmp_path: Path) -> None:
    orchestrator = make(tmp_path)
    try:
        header = httpx_file(tmp_path / "h.jsonl", {"url": "http://127.0.0.1/", "webserver": "nginx/1.24.0",
                                                   "status_code": 200})
        _, both = run(orchestrator, [nmap_xml(tmp_path / "scan.xml", NGINX), header], tmp_path / "o.json")
    finally:
        orchestrator.close()
    assert len(findings(both)) == 1
    # Both tools describe the one service of this port, each in its own words.
    [service] = [a for a in both["assets"] if a["asset_type"] == "service"]
    assert {o["source"]: o["product"] for o in service["observations"]} == {"nmap": "nginx", "http": "nginx/1.24.0"}
    # On its own, the header is reported.
    (tmp_path / "alone").mkdir()
    alone = report_for(tmp_path / "alone", {"url": "http://127.0.0.1/", "webserver": "nginx/1.24.0"})
    assert [f["cve_ids"] for f in findings(alone)] == [["CVE-2023-44487"]]


# ── Terminal ────────────────────────────────────────────────────────


@pytest.mark.parametrize("rich", [True, False])
def test_live_scan_prints_status_and_reason(
    rich: bool, install_stub: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from reconx.cli.main import main
    from tests.test_ffuf_live import STUB_NMAP

    if not rich:
        monkeypatch.setattr("reconx.cli.main.HAS_RICH", False)
        monkeypatch.setattr("reconx.ui.console.HAS_RICH", False)

    install_stub("nmap", STUB_NMAP.format(
        ports=f'<port protocol="tcp" portid="9"><state state="open"/>{NGINX}</port>'))
    assert main(["scan", "127.0.0.1", "--no-ffuf", "--output-dir", str(tmp_path / "ws")]) == 0
    screen = " ".join(capsys.readouterr().out.split())
    assert "Confirmed: 0" in screen and "Unverified intelligence: 1" in screen
    assert "Unverified intelligence HIGH 0.67 CVE-2023-44487 may affect nginx 1.24.0 on 127.0.0.1:9 http" in screen
    assert "the flaw itself was not tested" in screen


def test_text_summary_counts_by_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from reconx.cli.main import main

    monkeypatch.setenv("RECONX_STORAGE__DB_PATH", str(tmp_path / "x.db"))
    path = httpx_file(tmp_path / "h.jsonl", {"url": "http://10.0.0.1/.env", "status_code": 200},
                      {"url": "http://10.0.0.1/admin", "status_code": 403})
    assert main(["ingest", str(path), "--no-console", "--text", "--output", "none"]) == 0
    screen = " ".join(capsys.readouterr().out.split())
    assert "Confirmed: 0, Potential exposure: 1, Unverified intelligence: 0, Observation: 1" in screen


def test_scanner_text_cannot_style_the_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    from reconx.ui.console import ConsoleRenderer

    finding = cve_finding(title="[bold]x[/nope]", reasoning="\x1b[2Jwiped [red]no[/]", tier="probable")
    renderer = ConsoleRenderer()
    renderer._print_finding(finding)
    renderer.print_findings_summary([(finding, "http://h/[/x]")])
    screen = capsys.readouterr().out
    assert "\x1b[2J" not in screen and screen.count("[bold]x[/nope]") == 2 and "http://h/[/x]" in screen


def test_ffuf_findings_state_what_they_claim(tmp_path: Path) -> None:
    from reconx.adapters.ffuf_adapter import FfufAdapter
    from tests.test_ffuf_adapter import _ffuf_record, _make_context, _write_ffuf_json

    seen: list[BaseAsset] = []

    async def collect(path: Path) -> None:
        context = _make_context()

        async def keep(event: Any) -> None:
            seen.append(event.payload)

        context.event_bus.subscribe("asset.finding", keep)
        context.event_bus.subscribe("relation.created", keep)
        await FfufAdapter().run(AdapterInput(kind="path", value=str(path)), context)

    path = tmp_path / "out.json"
    _write_ffuf_json(path, [
        _ffuf_record(fuzz="a", status=200, url="http://x/a", length=500),
        _ffuf_record(fuzz="b", status=403, url="http://x/b", length=50),
    ])
    asyncio.run(collect(path))
    found = [item for item in seen if isinstance(item, Finding)]
    assert [f.status for f in found] == [UNVERIFIED_INTELLIGENCE, OBSERVATION]
    assert {f.category for f in found} == {"discovery"}
    assert not [r for r in seen if getattr(r, "relation_type", None) == "vulnerable_to"]
