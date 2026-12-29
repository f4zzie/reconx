"""CVE dataset, CPE parsing, product identification and version ranges.

The CVE facts used here are the published ones: NVD records retrieved on
2026-12-28, compared with the advisories of nginx, Apache Tomcat, OpenSSH,
PostgreSQL and OpenSSL. Datasets made up for a test use the id CVE-1999-00000.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from reconx.config.settings import Settings
from reconx.core.assets import Service
from reconx.core.correlation import CVEProvider
from reconx.core.orchestrator import Orchestrator, RunSummary
from reconx.enrichment.cpe import parse_cpe
from reconx.enrichment.cpe_generator import generate_cpe_candidates
from reconx.enrichment.cve_enrichment import CVEEnrichmentPipeline, EnrichmentResult
from reconx.enrichment.dataset import DatasetError, load_dataset
from reconx.enrichment.versions import Version, read_version

ROOT = Path(__file__).parent.parent


@pytest.fixture(scope="module")
def bundled() -> CVEProvider:
    provider = CVEProvider.load()
    assert provider.problem is None
    return provider


def enrich(provider: CVEProvider, product: str | None, version: str | None = None, **extra: Any) -> EnrichmentResult:
    service = Service(host_id="h", name="svc", product=product, version=version, confidence=0.75, **extra)
    return CVEEnrichmentPipeline(provider).enrich_service(service)


def cves(provider: CVEProvider, product: str | None, version: str | None = None, **extra: Any) -> set[str]:
    return {cve for f in enrich(provider, product, version, **extra).findings for cve in f.cve_ids}


# ── Dataset ─────────────────────────────────────────────────────────


def nmap_xml(path: Path, service: str) -> Path:
    path.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="80"><state state="open"/>{service}</port></ports></host></nmaprun>'
    )
    return path


NGINX = (
    '<service name="http" product="nginx" version="1.24.0" method="probed">'
    '<cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe></service>'
)


def ingest(tmp_path: Path, inputs: list[Path], dataset: str = "") -> tuple[RunSummary, dict[str, Any]]:
    settings = Settings()
    settings.storage.db_path = str(tmp_path / "t.db")
    settings.correlation.cve_dataset_path = dataset
    settings.ui.enabled = False
    orchestrator = Orchestrator(settings=settings)
    try:
        summary = orchestrator.ingest_sync(
            inputs=list(inputs), output_path=tmp_path / "out.json", enable_console=False)
    finally:
        orchestrator.close()
    return summary, json.loads((tmp_path / "out.json").read_text())


@pytest.mark.parametrize("cwd", ["repository", "elsewhere"])
def test_command_line_finds_the_dataset_from_any_directory(cwd: str, tmp_path: Path) -> None:
    xml = nmap_xml(tmp_path / "scan.xml", NGINX)
    (tmp_path / "elsewhere").mkdir()
    env = {**os.environ, "PYTHONPATH": str(ROOT), "RECONX_STORAGE__DB_PATH": str(tmp_path / "x.db")}
    done = subprocess.run(
        [sys.executable, "-m", "reconx.cli.main", "ingest", str(xml), "--no-console",
         "--output-path", str(tmp_path / "out.json")],
        cwd=ROOT if cwd == "repository" else tmp_path / cwd, env=env, capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert "WARNING" not in done.stderr
    assert "CVE-2023-44487" in (tmp_path / "out.json").read_text()


def test_live_scan_uses_the_bundled_dataset(
    install_stub: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from reconx.cli.main import main
    from tests.test_ffuf_live import STUB_NMAP

    port = f'<port protocol="tcp" portid="9"><state state="open"/>{NGINX}</port>'
    install_stub("nmap", STUB_NMAP.format(ports=port))
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "127.0.0.1", "--no-ffuf", "--output-dir", str(tmp_path / "ws")]) == 0
    assert "CVE-2023-44487" in (tmp_path / "ws" / "analysis.json").read_text()
    assert "CVE enrichment did not run" not in capsys.readouterr().err


def test_dataset_is_declared_as_package_data() -> None:
    import tomllib

    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert config["tool"]["setuptools"]["package-data"] == {"reconx": ["data/*.json"]}
    # The sample is the same file, so the two cannot drift apart.
    assert (ROOT / "samples/cve_dataset.json").read_bytes() == (ROOT / "reconx/data/cve_dataset.json").read_bytes()


def test_missing_dataset_is_reported_and_the_run_continues(tmp_path: Path) -> None:
    xml = nmap_xml(tmp_path / "scan.xml", NGINX)
    summary, report = ingest(tmp_path, [xml], dataset=str(tmp_path / "nowhere.json"))
    assert len(summary.warnings) == 1
    assert "CVE enrichment did not run" in summary.warnings[0] and "nowhere.json" in summary.warnings[0]
    assert summary.to_dict()["warnings"] == summary.warnings
    assert "not found" in json.loads(report["runs"][0]["metadata_json"])["warnings"][0]
    assert any(a["asset_type"] == "service" for a in report["assets"])
    assert not any(a["asset_type"] == "finding" for a in report["assets"])


def test_warning_reaches_the_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from reconx.cli.main import main

    monkeypatch.setenv("RECONX_CORRELATION__CVE_DATASET_PATH", str(tmp_path / "nowhere.json"))
    monkeypatch.setenv("RECONX_STORAGE__DB_PATH", str(tmp_path / "x.db"))
    xml = nmap_xml(tmp_path / "scan.xml", NGINX)
    assert main(["ingest", str(xml), "--no-console", "--output", "none"]) == 0
    assert "WARNING: CVE enrichment did not run: CVE dataset not found" in capsys.readouterr().err


def made_up(**changes: Any) -> dict[str, Any]:
    record = {
        "cve_id": "CVE-1999-00000", "severity": "high", "description": "made up",
        "cvss": {"score": 7.5, "vector": "-", "source": "test"}, "references": ["https://example.test/"],
        "affected": [{"vendor": "v", "product": "p", "ranges": [{"version_end_excluding": "2.0"}]}],
    }
    record.update(changes)
    return {"schema_version": 2, "source": "test", "retrieved": "2026-01-01", "records": [record]}


def with_range(**boundaries: str) -> dict[str, Any]:
    return made_up(affected=[{"vendor": "v", "product": "p", "ranges": [boundaries]}])


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{not json", "not valid JSON"),
        ("", "not valid JSON"),
        (json.dumps([{"cve_id": "CVE-2023-44487", "product": "nginx", "version_pattern": "1.*"}]), "old list format"),
        (json.dumps({**made_up(), "schema_version": 1}), "schema_version 1"),
        (json.dumps({**made_up(), "records": []}), "non-empty"),
        (json.dumps({**made_up(), "retrieved": "today"}), "retrieved"),
        (json.dumps({**made_up(), "records": made_up()["records"] * 2}), "listed twice"),
        (json.dumps(made_up(cve_id="CVE-1")), "not a CVE id"),
        (json.dumps(made_up(severity="critical")), "does not fit CVSS"),
        (json.dumps(made_up(version_pattern="1.*")), "unknown field version_pattern"),
        (json.dumps(made_up(references=["http://example.test/"])), "https"),
        (json.dumps(with_range()), "one end boundary"),
        (json.dumps(with_range(version_start_including="1.0")), "one end boundary"),
        (json.dumps(with_range(version_end_excluding="1.x")), "not a comparable version"),
        (json.dumps(with_range(version_start_including="3.0", version_end_excluding="2.0")), "range is empty"),
        (json.dumps(with_range(version_start_including="2.0", version_end_excluding="2.0.0")), "range is empty"),
    ],
)
def test_malformed_dataset_is_refused_with_the_reason(content: str, message: str, tmp_path: Path) -> None:
    path = tmp_path / "cves.json"
    path.write_text(content)
    with pytest.raises(DatasetError, match=message) as caught:
        load_dataset(path)
    assert str(path) in str(caught.value)
    provider = CVEProvider.load(path)
    assert provider.problem == str(caught.value) and len(provider) == 0


def test_directory_as_dataset_is_reported(tmp_path: Path) -> None:
    assert "cannot be read" in str(CVEProvider.load(tmp_path).problem)


def test_every_bundled_record_names_its_nvd_entry() -> None:
    dataset = load_dataset()
    assert dataset.info.retrieved == "2026-12-28" and len(dataset.info.sha256) == 64
    for record in dataset.records:
        assert f"https://nvd.nist.gov/vuln/detail/{record.cve_id}" in record.references


# ── Associations that used to be wrong ──────────────────────────────


def test_corrected_associations(bundled: CVEProvider) -> None:
    ids = {record.cve_id for record in load_dataset().records}
    # A JSON-Java flaw was listed for PostgreSQL and a zlib MiniZip flaw for Dovecot.
    assert not ids & {"CVE-2023-5072", "CVE-2023-45853"}
    assert cves(bundled, "PostgreSQL DB", "14.5") == {"CVE-2023-5868"}
    assert cves(bundled, "Dovecot imapd", "2.3.19") == set()


def test_corrected_severities() -> None:
    severity = {record.cve_id: record.severity for record in load_dataset().records}
    assert severity["CVE-2023-46589"] == "high"  # was critical
    assert severity["CVE-2024-23672"] == "medium"  # was high


# ── Version ranges ──────────────────────────────────────────────────

RAPID_RESET, TERRAPIN = "CVE-2023-44487", "CVE-2023-48795"


@pytest.mark.parametrize(
    ("product", "version", "cve", "affected"),
    [
        # nginx 1.9.5 through 1.25.2, both inclusive
        ("nginx", "1.9.4", RAPID_RESET, False),
        ("nginx", "1.9.5", RAPID_RESET, True),
        ("nginx", "1.24.0", RAPID_RESET, True),
        ("nginx", "1.25.2", RAPID_RESET, True),
        ("nginx", "1.25.3", RAPID_RESET, False),
        ("nginx", "1.27.0", RAPID_RESET, False),
        ("nginx", "0.9.7", RAPID_RESET, False),
        ("nginx", "10.0.0", RAPID_RESET, False),
        # exactly one version
        ("nginx", "1.25.2", "CVE-2024-24989", False),
        ("nginx", "1.25.3", "CVE-2024-24989", True),
        ("nginx", "1.25.4", "CVE-2024-24989", False),
        # OpenSSH before 9.6
        ("OpenSSH", "9.5p1", TERRAPIN, True),
        ("OpenSSH", "9.5p2", TERRAPIN, True),
        ("OpenSSH", "9.6p1", TERRAPIN, False),
        ("OpenSSH", "9.6", TERRAPIN, False),
        ("OpenSSH", "10.0p1", TERRAPIN, False),
        # Tomcat: several branches, and milestones before the release
        ("Apache Tomcat", "8.4.9", "CVE-2023-46589", False),
        ("Apache Tomcat", "8.5.0", "CVE-2023-46589", True),
        ("Apache Tomcat", "8.5.95", "CVE-2023-46589", True),
        ("Apache Tomcat", "8.5.96", "CVE-2023-46589", False),
        ("Apache Tomcat", "9.0.0.M1", "CVE-2023-46589", True),
        ("Apache Tomcat", "9.0.82", "CVE-2023-46589", True),
        ("Apache Tomcat", "9.0.83", "CVE-2023-46589", False),
        ("Apache Tomcat", "11.0.0-M10", "CVE-2023-46589", True),
        ("Apache Tomcat", "11.0.0-M11", "CVE-2023-46589", False),
        ("Apache Tomcat", "11.0.0", "CVE-2023-46589", False),
        ("Apache Tomcat", "9.0.80", RAPID_RESET, True),
        ("Apache Tomcat", "9.0.81", RAPID_RESET, False),
        ("Apache Tomcat", "9.0.85", "CVE-2024-23672", True),
        ("Apache Tomcat", "9.0.86", "CVE-2024-23672", False),
        # PostgreSQL branches; 14.9 < 14.10 is not a text comparison
        ("PostgreSQL DB", "14.9", "CVE-2023-5868", True),
        ("PostgreSQL DB", "14.10", "CVE-2023-5868", False),
        ("PostgreSQL DB", "16.0", "CVE-2023-5868", True),
        ("PostgreSQL DB", "16.1", "CVE-2023-5868", False),
        ("PostgreSQL DB", "10.23", "CVE-2023-5868", False),
        ("OpenSSL", "3.0.0", "CVE-2022-3602", True),
        ("OpenSSL", "3.0.6", "CVE-2022-3602", True),
        ("OpenSSL", "3.0.7", "CVE-2022-3602", False),
        ("OpenSSL", "3.0.13", "CVE-2022-3602", False),
        ("OpenSSL", "1.1.1k", "CVE-2022-3602", False),
        ("OpenSSL", "3.1.0", "CVE-2022-3602", False),
    ],
)
def test_published_boundaries(bundled: CVEProvider, product: str, version: str, cve: str, affected: bool) -> None:
    assert (cve in cves(bundled, product, version)) is affected


@pytest.mark.parametrize(
    ("boundaries", "inside", "outside"),
    [
        ({"version_start_including": "1.2", "version_end_including": "1.4"},
         ["1.2", "1.3.9", "1.4.0"], ["1.1.9", "1.4.1"]),
        ({"version_start_excluding": "1.2", "version_end_excluding": "1.4"},
         ["1.2.1", "1.3.99"], ["1.2.0", "1.4"]),
        ({"version": "1.2"}, ["1.2", "1.2.0"], ["1.1", "1.2.1", "1.20"]),
        ({"version_end_excluding": "1.2"}, ["0.1", "1.1.99", "1.2-rc1"], ["1.2", "1.10"]),
    ],
)
def test_inclusive_and_exclusive_boundaries(
    boundaries: dict[str, str], inside: list[str], outside: list[str], tmp_path: Path
) -> None:
    path = tmp_path / "cves.json"
    path.write_text(json.dumps(with_range(**boundaries)))
    provider = CVEProvider(path)

    def affected(version: str) -> bool:
        return bool(provider.match("v", "p", read_version(version))[0])

    assert [v for v in inside if not affected(v)] == [] and [v for v in outside if affected(v)] == []


def test_version_order() -> None:
    ordered = ["1.9.9", "3.0.0-alpha2", "3.0.0-beta1", "3.0.0-M3", "3.0.0-M10", "3.0.0-rc1", "3.0", "3.0.0a",
               "3.0.0k", "3.0.0za", "3.0.1", "3.0.10", "8.9p1", "8.9p2", "8.10", "9.0"]
    parsed = [Version.parse(text) for text in ordered]
    assert None not in parsed and parsed == sorted(parsed, key=lambda v: v or Version((0,)))
    assert len(set(parsed)) == len(parsed)


@pytest.mark.parametrize("version", ["9.6.0 or later", "4.X", "before 1.5.0", "unknown", "1.24.0abc", "14.0-14.9"])
def test_unclear_versions_are_not_compared(version: str) -> None:
    reading = read_version(version)
    assert reading.low is None and reading.problem


def test_no_finding_without_a_usable_version(bundled: CVEProvider) -> None:
    for version in (None, "1.X", "1.0 or later"):
        result = enrich(bundled, "nginx", version)
        assert result.findings == []
        assert any("not compared" in note for note in result.enrichment_notes)


def test_imprecise_versions_match_only_when_every_possibility_does(bundled: CVEProvider) -> None:
    assert RAPID_RESET in cves(bundled, "nginx", "1.24")  # every 1.24.x is in range
    result = enrich(bundled, "nginx", "1.25")  # 1.25.2 is affected, 1.25.3 is not
    assert result.findings == []
    assert any(RAPID_RESET in note and "not precise enough" in note for note in result.enrichment_notes)
    # Nmap reports PostgreSQL as a span of versions.
    assert cves(bundled, "PostgreSQL DB", "14.0 - 14.2") == {"CVE-2023-5868"}
    assert cves(bundled, "PostgreSQL DB", "14.8 - 14.11") == set()
    assert cves(bundled, "PostgreSQL DB", "15.11 - 15.14") == set()


# ── CPE names ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "identity", "version"),
    [
        ("cpe:/a:openbsd:openssh:8.9p1", ("openbsd", "openssh"), "8.9p1"),
        ("cpe:/a:apache:tomcat", ("apache", "tomcat"), None),
        ("cpe:/a:apache:tomcat:9.0.0:m5", ("apache", "tomcat"), "9.0.0-m5"),
        ("cpe:/a:vendor%21:pro%2bduct:1.0", ("vendor!", "pro+duct"), "1.0"),
        ("cpe:/a:igor_sysoev:nginx:1.24.0", ("f5", "nginx"), "1.24.0"),
        ("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", ("openbsd", "openssh"), "8.9p1"),
        ("cpe:2.3:a:apache:tomcat:11.0.0:milestone10:*:*:*:*:*:*", ("apache", "tomcat"), "11.0.0-milestone10"),
        ("cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*", ("f5", "nginx"), "1.24.0"),
        (r"cpe:2.3:a:vendor:a\:b:-:*:*:*:*:*:*:*", ("vendor", "a:b"), None),
        ("CPE:2.3:A:F5:NGINX:1.25.3:*:*:*:*:*:*:*", ("f5", "nginx"), "1.25.3"),
    ],
)
def test_both_cpe_formats(text: str, identity: tuple[str, str], version: str | None) -> None:
    cpe = parse_cpe(text)
    assert cpe is not None and cpe.part == "a"
    assert (cpe.identity, cpe.version_text) == (identity, version)
    again = parse_cpe(cpe.to_cpe23())
    assert again == cpe


@pytest.mark.parametrize("text", ["", "nginx", "cpe:/", "cpe:/a:nginx", "cpe:/x:a:b:1", "cpe:2.3:a:nginx:nginx:1.0",
                                  "cpe:2.3:a:*:nginx:1.0:*:*:*:*:*:*:*", "cpe:/a:a:b:1:2:3:4:5"])
def test_malformed_cpes_are_ignored(text: str) -> None:
    assert parse_cpe(text) is None
    assert generate_cpe_candidates(None, existing_cpes=[text]).candidates == []


def test_operating_system_cpe_is_not_the_service() -> None:
    result = generate_cpe_candidates("OpenSSH", "8.9p1", existing_cpes=["cpe:/o:linux:linux_kernel:5.15"])
    assert {(c.vendor, c.product) for c in result.candidates} == {("openbsd", "openssh")}


@pytest.mark.parametrize("cpe", ["cpe:/a:igor_sysoev:nginx:1.24.0", "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"])
def test_a_scanner_cpe_is_enough_to_match(bundled: CVEProvider, cpe: str) -> None:
    assert cves(bundled, None, None, cpe=[cpe]) == {RAPID_RESET}


# ── Product names ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("product", "identity"),
    [
        ("Apache httpd", ("apache", "http_server")),
        ("Apache Tomcat", ("apache", "tomcat")),
        ("Apache Tomcat/Coyote JSP engine", ("apache", "coyote_http_connector")),
        ("Microsoft IIS httpd", ("microsoft", "internet_information_services")),
        ("Postfix smtpd", ("postfix", "postfix")),
        ("Dovecot pop3d", ("dovecot", "dovecot")),
        ("PostgreSQL DB", ("postgresql", "postgresql")),
        ("ISC  BIND", ("isc", "bind")),
        ("Samba smbd", ("samba", "samba")),
        ("nginx/1.24.0", ("f5", "nginx")),
        ("Apache/2.4.58 (Unix)", ("apache", "http_server")),
        ("Apache-Coyote/1.1", ("apache", "coyote_http_connector")),
    ],
)
def test_scanner_product_names(product: str, identity: tuple[str, str]) -> None:
    best = generate_cpe_candidates(product).best
    assert best is not None and best.matchable and (best.vendor, best.product) == identity
    assert best.source_product == product


@pytest.mark.parametrize(
    "product",
    ["Nginx Proxy Manager", "nginx-ui", "nginxish", "OpenSSH-compatible", "Tomcat Manager", "PostgreSQL proxy"],
)
def test_similar_names_never_match(bundled: CVEProvider, product: str) -> None:
    for version in ("1.24.0", "8.9", "9.0.65", "14.5"):
        result = enrich(bundled, product, version)
        assert result.findings == []
        assert any("Not looked up" in note for note in result.enrichment_notes)


def test_ambiguous_name_stays_uncertain() -> None:
    best = generate_cpe_candidates("Apache", "2.4.58").best
    assert best is not None and not best.matchable and best.confidence < 0.5
    assert "several products" in best.reasoning


def test_connector_version_is_not_the_tomcat_version(bundled: CVEProvider) -> None:
    assert cves(bundled, "Apache Tomcat/Coyote JSP engine", "1.1") == set()
    both = ["cpe:/a:apache:coyote_http_connector:1.1", "cpe:/a:apache:tomcat:9.0.65"]
    assert "CVE-2023-46589" in cves(bundled, "Apache Tomcat/Coyote JSP engine", "1.1", cpe=both)


def test_nginx_plus_is_not_nginx(bundled: CVEProvider) -> None:
    assert cves(bundled, "nginx", "1.25.1", banner="nginx-plus-r30", cpe=["cpe:/a:igor_sysoev:nginx:1.25.1"]) == set()


def test_contradicting_versions_are_not_compared(bundled: CVEProvider) -> None:
    result = enrich(bundled, "OpenSSH", "9.5p1", cpe=["cpe:/a:openbsd:openssh:9.6p1"])
    assert result.findings == [] and any("versions disagree" in note for note in result.enrichment_notes)


# ── Distribution packages ───────────────────────────────────────────


@pytest.mark.parametrize(
    ("version", "extra", "distribution"),
    [
        ("8.9p1 Ubuntu 3ubuntu0.10", {}, "Ubuntu"),
        ("9.2p1 Debian 2+deb12u2", {}, "Debian"),
        ("8.0p1-19.el8_8", {}, "Red Hat family"),
        ("8.9p1", {"banner": "Ubuntu Linux; protocol 2.0"}, "Ubuntu"),
        ("8.9p1", {"cpe": ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:canonical:ubuntu_linux"]}, "Ubuntu"),
        ("9.2p1", {"cpe": ["cpe:/o:debian:debian_linux"]}, "Debian"),
    ],
)
def test_distribution_packages_are_weaker_evidence(
    bundled: CVEProvider, version: str, extra: dict[str, Any], distribution: str
) -> None:
    packaged = {f.cve_ids[0]: f for f in enrich(bundled, "OpenSSH", version, **extra).findings}[TERRAPIN]
    upstream = {f.cve_ids[0]: f for f in enrich(bundled, "OpenSSH", "8.9p1").findings}[TERRAPIN]
    assert packaged.confidence < upstream.confidence and packaged.tier == "raw"
    assert f"packaged by {distribution}" in str(packaged.reasoning) and "backported" in str(packaged.reasoning)
    raw = packaged.evidence.items[0].raw
    assert isinstance(raw, dict) and raw["distribution"] == distribution
    assert raw["service"]["version"] == version  # the original text is kept


# ── Evidence ────────────────────────────────────────────────────────


def test_match_records_its_basis(bundled: CVEProvider) -> None:
    result = enrich(bundled, "nginx", "1.24.0", cpe=["cpe:/a:igor_sysoev:nginx:1.24.0"], banner="probed")
    (finding,) = result.findings
    (evidence,) = finding.evidence.items
    raw = evidence.raw
    assert isinstance(raw, dict)
    assert raw["identification"] == {
        "source": "scanner CPE", "original": "cpe:/a:igor_sysoev:nginx:1.24.0",
        "vendor": "f5", "product": "nginx", "confidence": 0.90,
    }
    assert (raw["matched_version"], raw["affected_range"]) == ("1.24.0", ">= 1.9.5, <= 1.25.2")
    assert raw["basis"] == "upstream version comparison"
    assert raw["conditions"] == "Only applies when HTTP/2 is enabled on the server."
    assert raw["dataset"]["sha256"] == load_dataset().info.sha256
    assert raw["service"]["product"] == "nginx" and raw["service"]["version"] == "1.24.0"
    assert finding.confidence == evidence.confidence == round(0.75 * 0.90, 2)


def test_original_nmap_record_stays_available(tmp_path: Path) -> None:
    _, report = ingest(tmp_path, [nmap_xml(tmp_path / "scan.xml", NGINX)])
    service = next(a for a in report["assets"] if a["asset_type"] == "service")
    (finding,) = [a for a in report["assets"] if a["asset_type"] == "finding"]
    reference = finding["evidence"][0]["raw"]["observed_by"]
    assert [item["fingerprint"] for item in reference] == [e["fingerprint"] for e in service["evidence"]]
    raw = service["evidence"][0]["raw"]
    assert raw["cpe"] == ["cpe:/a:igor_sysoev:nginx:1.24.0"] and raw["method"] == "probed"
