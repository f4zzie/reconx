"""One asset per real thing, and evidence for every claim that two are the same."""

from __future__ import annotations

import asyncio
import copy
import itertools
import json
import random
from pathlib import Path
from typing import Any

import pytest

from reconx.adapters.base import AdapterContext, AdapterInput
from reconx.adapters.ffuf_adapter import FfufAdapter
from reconx.adapters.http_adapter import HttpAdapter
from reconx.adapters.nmap_adapter import NmapAdapter
from reconx.config.settings import Settings
from reconx.core.assets import Endpoint, Host, Port, Service, asset_from_dict
from reconx.core.dedup import DedupEngine
from reconx.core.event_bus import EventBus
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.orchestrator import Orchestrator
from reconx.core.relations import Relation
from reconx.core.scope import ScopePolicy, parse_scope_entry
from reconx.recon.target import parse_target
from reconx.utils.normalization import extract_host_from_url, extract_port_from_url, format_url, normalize_url

SAMPLES = Path(__file__).parent.parent / "samples"

# (address, address as written in a URL, nmap's addrtype)
FAMILIES = [("10.0.0.5", "10.0.0.5", "ipv4"), ("fd00::5", "[fd00::5]", "ipv6")]


# ── Fixtures ────────────────────────────────────────────────────────


def port_xml(number: int, service: str = "", *, protocol: str = "tcp", state: str = "open", extra: str = "") -> str:
    """``service`` holds the attributes of nmap's <service> element."""

    node = f"<service {service}/>" if service else ""
    return f'<port protocol="{protocol}" portid="{number}"><state state="{state}"/>{node}{extra}</port>'


def nmap_file(path: Path, *ports: str, address: str = "10.0.0.5", names: str = "") -> Path:
    family = "ipv6" if ":" in address else "ipv4"
    path.write_text(
        f'<nmaprun><host><status state="up"/><address addr="{address}" addrtype="{family}"/>'
        f"<hostnames>{names}</hostnames><ports>{''.join(ports)}</ports></host></nmaprun>")
    return path


def httpx_file(path: Path, *records: dict[str, Any]) -> Path:
    path.write_text("\n".join(json.dumps(record) for record in records))
    return path


def ffuf_result(url: str, host: str | None = None, **fields: Any) -> dict[str, Any]:
    word = url.rsplit("/", 1)[-1]
    record = {"input": {"FUZZ": word}, "url": url, "status": 200, "length": 900, "words": 90, "lines": 20,
              "content-type": "text/html", "redirectlocation": "", **fields}
    return record if host is None else {**record, "host": host}


def ffuf_file(path: Path, *records: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"results": list(records)}))
    return path


class Graph:
    """The exported graph, with assets addressed by readable labels."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        self.by_id = {a["id"]: a for a in report["assets"]}

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [a for a in self.report["assets"] if a["asset_type"] == kind]

    def label(self, asset_id: str) -> str:
        asset = self.by_id[asset_id]  # a dangling relation fails here
        if asset["asset_type"] == "host":
            return str(asset["value"])
        if asset["asset_type"] == "port":
            return f"{self.label(asset['host_id'])} {asset['number']}/{asset['protocol']}"
        if asset["asset_type"] == "service":
            where = asset["port_id"] or asset["host_id"]
            return f"{self.label(where)} {asset['name']}"
        return str(asset.get("url") or asset["title"])

    def edges(self, kind: str) -> set[tuple[str, str]]:
        found = [(self.label(r["source_id"]), self.label(r["target_id"]))
                 for r in self.report["relations"] if r["relation_type"] == kind]
        assert len(found) == len(set(found)), "duplicate relation"
        return set(found)

    def labels(self, kind: str) -> list[str]:
        return sorted(self.label(a["id"]) for a in self.of(kind))

    def one(self, kind: str, label: str) -> dict[str, Any]:
        [asset] = [a for a in self.of(kind) if self.label(a["id"]) == label]
        return asset

    def content(self) -> list[str]:
        """Everything but the times, to compare two graphs."""

        def strip(value: Any) -> Any:
            if isinstance(value, dict):
                value = {k: strip(v) for k, v in value.items() if k not in {"first_seen", "last_seen", "timestamp"}}
                if isinstance(value.get("evidence"), list):
                    value["evidence"].sort(key=lambda item: item["fingerprint"])
                return value
            return [strip(v) for v in value] if isinstance(value, list) else value

        return sorted(json.dumps(strip(x), sort_keys=True) for x in self.report["assets"] + self.report["relations"])


def ingest(tmp_path: Path, *inputs: Path, db: str = "t.db", **context: Any) -> Graph:
    settings = Settings()
    settings.storage.db_path = str(tmp_path / db)
    settings.ui.enabled = False
    orchestrator = Orchestrator(settings=settings)
    out = tmp_path / "graph.json"
    try:
        summary = orchestrator.ingest_sync(list(inputs), output_path=out, enable_console=False,
                                           extra_context_metadata=context or None)
        assert summary.scheduler.failed == 0
    finally:
        orchestrator.close()
    return Graph(json.loads(out.read_text()))


def sources(item: dict[str, Any]) -> set[str]:
    return {evidence["source"] for evidence in item["evidence"]}


# ── URLs and addresses ──────────────────────────────────────────────


@pytest.mark.parametrize(("url", "normal", "host", "port"), [
    ("http://[FD00::5]:8080/a", "http://[fd00::5]:8080/a", "fd00::5", 8080),
    ("https://[2001:0db8:0:0::1]", "https://[2001:db8::1]/", "2001:db8::1", 443),
    ("http://[::1]:80/", "http://[::1]/", "::1", 80),
    ("http://[fe80::1%25eth0]:81/", "http://[fe80::1%25eth0]:81/", "fe80::1%eth0", 81),
    ("fd00::5", "http://[fd00::5]/", "fd00::5", 80),
    ("http://[::ffff:10.0.0.5]/", "http://10.0.0.5/", "10.0.0.5", 80),
    ("http://10.0.0.5:443/", "http://10.0.0.5:443/", "10.0.0.5", 443),
    ("http://User:pa@ss@App.Test.:9443/x?b=1&a=2", "http://app.test:9443/x?a=2&b=1", "app.test", 9443),
    ("app.test:8443", "http://app.test:8443/", "app.test", 8443),
])
def test_url_keeps_the_whole_authority(url: str, normal: str, host: str, port: int) -> None:
    assert normalize_url(url) == normal == normalize_url(normal)
    assert (extract_host_from_url(url), extract_port_from_url(url)) == (host, port)


@pytest.mark.parametrize("url", ["http://h:99999/", "http://h:80x/", "http://[::1]x/", "http://h:0/"])
def test_url_with_an_impossible_port_is_refused(url: str) -> None:
    with pytest.raises(ValueError):
        normalize_url(url)


def test_url_shows_a_port_that_is_not_the_default() -> None:
    assert format_url("http", "fd00::5", 443) == "http://[fd00::5]:443"
    assert format_url("https", "a.test", 443) == "https://a.test"


@pytest.mark.parametrize(("one", "other"), [
    ("FD00:0::5", "fd00::5"), ("::ffff:10.0.0.5", "10.0.0.5"), ("[fd00::5]", "fd00::5"), ("App.Test.", "app.test"),
])
def test_one_host_written_two_ways_is_one_asset(one: str, other: str) -> None:
    assert Host(value=one).id == Host(value=other).id


def test_similar_hosts_stay_separate() -> None:
    values = ["10.0.0.5", "10.0.0.50", "app.test", "www.app.test", "app.test.local", "fd00::5", "fd00::50"]
    assert len({Host(value=value).id for value in values}) == len(values)


def test_ipv6_survives_storage() -> None:
    host = Host(value="[2001:DB8::1]")
    endpoint = Endpoint(host_id=host.id, url="https://[2001:DB8::1]:9443/a")
    for asset in (host, endpoint):
        again = asset_from_dict(json.loads(json.dumps(asset.to_dict())))
        assert again.to_dict() == asset.to_dict()
    assert (host.value, host.ip, host.kind) == ("2001:db8::1", "2001:db8::1", "ip")


# ── Names and addresses ─────────────────────────────────────────────


@pytest.mark.parametrize(("address", "_literal", "family"), FAMILIES)
def test_names_resolve_to_their_address(tmp_path: Path, address: str, _literal: str, family: str) -> None:
    """Several names of one address, each reported by another tool."""

    scan = nmap_file(tmp_path / "n.xml", port_xml(443), address=address,
                     names='<hostname name="App.test" type="user"/>')
    record = "a" if family == "ipv4" else "aaaa"
    probe = httpx_file(tmp_path / "h.jsonl", {"url": "https://www.test/", "status_code": 200, record: [address]},
                       {"url": "https://app.test/", "status_code": 200, "host": address})
    graph = ingest(tmp_path, scan, probe, host_names={address: {"api.test": "dns", "lab.test": "operator"}})
    assert graph.edges("resolves_to") == {(name, address) for name in ("app.test", "www.test", "api.test", "lab.test")}
    assert graph.labels("host") == sorted([address, "app.test", "www.test", "api.test", "lab.test"])
    # Both tools back the same edge, and each says how it knew.
    [edge] = [r for r in graph.report["relations"]
              if r["relation_type"] == "resolves_to" and graph.label(r["source_id"]) == "app.test"]
    assert sources(edge) == {"nmap", "http"}
    assert all(e["raw"]["address"] == address and e["note"] for e in edge["evidence"])


def test_reverse_dns_and_guesses_do_not_prove_an_address(tmp_path: Path) -> None:
    scan = nmap_file(tmp_path / "n.xml", port_xml(80), names='<hostname name="www.bank.test" type="PTR"/>')
    probe = httpx_file(tmp_path / "h.jsonl", {"url": "http://www.bank.test/", "status_code": 200})
    graph = ingest(tmp_path, scan, probe, host_names={"10.0.0.5": {"box.test": "assumed", "ptr.test": "ptr"}})
    assert graph.edges("resolves_to") == set()
    # The names are kept with the address, marked with where they came from.
    host = graph.one("host", "10.0.0.5")
    assert host["aliases"] == ["box.test", "ptr.test", "www.bank.test"]
    assert host["evidence"][0]["raw"]["names"] == {"www.bank.test": "ptr", "box.test": "assumed", "ptr.test": "ptr"}
    assert "www.bank.test" in graph.labels("host")


def test_scope_policy_says_how_it_knows_an_address() -> None:
    known = {"box.test": ["10.0.0.5"], "www.test": ["10.0.0.5"]}
    policy = ScopePolicy(
        parse_target("box.test"), [parse_scope_entry(e) for e in ("www.test", "nodns.test", "set.test=10.0.0.9")],
        resolver=lambda host: known.get(host, []))
    assert policy.names_by_address() == {
        "10.0.0.5": {"box.test": "dns", "www.test": "dns", "nodns.test": "assumed"},
        "10.0.0.9": {"set.test": "operator"}}


# ── Confidence and evidence ─────────────────────────────────────────


def test_only_other_sources_corroborate() -> None:
    def item(source: str, number: int) -> Evidence:
        return Evidence(source=source, raw={"n": number}, confidence=0.7)

    host = Host(value="h.test", evidence=EvidenceBag([item("nmap", 0)]))
    edge = Relation("a", "resolves_to", "b", confidence=0.7, evidence=EvidenceBag([item("nmap", 0)]))
    alone = host.confidence, edge.confidence
    for number in range(1, 6):
        host.add_evidence(item("nmap", number))
        edge.merge_from(Relation("a", "resolves_to", "b", confidence=0.7, evidence=EvidenceBag([item("nmap", number)])))
    assert (host.confidence, edge.confidence) == alone and len(host.evidence.items) == 6
    host.add_evidence(item("http", 0))
    edge.merge_from(Relation("a", "resolves_to", "b", confidence=0.7, evidence=EvidenceBag([item("http", 0)])))
    assert host.confidence > alone[0] and edge.confidence > alone[1]


def test_assets_and_relations_do_not_share_an_evidence_bag() -> None:
    port = Port(host_id="h", number=80, evidence=EvidenceBag([Evidence(source="nmap", raw={})]))
    edge = Relation("h", "exposes", port.id, evidence=port.evidence)
    port.add_evidence(Evidence(source="http", raw={}))
    assert edge.evidence.source_count() == 1


# ── Services ────────────────────────────────────────────────────────

NGINX_TLS = 'name="http" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"'
NGINX_PLAIN = 'name="http" product="nginx" version="1.24.0" method="probed" conf="10"'
RPC = 'name="ncacn_http" product="Microsoft Windows RPC over HTTP" version="1.0" method="probed" conf="10"'


@pytest.mark.parametrize(("address", "literal", "_family"), FAMILIES)
def test_one_service_from_three_tools(tmp_path: Path, address: str, literal: str, _family: str) -> None:
    scan = nmap_file(tmp_path / "n.xml", port_xml(9443, NGINX_TLS), address=address)
    probe = httpx_file(tmp_path / "h.jsonl",
                       {"url": f"https://{literal}:9443/", "status_code": 200, "webserver": "nginx/1.24.0"})
    fuzz = ffuf_file(tmp_path / "f.json", ffuf_result(f"https://{literal}:9443/admin"),
                     ffuf_result(f"https://{literal}:9443/other"))
    graph = ingest(tmp_path, scan, probe, fuzz)
    service = graph.one("service", f"{address} 9443/tcp https")
    assert len(graph.of("service")) == len(graph.of("port")) == len(graph.of("host")) == 1
    assert sources(service) == {"nmap", "http", "ffuf"}
    # Every tool's own words and certainty stay readable.
    said = {o["source"]: (o["name"], o["tls"], o["product"], o["version"]) for o in service["observations"]}
    assert said == {"nmap": ("http", True, "nginx", "1.24.0"), "http": ("https", True, "nginx/1.24.0", None),
                    "ffuf": ("https", True, None, None)}
    assert len({o["confidence"] for o in service["observations"]}) > 1
    assert (service["product"], service["version"], service["tls"]) == ("nginx", "1.24.0", True)
    assert service["metadata"].get("conflicts", []) == []
    raw = next(e["raw"] for e in service["evidence"] if e["source"] == "nmap")
    assert (raw["service"], raw["tunnel"], raw["product"], raw["conf"]) == ("http", "ssl", "nginx", "10")
    assert graph.edges("contains") == {
        (f"{address} 9443/tcp https", f"https://{literal}:9443/{path}") for path in ("", "admin", "other")}


def test_distinct_services_stay_separate(tmp_path: Path) -> None:
    """Same product everywhere; only host, protocol and port tell them apart."""

    dns = 'name="domain" product="dnsmasq" version="2.90" method="probed" conf="10"'
    one = nmap_file(tmp_path / "a.xml", port_xml(53, dns), port_xml(53, dns, protocol="udp"),
                    port_xml(80, NGINX_PLAIN), port_xml(81, NGINX_PLAIN))
    two = nmap_file(tmp_path / "b.xml", port_xml(80, NGINX_PLAIN), address="10.0.0.6")
    graph = ingest(tmp_path, one, two)
    assert graph.labels("service") == [
        "10.0.0.5 53/tcp dns", "10.0.0.5 53/udp dns", "10.0.0.5 80/tcp http", "10.0.0.5 81/tcp http",
        "10.0.0.6 80/tcp http"]
    udp = graph.one("service", "10.0.0.5 53/udp dns")
    assert (udp["protocol"], udp["product"], udp["version"]) == ("udp", "dnsmasq", "2.90")


def test_silent_and_closed_ports_run_nothing(tmp_path: Path) -> None:
    table = 'name="snmp" method="table" conf="3"'
    graph = ingest(tmp_path, nmap_file(
        tmp_path / "n.xml", port_xml(161, table, protocol="udp", state="open|filtered"),
        port_xml(3306, 'name="mysql" method="table" conf="3"', state="filtered"), port_xml(9, state="closed"),
        port_xml(69, 'name="tftp" method="probed" conf="10"', protocol="udp", state="open|filtered")))
    assert {(p["number"], p["protocol"], p["state"]) for p in graph.of("port")} == {
        (161, "udp", "open|filtered"), (3306, "tcp", "filtered"), (9, "tcp", "closed"), (69, "udp", "open|filtered")}
    assert graph.labels("service") == ["10.0.0.5 69/udp tftp"]
    assert graph.edges("exposes") == {("10.0.0.5", "10.0.0.5 69/udp")}


def test_a_port_number_is_a_guess_and_an_answer_is_not(tmp_path: Path) -> None:
    guess = nmap_file(tmp_path / "n.xml", port_xml(8443, 'name="https-alt" method="table" conf="3"'))
    alone = ingest(tmp_path, guess, db="1.db").of("service")[0]
    assert (alone["basis"], alone["tls"]) == ("port number", None) and alone["confidence"] < 0.4
    probe = httpx_file(tmp_path / "h.jsonl", {"url": "http://10.0.0.5:8443/", "status_code": 200})
    service = ingest(tmp_path, guess, probe, db="2.db").one("service", "10.0.0.5 8443/tcp http")
    assert (service["basis"], service["tls"]) == ("probed", False) and service["confidence"] > 0.6


@pytest.mark.parametrize(("nmap_says", "header", "conflict", "cves"), [
    # The same, a contradicting version, a vague version, another product, no product.
    (NGINX_PLAIN, "nginx/1.24.0", [], 1),
    (NGINX_PLAIN, "nginx/1.27.0", ["version of f5:nginx: 1.24.0 (nmap), 1.27.0 (http)"], 0),
    (NGINX_PLAIN, "nginx", [], 1),
    (NGINX_PLAIN, "Apache/2.4.58 (Ubuntu)", ["product: apache:http_server (http) / f5:nginx (nmap)"], 1),
    ('name="http" method="probed" conf="10"', "nginx/1.24.0", [], 1),
    ('name="ajp13" method="probed" conf="10"', None, ["service: ajp13 (nmap) / http (http)"], 0),
])
def test_conflicting_observations_are_kept_and_named(
    tmp_path: Path, nmap_says: str, header: str | None, conflict: list[str], cves: int
) -> None:
    record = {"url": "http://10.0.0.5/", "status_code": 200, **({"webserver": header} if header else {})}
    graph = ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(80, nmap_says)),
                   httpx_file(tmp_path / "h.jsonl", record))
    [service] = graph.of("service")
    assert service["metadata"].get("conflicts", []) == conflict
    assert {o["source"] for o in service["observations"]} == {"nmap", "http"}
    assert next(o["product"] for o in service["observations"] if o["source"] == "http") == header
    assert len([f for f in graph.of("finding") if f["cve_ids"]]) == cves


def test_agreement_on_the_port_does_not_confirm_a_version(tmp_path: Path) -> None:
    scan = nmap_file(tmp_path / "n.xml", port_xml(80, NGINX_PLAIN))
    fuzz = ffuf_file(tmp_path / "f.json", ffuf_result("http://10.0.0.5/x"))
    alone, both = (ingest(tmp_path, *files, db=f"{len(files)}.db") for files in ([scan], [scan, fuzz]))
    before, after = ([f for f in g.of("finding") if f["cve_ids"]] for g in (alone, both))
    assert before[0]["confidence"] == after[0]["confidence"]
    assert after[0]["status"] == "unverified_intelligence"
    assert both.of("service")[0]["confidence"] > alone.of("service")[0]["confidence"]


def test_name_only_service_joins_the_address_it_resolves_to(tmp_path: Path) -> None:
    """ffuf was given a name and does not say which address answered."""

    fuzz = ffuf_file(tmp_path / "f.json", ffuf_result("http://app.test:8080/admin"))
    user = '<hostname name="app.test" type="user"/>'
    scan = nmap_file(tmp_path / "n.xml", port_xml(8080, NGINX_PLAIN), names=user)
    graph = ingest(tmp_path, scan, fuzz)
    service = graph.one("service", "10.0.0.5 8080/tcp http")
    assert len(graph.of("service")) == len(graph.of("port")) == 1
    assert sources(service) == {"nmap", "ffuf"} and service["metadata"]["reached_by_name"] == {"app.test": True}
    [endpoint] = graph.of("endpoint")
    assert endpoint["service_id"] == service["id"] and graph.label(endpoint["host_id"]) == "app.test"
    assert graph.edges("contains") == {("10.0.0.5 8080/tcp http", "http://app.test:8080/admin")}
    assert graph.edges("exposes") == {("10.0.0.5", "10.0.0.5 8080/tcp"), ("app.test", "http://app.test:8080/admin")}


def test_one_tool_that_used_both_name_and_address_keeps_both_records(tmp_path: Path) -> None:
    user = '<hostname name="app.test" type="user"/>'
    graph = ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(80, NGINX_PLAIN), names=user),
                   ffuf_file(tmp_path / "f.json", ffuf_result("http://app.test/a"), ffuf_result("http://10.0.0.5/b")))
    [service] = graph.of("service")
    servers = {e["raw"]["server"] for e in service["evidence"] if e["source"] == "ffuf"}
    assert servers == {"http://app.test", "http://10.0.0.5"}


@pytest.mark.parametrize("why", ["reverse DNS only", "two addresses"])
def test_name_only_service_is_not_guessed_onto_an_address(tmp_path: Path, why: str) -> None:
    fuzz = ffuf_file(tmp_path / "f.json", ffuf_result("http://app.test:8080/admin"))
    kind = "PTR" if why == "reverse DNS only" else "user"
    files = [nmap_file(tmp_path / f"{n}.xml", port_xml(8080, NGINX_PLAIN), address=f"10.0.0.{n}",
                       names=f'<hostname name="app.test" type="{kind}"/>') for n in (5, 6)]
    graph = ingest(tmp_path, *files, fuzz)
    assert graph.labels("service") == [f"{h} 8080/tcp http" for h in ("10.0.0.5", "10.0.0.6", "app.test")]


def test_probe_file_is_read_by_one_adapter(tmp_path: Path) -> None:
    """Both adapters accept .json; read twice, one tool would corroborate itself."""

    path = tmp_path / "list.json"
    path.write_text(json.dumps([{"url": "http://10.0.0.5/admin", "input": "10.0.0.5", "status_code": 200}]))
    graph = ingest(tmp_path, path)
    assert sources(graph.of("endpoint")[0]) == {"http"}
    path.write_text(json.dumps([ffuf_result("http://10.0.0.5/admin")]))
    assert sources(ingest(tmp_path, path, db="2.db").of("endpoint")[0]) == {"ffuf"}


# ── Endpoints and virtual hosts ─────────────────────────────────────


@pytest.mark.parametrize(("address", "literal", "_family"), FAMILIES)
def test_virtual_hosts_on_one_port_stay_separate(
    tmp_path: Path, address: str, literal: str, _family: str
) -> None:
    probe = httpx_file(
        tmp_path / "h.jsonl",
        *({"url": f"https://{h}:9443/admin", "status_code": 200, "title": h, "host": address, "port": "9443"}
          for h in ("a.test", "b.test")))
    fuzz = ffuf_file(tmp_path / "f.json", *(
        ffuf_result(f"https://{literal}:9443/admin", host)
        for host in ("a.test:9443", "B.test", "c.test:9443", literal)))
    graph = ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(9443, NGINX_TLS), address=address), probe, fuzz)
    urls = {f"https://{h}:9443/admin" for h in ("a.test", "b.test", "c.test", literal)}
    assert set(graph.labels("endpoint")) == urls
    # Found by both tools, or by one: never doubled and never swapped.
    assert {graph.label(e["id"]): sources(e) for e in graph.of("endpoint")} == {
        f"https://{h}:9443/admin": {"http", "ffuf"} if h in ("a.test", "b.test") else {"ffuf"}
        for h in ("a.test", "b.test", "c.test", literal)}
    assert graph.one("endpoint", "https://a.test:9443/admin")["title"] == "a.test"
    # One server answers for all of them, and each belongs to its own name.
    assert graph.edges("contains") == {(f"{address} 9443/tcp https", url) for url in urls}
    assert {pair for pair in graph.edges("exposes") if "://" in pair[1]} == {
        (h, f"https://{h if h != address else literal}:9443/admin") for h in ("a.test", "b.test", "c.test", address)}
    # ffuf's Host header alone does not show where c.test points.
    assert graph.edges("resolves_to") == {("a.test", address), ("b.test", address)}


def test_endpoint_identity_is_the_url() -> None:
    def key(url: str, **fields: Any) -> str:
        return Endpoint(host_id="h", url=url, **fields).id

    base = key("https://a.test/x")
    assert base == key("HTTPS://A.TEST:443/x") == key("https://a.test//x", service_id="service_1", status_code=403)
    others = ["http://a.test/x", "https://a.test:8443/x", "https://a.test/X", "https://a.test/x/",
              "https://a.test/x?q=1"]
    assert len({base, *map(key, others)}) == 1 + len(others)
    # Fields cannot contradict the URL.
    odd = Endpoint(host_id="h", url="https://a.test:9443/", scheme="http", port=80)
    assert (odd.scheme, odd.port) == ("https", 9443)


def test_same_endpoint_keeps_every_tool_and_its_confidence(tmp_path: Path) -> None:
    probe = httpx_file(tmp_path / "h.jsonl", {
        "url": "http://10.0.0.5/admin", "status_code": 200, "title": "Admin", "tech": ["PHP"],
        "content_type": "text/html"})
    fuzz = ffuf_file(tmp_path / "f.json", ffuf_result("http://10.0.0.5/admin", status=403))
    [endpoint] = ingest(tmp_path, probe, fuzz).of("endpoint")
    by_tool = {e["source"]: e for e in endpoint["evidence"]}
    assert (by_tool["http"]["raw"]["status_code"], by_tool["ffuf"]["raw"]["status"]) == (200, 403)
    # ffuf's own certainty is not mixed with the combined one.
    assert endpoint["metadata"]["ffuf_confidence"] == by_tool["ffuf"]["confidence"]
    assert (endpoint["title"], endpoint["technologies"]) == ("Admin", ["php"])


def test_bare_httpx_input_uses_the_scheme_and_port_fields(tmp_path: Path) -> None:
    graph = ingest(tmp_path, httpx_file(
        tmp_path / "h.jsonl",
        {"input": "a.test", "scheme": "https", "port": "9443", "status_code": 200, "host_ip": "10.0.0.5",
         "host": "a.test"},
        {"input": "b.test:8080", "status_code": 200},
        {"url": "https://down.test/", "failed": True}, {"url": "http://bad.test:99999/", "status_code": 200}))
    assert graph.labels("endpoint") == ["http://b.test:8080/", "https://a.test:9443/"]
    assert graph.labels("service") == ["10.0.0.5 9443/tcp https", "b.test 8080/tcp http"]


def test_tools_that_only_know_the_address_keep_the_virtual_host(tmp_path: Path) -> None:
    waf = tmp_path / "wafw00f_x.json"
    waf.write_text(json.dumps([{"url": "http://10.0.0.5:8080", "detected": False, "firewall": "None"}]))
    graph = ingest(tmp_path, waf, request_origins={str(waf): "http://box.test:8080"})
    assert graph.labels("endpoint") == ["http://box.test:8080/"]
    assert graph.labels("service") == ["10.0.0.5 8080/tcp http"]
    assert all(sources(a) == {"wafw00f"} for a in graph.report["assets"])
    assert ingest(tmp_path, waf, db="2.db").labels("endpoint") == ["http://10.0.0.5:8080/"]


# ── What nmap's ports mean ──────────────────────────────────────────

UNKNOWN_FP = ('name="unknown" method="table" conf="3" '
              'servicefp="SF-Port5001:%r(GetRequest,11,&quot;HTTP/1.1 200 OK&quot;)"')
TITLE = '<script id="http-title" output="Hi"/>'
CERT = '<script id="ssl-cert" output="Subject: commonName=x"/>'


@pytest.mark.parametrize(("port", "xml", "web", "tls"), [
    (9443, port_xml(9443, NGINX_TLS), True, True),
    (9443, port_xml(9443, NGINX_PLAIN), True, False),
    (8443, port_xml(8443, NGINX_PLAIN), True, False),  # used to be https by its number
    (443, port_xml(443, NGINX_PLAIN, extra=CERT), True, True),
    (443, port_xml(443, 'name="ssl/http" method="probed"'), True, True),
    (4443, port_xml(4443, 'name="https" method="table"'), True, True),
    (443, port_xml(443), True, True),
    (443, port_xml(443, 'name="tcpwrapped" method="probed"'), True, True),
    (8080, port_xml(8080, 'name="http-proxy" method="table"'), True, False),
    (5001, port_xml(5001, UNKNOWN_FP), True, False),
    (9000, port_xml(9000, 'name="cslistener" method="table"', extra=TITLE), True, False),
    (9000, port_xml(9000, 'name="cslistener" method="table"'), False, False),
    (593, port_xml(593, RPC), False, False),
    (49670, port_xml(49670, 'name="ncacn_http" tunnel="ssl" method="probed"'), False, True),
    (593, port_xml(593, 'name="http-rpc-epmap" method="table"'), False, False),
    (135, port_xml(135, 'name="msrpc" method="probed"'), False, False),
    (111, port_xml(111, 'name="rpcbind" method="probed"'), False, False),
    (3000, port_xml(3000, 'name="ssh" product="OpenSSH" method="probed"'), False, False),  # used to be a website
    (8080, port_xml(8080, 'name="vnc" method="probed"'), False, False),
    (993, port_xml(993, 'name="imap" tunnel="ssl" method="probed"'), False, True),
    (25, port_xml(25, 'name="smtp" method="probed"', extra=CERT), False, False),  # STARTTLS, not TLS
    (443, port_xml(443, 'name="https" method="probed"', protocol="udp"), False, False),
])
def test_what_is_probed_as_a_website(tmp_path: Path, port: int, xml: str, web: bool, tls: bool) -> None:
    from reconx.recon.pipeline import ReconPipeline

    pipe = ReconPipeline(target=parse_target("10.0.0.5"), workspace=tmp_path / "ws")
    ports = pipe._parse_nmap_ports(nmap_file(tmp_path / "n.xml", xml))
    assert (port in ports["web"], port in ports["ssl"]) == (web, tls) and ports["all"] == [port]
    if web:
        assert [o.scheme for o in pipe._origins(port)] == ["https" if tls else "http"]


def test_rpc_is_a_service_and_not_a_website(tmp_path: Path) -> None:
    graph = ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(593, RPC), port_xml(9443, NGINX_TLS)))
    assert graph.labels("service") == ["10.0.0.5 593/tcp ncacn_http", "10.0.0.5 9443/tcp https"]
    rpc = graph.one("service", "10.0.0.5 593/tcp ncacn_http")
    assert (rpc["product"], rpc["version"], rpc["tls"]) == ("Microsoft Windows RPC over HTTP", "1.0", False)
    assert graph.of("endpoint") == [] and graph.edges("contains") == set()


@pytest.mark.parametrize(("raw", "literal"), [("10.0.0.5", "10.0.0.5"), ("FD00::5", "[fd00::5]")])
def test_commands_address_both_families(tmp_path: Path, raw: str, literal: str) -> None:
    from reconx.recon.pipeline import ReconPipeline
    from reconx.runners.httpx_runner import HttpxRunner
    from reconx.runners.nmap_runner import NmapRunner
    from reconx.runners.sslscan_runner import SslscanRunner

    pipe = ReconPipeline(target=parse_target(raw), workspace=tmp_path / "ws")
    address = pipe.scope.primary_address or ""
    pipe._parse_nmap_ports(nmap_file(
        tmp_path / "n.xml", port_xml(80), port_xml(8443, NGINX_PLAIN), port_xml(9443, NGINX_TLS)))
    ports = [80, 8443, 9443]
    urls = [f"http://{literal}", f"http://{literal}:8443", f"https://{literal}:9443"]
    assert pipe._ports_to_urls(address, ports) == urls
    schemes = {port: pipe._scheme(port) for port in ports}
    assert HttpxRunner(tmp_path).get_stdin_urls(address, ports, schemes).split() == urls
    for mode in ("quick", "full", "stealth"):
        command = NmapRunner(tmp_path).build_command(address, address=address, mode=mode)
        assert ("-6" in command) == (":" in address) and command[-1] == address
    assert SslscanRunner(tmp_path).build_command(address, port=9443)[-1] == f"{literal}:9443"


# ── Graph integrity ─────────────────────────────────────────────────


def full_scan(tmp_path: Path) -> list[Path]:
    """Every tool, with overlaps, conflicts, vhosts and a name-only record."""

    names = '<hostname name="app.test" type="user"/><hostname name="ptr.test" type="PTR"/>'
    return [
        nmap_file(tmp_path / "n1.xml", port_xml(9443, NGINX_TLS), port_xml(593, RPC), port_xml(80, NGINX_PLAIN),
                  port_xml(22, state="filtered"), names=names),
        nmap_file(tmp_path / "n2.xml", port_xml(80, 'name="http" product="nginx" version="1.27.0" method="probed"'),
                  address="fd00::5", names='<hostname name="v6.test" type="user"/>'),
        httpx_file(tmp_path / "h.jsonl",
                   {"url": "https://app.test:9443/admin", "status_code": 200, "webserver": "nginx/1.24.0", "title": "B",
                    "content_type": "text/html", "host": "10.0.0.5"},
                   {"url": "http://[fd00::5]/", "status_code": 200, "webserver": "nginx/1.25.0", "tech": ["x"]},
                   {"url": "http://10.0.0.5/.env", "status_code": 200, "content_type": "text/plain", "title": "A"}),
        ffuf_file(tmp_path / "f1.json", ffuf_result("https://10.0.0.5:9443/admin", "app.test:9443", status=403),
                  ffuf_result("http://app.test/login"), ffuf_result("http://10.0.0.5/.env")),
        ffuf_file(tmp_path / "f2.json", ffuf_result("https://10.0.0.5:9443/admin", "app.test:9443"),
                  ffuf_result("http://v6.test/x", status=301, redirectlocation="/x/")),
    ]


def test_input_order_does_not_matter(tmp_path: Path) -> None:
    files = full_scan(tmp_path)
    orders = [files, files[::-1], *(files[i:] + files[:i] for i in (1, 2, 3)), [files[i] for i in (2, 0, 4, 1, 3)]]
    graphs = [ingest(tmp_path, *order, db=f"{number}.db") for number, order in enumerate(orders)]
    assert len(graphs[0].of("finding")) > 3
    for graph in graphs[1:]:
        assert graph.content() == graphs[0].content()


def test_arrival_order_does_not_matter(tmp_path: Path) -> None:
    """The planner reads files in a fixed order; merging must not rely on it."""

    async def collect() -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        bus = EventBus()
        context = AdapterContext(bus, "run", "deep")

        async def keep(event: Any) -> None:
            found.append(event.payload.to_dict())

        bus.subscribe("asset.*", keep)
        bus.subscribe("relation.created", keep)
        adapters = [NmapAdapter(), HttpAdapter(), FfufAdapter()]
        for path in full_scan(tmp_path):
            for adapter in adapters:
                if adapter.accepts_path(path):
                    await adapter.run(AdapterInput("path", str(path)), context)
        return found

    items = asyncio.run(collect())
    assert len(items) > 60

    def merged(order: list[dict[str, Any]]) -> list[str]:
        dedup = DedupEngine()
        for data in copy.deepcopy(order):
            if "asset_type" in data:
                dedup.ingest_asset(asset_from_dict(data))
            else:
                dedup.ingest_relation(Relation.from_dict(data))
        return Graph({"assets": [a.to_dict() for a in dedup.all_assets()],
                      "relations": [r.to_dict() for r in dedup.all_relations()]}).content()

    expected = merged(items)
    for seed in range(25):
        assert merged(random.Random(seed).sample(items, len(items))) == expected, seed


def test_every_relation_fits_its_assets(tmp_path: Path) -> None:
    graph = ingest(tmp_path, *full_scan(tmp_path))
    kinds = {"resolves_to": ("host", "host"), "runs": ("port", "service"), "contains": ("service", "endpoint")}
    seen = set()
    for relation in graph.report["relations"]:
        kind = relation["relation_type"]
        source, target = graph.by_id[relation["source_id"]], graph.by_id[relation["target_id"]]
        seen.add(kind)
        assert kind != "vulnerable_to"
        assert relation["evidence"], relation  # says who observed it
        assert set(e["fingerprint"] for e in relation["evidence"])
        if kind in kinds:
            assert (source["asset_type"], target["asset_type"]) == kinds[kind]
        if kind == "exposes":
            assert target["host_id"] == source["id"]
            assert target["asset_type"] == "endpoint" or target["state"] == "open"
        if kind == "runs":
            assert target["port_id"] == source["id"] and target["host_id"] == source["host_id"]
        if kind == "contains":
            port = graph.by_id[source["port_id"]]
            assert (port["number"], source["tls"]) == (target["port"], target["scheme"] == "https")
    assert seen == {"resolves_to", "exposes", "runs", "contains", "observed_on"}
    # Nothing is left hanging: each service has its port, each finding its asset.
    assert len(graph.edges("runs")) == len(graph.of("service"))
    assert {e["host_id"] for e in graph.of("endpoint")} <= set(graph.by_id)


@pytest.mark.parametrize(("kind", "source", "target"), [
    ("runs", "host_1", "service_1"), ("exposes", "host_1", "service_1"), ("resolves_to", "host_1", "port_1"),
    ("vulnerable_to", "endpoint_1", "service_1"), ("contains", "service_1", "host_1"),
    ("resolves_to", "host_1", "host_1"),
])
def test_relations_that_make_no_sense_are_refused(kind: str, source: str, target: str) -> None:
    with pytest.raises(ValueError, match="cannot join"):
        Relation(source, kind, target)


# ── Repetition ──────────────────────────────────────────────────────


def test_files_read_at_the_same_time_keep_their_own_evidence(tmp_path: Path) -> None:
    files = [ffuf_file(tmp_path / f"{n}.json", *(ffuf_result(f"http://10.0.0.5/{n}{i}") for i in range(3)))
             for n in "abcdefgh"]
    context = AdapterContext(EventBus(), "run", "deep")
    adapter, seen = FfufAdapter(), []

    async def slow(event: Any) -> None:
        await asyncio.sleep(0)
        if isinstance(event.payload, Service):
            seen.extend(e.raw["source_file"] for e in event.payload.evidence.items)

    async def read_all() -> None:
        context.event_bus.subscribe("asset.*", slow)
        await asyncio.gather(*(adapter.run(AdapterInput("path", str(f)), context) for f in files))

    asyncio.run(read_all())
    assert sorted(seen) == sorted(map(str, files))


def test_repeated_ingestion_changes_nothing(tmp_path: Path) -> None:
    files = full_scan(tmp_path)
    first = ingest(tmp_path, *files)
    assert ingest(tmp_path, *files, *files, db="twice.db").content() == first.content()
    for _ in range(3):
        assert ingest(tmp_path, *files).content() == first.content()


def test_one_run_per_tool_gives_the_same_graph(tmp_path: Path) -> None:
    """Evidence of other tools survives a run that does not include them."""

    files = full_scan(tmp_path)
    together = ingest(tmp_path, *files)
    pairs = [files[:2], [files[2]], files[3:]]
    for number, order in enumerate(itertools.permutations(pairs)):
        for group in order:
            apart = ingest(tmp_path, *group, db=f"apart{number}.db")
        assert apart.labels("service") == together.labels("service")
        for kind in ("resolves_to", "exposes", "runs", "contains"):
            assert apart.edges(kind) == together.edges(kind)
        for asset in together.report["assets"]:
            if asset["asset_type"] != "finding":
                again = apart.by_id[asset["id"]]
                assert sources(again) == sources(asset), (number, asset.get("url") or asset.get("name"))
                assert again["confidence"] == pytest.approx(asset["confidence"])


def test_a_new_scan_replaces_the_same_tools_old_answer(tmp_path: Path) -> None:
    old = nmap_file(tmp_path / "1.xml", port_xml(80, 'name="http" product="nginx" version="1.18.0" method="probed"'))
    new = nmap_file(tmp_path / "2.xml", port_xml(80, NGINX_PLAIN))
    probe = httpx_file(tmp_path / "h.jsonl", {"url": "http://10.0.0.5/", "status_code": 200, "title": "T"})
    first = ingest(tmp_path, old, probe).of("service")[0]
    graph = ingest(tmp_path, new)
    service = graph.of("service")[0]
    assert (service["id"], service["first_seen"]) == (first["id"], first["first_seen"])
    assert (service["version"], service["metadata"].get("conflicts", [])) == ("1.24.0", [])
    assert sources(service) == {"nmap", "http"} and service["confidence"] == first["confidence"]
    assert [f["title"] for f in graph.of("finding")] == ["CVE-2023-44487 may affect nginx 1.24.0"]


def test_stored_data_grows_with_the_input_and_not_its_square(tmp_path: Path) -> None:
    """Every endpoint adds evidence to its service, which must not be stored each time."""

    import sqlite3

    def volume(count: int) -> int:
        fuzz = httpx_file(tmp_path / f"{count}.jsonl", *(
            {"url": f"http://10.0.0.5/p{n}", "status_code": 200} for n in range(count)))
        graph = ingest(tmp_path, fuzz, db=f"{count}.db")
        assert len(graph.of("service")[0]["evidence"]) == count
        with sqlite3.connect(tmp_path / f"{count}.db") as raw:
            return int(raw.execute("SELECT sum(length(payload_json)) FROM events").fetchone()[0])

    assert volume(120) < 5 * volume(30)


def test_a_port_that_closed_is_no_longer_exposed(tmp_path: Path) -> None:
    ingest(tmp_path, nmap_file(tmp_path / "1.xml", port_xml(80, NGINX_PLAIN), port_xml(22, 'name="ssh"')))
    graph = ingest(tmp_path, nmap_file(tmp_path / "2.xml", port_xml(80, state="closed"), port_xml(22, 'name="ssh"')))
    assert graph.edges("exposes") == {("10.0.0.5", "10.0.0.5 22/tcp")}
    assert graph.edges("runs") == {("10.0.0.5 22/tcp", "10.0.0.5 22/tcp ssh")}
    assert graph.one("port", "10.0.0.5 80/tcp")["state"] == "closed"


# ── Databases of older versions ─────────────────────────────────────


def old_database(path: Path) -> None:
    """Rows as the previous version wrote them: one HTTP service for two ports."""

    import sqlite3

    from reconx.core.storage import Storage
    from reconx.utils.hashing import deterministic_id, stable_json

    def legacy(asset: Any, *key: str) -> Any:
        asset.canonical_key = stable_json(key)
        asset.id = deterministic_id(asset.asset_type, asset.canonical_key)
        return asset

    def seen(source: str, **raw: Any) -> EvidenceBag:
        return EvidenceBag([Evidence(source=source, raw=raw, confidence=0.8)])

    host = Host(value="10.0.0.5", evidence=seen("nmap"))
    port = Port(host_id=host.id, number=80, evidence=seen("nmap"))
    scanned = legacy(Service(host_id=host.id, port_id=port.id, name="http", product="nginx", evidence=seen("nmap")),
                     host.id, port.id, "tcp", "http")
    probed = legacy(Service(host_id=host.id, name="http", product="nginx/1.24.0", evidence=EvidenceBag([
        Evidence(source="http", raw={"url": f"http://10.0.0.5{p}/", "scheme": "http"}) for p in ("", ":8080")])),
        host.id, "no-port", "tcp", "http")
    assets, edges = [host, port, scanned, probed], [
        Relation(host.id, "exposes", port.id), Relation(port.id, "runs", scanned.id)]
    for service, source, url in ((probed, "http", "http://10.0.0.5/a"), (None, "ffuf", "http://10.0.0.5/a"),
                                 (probed, "http", "http://10.0.0.5:8080/b")):
        owner = service.id if service else None
        extra = {"input": {"FUZZ": "a"}} if source == "ffuf" else {}
        endpoint = legacy(Endpoint(host_id=host.id, service_id=owner, url=url, status_code=200,
                                   evidence=seen(source, url=url, **extra)), host.id, owner or "no-service", url)
        assets.append(endpoint)
        edges.append(Relation(host.id, "exposes", endpoint.id))
        if owner:
            edges.append(Relation(owner, "contains", endpoint.id))
    storage = Storage(str(path))
    storage.upsert_assets(assets)
    storage.upsert_relations(edges)
    storage.close()
    with sqlite3.connect(path) as raw:
        raw.execute("PRAGMA user_version = 0")


def test_old_database_is_converted_once_and_kept(tmp_path: Path) -> None:
    old_database(tmp_path / "t.db")
    graph = ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(22, 'name="ssh" method="probed"')))
    assert graph.labels("service") == [f"10.0.0.5 {p}" for p in ("22/tcp ssh", "80/tcp http", "8080/tcp http")]
    assert sources(graph.one("service", "10.0.0.5 80/tcp http")) == {"nmap", "http"}
    # One header was stored for two ports, so it proves nothing about either.
    assert graph.one("service", "10.0.0.5 8080/tcp http")["product"] is None
    assert graph.labels("endpoint") == ["http://10.0.0.5/a", "http://10.0.0.5:8080/b"]
    assert sources(graph.one("endpoint", "http://10.0.0.5/a")) == {"http", "ffuf"}
    assert graph.edges("contains") == {("10.0.0.5 80/tcp http", "http://10.0.0.5/a"),
                                       ("10.0.0.5 8080/tcp http", "http://10.0.0.5:8080/b")}
    ingest(tmp_path, tmp_path / "n.xml")
    assert [p.name for p in tmp_path.glob("*.before-upgrade*")] == ["t.db.before-upgrade"]


def test_old_database_does_not_count_one_file_as_three_tools(tmp_path: Path) -> None:
    """wafw00f's file was read by two adapters, and stored as neither's own."""

    old_database(tmp_path / "t.db")
    from reconx.core.storage import Storage

    raw = {"url": "http://10.0.0.5", "detected": True, "firewall": "X"}
    host = Host(value="10.0.0.5")
    storage = Storage(str(tmp_path / "t.db"))
    endpoint = Endpoint(host_id=host.id, url="http://10.0.0.5/", confidence=0.97, evidence=EvidenceBag([
        Evidence(source=source, raw=raw, confidence=0.8) for source in ("http", "ffuf")]))
    storage.upsert_asset(endpoint)
    storage.upsert_relation(Relation(host.id, "exposes", endpoint.id, 0.97, evidence=endpoint.evidence))
    assert storage.upgrade_identities() is not None
    [found] = [a for a in storage.load_assets(asset_type="endpoint") if a.id == endpoint.id]
    [edge] = [r for r in storage.load_relations() if r.target_id == endpoint.id]
    storage.close()
    for record in (found, edge):
        assert [e.source for e in record.evidence.items] == ["wafw00f"]
        assert record.confidence == pytest.approx(0.72)


def test_new_database_needs_no_conversion(tmp_path: Path) -> None:
    ingest(tmp_path, nmap_file(tmp_path / "n.xml", port_xml(80, NGINX_PLAIN)))
    ingest(tmp_path, tmp_path / "n.xml")
    assert not list(tmp_path.glob("*.before-upgrade*"))
