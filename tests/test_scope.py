"""Scope policy: default deny, explicit authorisation, pinned destinations.

127.0.0.1 is the authorised target; 127.0.0.2 stands in for a third party.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from reconx.cli.main import build_parser
from reconx.core.scope import ScopePolicy, parse_scope_entry
from reconx.recon.pipeline import ReconPipeline, ReconResult
from reconx.recon.target import parse_target
from tests.conftest import LabServer


class QuietConsole:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def print(self, *args: object, **kwargs: object) -> None:
        self.lines.append(" ".join(str(a) for a in args))

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def no_dns(_host: str) -> list[str]:
    return []


def policy(target: str, *entries: str, resolver: Callable[[str], list[str]] = no_dns) -> ScopePolicy:
    return ScopePolicy(parse_target(target), [parse_scope_entry(e) for e in entries], resolver=resolver)


def pipeline_for(
    tmp_path: Path, target: str, *entries: str, resolver: Callable[[str], list[str]] = no_dns,
    wordlist: str | None = None,
) -> ReconPipeline:
    return ReconPipeline(
        target=parse_target(target),
        workspace=tmp_path / "ws",
        console=QuietConsole(),
        wordlist=wordlist,
        scope=policy(target, *entries, resolver=resolver),
    )


class TestScopeEntrySyntax:
    @pytest.mark.parametrize(
        "raw", ["10.0.0.9", "10.0.0.0/24", "fe80::1", "app.example.htb", "App.Example.HTB.", "app.htb=10.0.0.9"])
    def test_accepts(self, raw: str) -> None:
        parse_scope_entry(raw)

    @pytest.mark.parametrize(
        "raw",
        ["", "*.example.htb", ".example.htb", "http://app.htb", "app.htb:8080", "app.htb/admin", "a.htb,b.htb", "a b",
         "10.0.0.5/24", "0.0.0.0/0", "127.1", "2130706433", "app.htb=other.htb", "app.htb=10.0.0.0/24", "=10.0.0.1"],
    )
    def test_rejects_ambiguous(self, raw: str) -> None:
        with pytest.raises(ValueError, match="scope"):
            parse_scope_entry(raw)

    def test_cli_reports_bad_scope(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit):
            build_parser().parse_args(["scan", "10.0.0.5", "--scope", "*.example.htb"])
        assert "wildcard" in capsys.readouterr().err

    def test_cli_scope_is_repeatable(self) -> None:
        args = build_parser().parse_args(["scan", "10.0.0.5", "--scope", "a.htb", "--scope", "b.htb=10.0.0.9"])
        assert [entry.raw for entry in args.scope] == ["a.htb", "b.htb=10.0.0.9"]


class TestScopePolicy:
    def test_only_target_is_authorised_by_default(self) -> None:
        p = policy("10.0.0.5")
        assert p.check("10.0.0.5").allowed
        denied = p.check("10.0.0.6", source="redirect")
        assert not denied.allowed and "not authorised" in denied.reason

    def test_dns_pointing_at_target_does_not_authorise_a_name(self) -> None:
        p = policy("10.0.0.5", resolver=lambda _h: ["10.0.0.5"])
        decision = p.check("found.example.net", source="PTR record")
        assert not decision.allowed
        assert "--scope found.example.net" in decision.reason and "PTR record" in decision.reason

    def test_no_implicit_subdomain_or_parent(self) -> None:
        p = policy("10.0.0.5", "app.box.htb")
        assert p.check("app.box.htb").allowed
        assert not p.check("dev.app.box.htb").allowed
        assert not p.check("box.htb").allowed

    def test_name_without_dns_is_bound_to_target_address(self) -> None:
        assert policy("10.0.0.5", "box.htb").check("BOX.htb.").address == "10.0.0.5"

    def test_name_resolving_elsewhere_is_refused_with_hint(self) -> None:
        decision = policy("10.0.0.5", "other.htb", resolver=lambda _h: ["10.0.0.9"]).check("other.htb")
        assert not decision.allowed
        assert "10.0.0.9" in decision.reason and "--scope other.htb=10.0.0.9" in decision.reason

    def test_name_plus_authorised_address_is_allowed(self) -> None:
        for entries in (("other.htb", "10.0.0.9"), ("10.0.0.0/28", "other.htb")):
            decision = policy("10.0.0.5", *entries, resolver=lambda _h: ["10.0.0.9"]).check("other.htb")
            assert decision.address == "10.0.0.9"

    def test_explicit_binding_authorises_only_that_name(self) -> None:
        p = policy("10.0.0.5", "other.htb=10.0.0.9")
        assert p.check("other.htb").address == "10.0.0.9"
        assert not p.check("10.0.0.9").allowed

    def test_target_is_resolved_once_and_pinned(self) -> None:
        answers = iter([["10.0.0.5"], ["203.0.113.9"], ["203.0.113.9"]])
        p = policy("box.htb", resolver=lambda _h: next(answers))
        for _ in range(3):
            assert p.check("box.htb").address == "10.0.0.5"
        assert not p.check("203.0.113.9").allowed

    @pytest.mark.parametrize("name", ["2130706433", "127.1", "0x7f.0.0.1", "[::1]", "", "a b", "x@y"])
    def test_odd_host_spellings_are_denied(self, name: str) -> None:
        assert not policy("127.0.0.1").check(name).allowed

    def test_ipv4_mapped_ipv6_is_the_same_address(self) -> None:
        assert policy("10.0.0.5").check("::ffff:10.0.0.5").allowed
        assert not policy("10.0.0.5").check("::ffff:10.0.0.6").allowed

    def test_invalid_target_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="target"):
            policy("http://box.htb/")

    def test_origin_separates_logical_and_connect_url(self) -> None:
        origin = policy("10.0.0.5", "box.htb").origin("box.htb", 8080, "http")
        assert origin is not None
        assert (origin.url, origin.connect_url, origin.host_header) == (
            "http://box.htb:8080", "http://10.0.0.5:8080", "box.htb:8080")
        default = policy("10.0.0.5", "box.htb").origin("box.htb", 443, "https")
        assert default is not None and (default.url, default.host_header) == ("https://box.htb", "box.htb")

    def test_decisions_are_recorded_once(self) -> None:
        p = policy("10.0.0.5")
        for _ in range(3):
            p.check("x.example.net", source="certificate")
        assert [d.host for d in p.decisions if not d.allowed] == ["x.example.net"]


class TestBaselineScope:
    def test_external_redirect_gets_zero_requests(self, lab: Callable[..., LabServer], tmp_path: Path) -> None:
        target, external = lab(), lab("127.0.0.2")
        target.default = (302, b"", f"http://127.0.0.2:{external.port}/sso")
        baseline = pipeline_for(tmp_path, "127.0.0.1")._build_ffuf_baseline(f"http://127.0.0.1:{target.port}")
        assert baseline.sample_count == 6 and baseline.statuses == {302}
        assert len(target.hits) == 6 and external.hits == []

    def test_out_of_scope_url_is_not_probed(self, lab: Callable[..., LabServer], tmp_path: Path) -> None:
        external = lab("127.0.0.2")
        pipe = pipeline_for(tmp_path, "127.0.0.1")
        assert pipe._build_ffuf_baseline(f"http://127.0.0.2:{external.port}").sample_count == 0
        assert external.hits == []

    def test_dns_change_cannot_move_the_destination(self, lab: Callable[..., LabServer], tmp_path: Path) -> None:
        target = lab()
        external = lab("127.0.0.2", target.port)
        answers = iter([["127.0.0.1"]])
        pipe = pipeline_for(tmp_path, "box.htb", resolver=lambda _h: next(answers, ["127.0.0.2"]))
        assert pipe._build_ffuf_baseline(f"http://box.htb:{target.port}").sample_count == 6
        assert target.hosts_seen == {"box.htb"} and external.hits == []


NMAP_XML = """<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="ptr.example.net" type="PTR"/></hostnames><ports><port protocol="tcp" portid="{port}">
<state state="open"/><service name="http"/>
<script id="http-title" output="Did not follow redirect to http://sso.example.org:{port}/login"/>
<script id="ssl-cert" output="Subject: commonName=cert.example.com"/></port></ports></host></nmaprun>"""

STUB_NMAP = """
import sys
args = sys.argv[1:]
open(args[args.index("-oX") + 1], "w").write({xml!r})
"""


class TestPipelineScope:
    def test_discovered_names_get_zero_requests(
        self, lab: Callable[..., LabServer], install_stub: Callable[[str, str], Path], stub_ffuf: Path,
        tmp_path: Path, wordlist: str,
    ) -> None:
        target = lab()
        external = lab("127.0.0.2", target.port)
        target.default = (302, b"", f"http://127.0.0.2:{external.port}/sso")
        install_stub("nmap", STUB_NMAP.format(xml=NMAP_XML.format(port=target.port)))
        # Every observed name resolves to the third party, as in the audit finding.
        pipe = pipeline_for(tmp_path, "127.0.0.1", resolver=lambda _h: ["127.0.0.2"], wordlist=wordlist)
        result = pipe.run()

        assert external.hits == []
        assert target.hits and target.hosts_seen == {"127.0.0.1"}
        assert {"ptr.example.net", "sso.example.org", "cert.example.com"} <= set(result.discovered_domains)
        blocked = {d.host: d.reason for d in result.scope_decisions if not d.allowed}
        assert "PTR" in blocked["ptr.example.net"]
        assert "redirect" in blocked["sso.example.org"]
        assert "certificate" in blocked["cert.example.com"]
        assert "cert.example.com" in pipe.c.text and "--scope" in pipe.c.text
        saved = json.loads((tmp_path / "ws" / "scope.json").read_text())
        assert {d["host"] for d in saved["decisions"] if not d["allowed"]} == set(blocked)

    def test_explicitly_authorised_additional_host_is_scanned(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        target = lab()
        other = lab("127.0.0.2", target.port)
        pipe = pipeline_for(tmp_path, "127.0.0.1", "other.htb=127.0.0.2", wordlist=wordlist)
        pipe._phase_dir_enum(ReconResult(pipe.target, pipe.workspace, web_ports=[target.port]))
        assert other.hosts_seen == {"other.htb"} and (f"other.htb:{other.port}", "/admin") in other.hits
        assert target.hosts_seen == {"127.0.0.1"}

    def test_authorised_vhosts_on_one_port_use_target_ip_and_host_header(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        target = lab()
        # No DNS at all: the usual .htb situation without /etc/hosts.
        pipe = pipeline_for(tmp_path, "127.0.0.1", "a.htb", "b.htb", wordlist=wordlist)
        pipe._phase_dir_enum(ReconResult(pipe.target, pipe.workspace, web_ports=[target.port], subdomains=["c.htb"]))
        assert target.hosts_seen == {"127.0.0.1", "a.htb", "b.htb"}

    def test_domain_target_needs_no_extra_scope(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        target = lab()
        pipe = pipeline_for(tmp_path, "box.htb", resolver=lambda _h: ["127.0.0.1"], wordlist=wordlist)
        pipe._phase_dir_enum(ReconResult(pipe.target, pipe.workspace, web_ports=[target.port]))
        assert target.hosts_seen == {"box.htb"}

    def test_vhost_enumeration_only_for_authorised_domains(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("reconx.runners.ffuf_runner.get_wordlist", lambda _kind: wordlist)
        target = lab()
        pipe = pipeline_for(tmp_path, "127.0.0.1", "box.htb", wordlist=wordlist)
        result = ReconResult(
            pipe.target, pipe.workspace, web_ports=[target.port], discovered_domains=["box.htb", "ptr.example.net"])
        target.sites["admin.box.htb"] = {"/": (200, b"<title>dev</title>" + b"word " * 400, None)}
        pipe._phase_vhost_enum(result)
        assert result.subdomains == ["admin.box.htb"]
        assert not any("example.net" in host for host, _ in target.hits)
        # Finding a vhost does not authorise scanning it.
        target.hits.clear()
        pipe._phase_dir_enum(result)
        assert "admin.box.htb" not in target.hosts_seen


class TestToolCommandsObeyScope:
    def test_ffuf_never_follows_redirects(self) -> None:
        from reconx.runners.ffuf_runner import FfufRunner

        runner = FfufRunner(Path("/tmp/ws"))
        assert "-r=false" in runner.build_command("t")
        assert "-r=false" in runner.build_vhost_command("10.0.0.5", "box.htb")

    def test_nmap_scans_pinned_address_without_dns(self) -> None:
        from reconx.runners.nmap_runner import NmapRunner

        cmd = NmapRunner(Path("/tmp/ws")).build_command("box.htb", address="10.0.0.5", hostname="box.htb")
        assert cmd[-1] == "10.0.0.5" and "-n" in cmd
        assert "http.host=box.htb,tls.servername=box.htb" in cmd

    def test_httpx_is_limited_to_pinned_addresses(self) -> None:
        from reconx.runners.httpx_runner import HttpxRunner

        cmd = HttpxRunner(Path("/tmp/ws")).build_command("box.htb", allow=["10.0.0.5"])
        assert "-follow-redirects" not in cmd and "-follow-host-redirects" in cmd
        assert cmd[cmd.index("-allow") + 1] == "10.0.0.5"

    def test_fingerprinters_stay_on_the_pinned_origin(self, tmp_path: Path) -> None:
        from reconx.runners.nikto_runner import NiktoRunner
        from reconx.runners.sslscan_runner import SslscanRunner
        from reconx.runners.wafw00f_runner import Wafw00fRunner
        from reconx.runners.whatweb_runner import WhatwebRunner
        from reconx.runners.wpscan_runner import WpscanRunner

        url, host = "http://10.0.0.5:8080", "box.htb:8080"
        whatweb = WhatwebRunner(tmp_path).build_command(url, host_header=host)
        assert "--follow-redirect=same-site" in whatweb and f"--header=Host:{host}" in whatweb and whatweb[-1] == url
        wafw00f = Wafw00fRunner(tmp_path).build_command(url, host_header=host)
        assert "-r" in wafw00f and url in wafw00f
        header_lines = Path(wafw00f[wafw00f.index("-H") + 1]).read_text().splitlines()
        assert "Host: box.htb" in header_lines
        assert all(line.count(":") == 1 for line in header_lines)  # wafw00f drops other lines
        nikto = NiktoRunner(tmp_path).build_command("10.0.0.5", port=8080, url=url, vhost="box.htb")
        assert nikto[nikto.index("-h") + 1] == url and nikto[nikto.index("-vhost") + 1] == "box.htb"
        wpscan = WpscanRunner(tmp_path).build_command("10.0.0.5", url=url, vhost=host)
        assert wpscan[wpscan.index("--vhost") + 1] == host
        sslscan = SslscanRunner(tmp_path).build_command("box.htb", port=8443, address="10.0.0.5", sni="box.htb")
        assert sslscan[-1] == "10.0.0.5:8443" and "--sni-name=box.htb" in sslscan


def test_nmap_adapter_keeps_names_known_outside_the_xml(tmp_path: Path) -> None:
    import asyncio

    from reconx.adapters.base import AdapterContext, AdapterInput
    from reconx.adapters.nmap_adapter import NmapAdapter
    from reconx.core.event_bus import EventBus

    xml = tmp_path / "n.xml"
    xml.write_text('<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/></host></nmaprun>')
    bus, hosts = EventBus(), []
    bus.subscribe("asset.host", lambda event: hosts.append(event))
    context = AdapterContext(bus, "run", "deep", metadata={"host_names": {"10.0.0.5": ["box.htb"]}})
    asyncio.run(NmapAdapter().run(AdapterInput("path", str(xml)), context))
    assert (hosts[0].payload.ip, hosts[0].payload.hostname) == ("10.0.0.5", "box.htb")
    assert "host_names" not in hosts[0].metadata


def test_dripping_server_cannot_stall_the_baseline() -> None:
    import socket
    import threading
    import time

    from reconx.core.scope import Origin
    from reconx.recon.pinned_http import fetch

    server = socket.create_server(("127.0.0.1", 0))

    def drip() -> None:
        conn, _ = server.accept()
        try:
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n")
            while True:
                conn.sendall(b"x")
                time.sleep(0.05)
        except OSError:
            conn.close()

    threading.Thread(target=drip, daemon=True).start()
    start = time.monotonic()
    try:
        fetch(Origin("http", "127.0.0.1", server.getsockname()[1], "127.0.0.1"), "/", timeout=0.3)
    except (OSError, ValueError):
        pass
    except Exception as exc:
        assert type(exc).__name__ == "IncompleteRead"
    assert time.monotonic() - start < 2
    server.close()


def test_baseline_over_tls_uses_the_logical_name(tmp_path: Path) -> None:
    import shutil
    import ssl
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from reconx.core.scope import Origin
    from reconx.recon.pinned_http import fetch

    openssl = shutil.which("openssl", path="/usr/bin:/bin:/usr/local/bin")
    if openssl is None:
        pytest.skip("openssl not installed")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-days", "1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            seen.append(self.headers["Host"])
            self.send_response(204)
            self.end_headers()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.sni_callback = lambda _sock, name, _ctx: seen.append(name)
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.handle_request, daemon=True).start()
    port = server.server_address[1]
    assert fetch(Origin("https", "box.htb", port, "127.0.0.1"), "/").status == 204
    assert seen == ["box.htb", f"box.htb:{port}"]
    server.server_close()
