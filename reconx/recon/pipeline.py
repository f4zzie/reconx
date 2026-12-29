"""Phase-based recon pipeline with live terminal output.

Intelligent tool chaining:
  1. Nmap → observes domains in redirects/certs/PTR records
  2. For observed domains that are in scope → vhost/subdomain enum with ffuf
  3. Service-specific tools based on discovered ports
  4. Dir enum + optional web checks

Every destination comes from :class:`~reconx.core.scope.ScopePolicy`. Discovered
names are recorded, but receive no traffic unless authorised with ``--scope``.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import socket
import threading
import time
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reconx.adapters.utils import pick_first, safe_int
from reconx.core.ffuf_classification import (
    BaselineProfile,
    BodyEvidence,
    Classification,
    FFUFClassification,
    ResponseClassifier,
    build_baseline,
    build_fingerprint,
    fingerprint_from_record,
    merge_baselines,
)
from reconx.core.scope import NAME_BY_PTR, Origin, ScopeDecision, ScopeEntry, ScopePolicy
from reconx.core.service_identity import COMMON_TLS_PORTS, read_port
from reconx.recon.pinned_http import can_connect, fetch
from reconx.recon.target import Target
from reconx.runners.base import RunResult
from reconx.runners.body_capture import capture_bodies
from reconx.runners.deps import check_tool
from reconx.runners.ffuf_runner import USER_AGENT, FfufRunner
from reconx.utils.normalization import format_url
from reconx.utils.terminal import clean, escape, show

logger = logging.getLogger(__name__)

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

# Ports taken for TLS when nmap could not tell.
SSL_PORTS = set(COMMON_TLS_PORTS)
SMB_PORTS = {139, 445}

BASELINE_PROBES = 6
# ffuf's own download limit (MAX_DOWNLOAD_SIZE).
FFUF_MAX_BODY = 5 * 1024 * 1024

# Blocked hosts printed per phase; the full list is always in scope.json.
MAX_BLOCKED_SHOWN = 15


def reverse_lookup(address: str, timeout: float = 5.0) -> list[str]:
    """PTR names for an address, bounded so a dead resolver cannot stall a scan."""

    names: list[str] = []

    def lookup() -> None:
        try:
            host, aliases, _ = socket.gethostbyaddr(address)
            names.extend([host, *aliases])
        except (OSError, UnicodeError):
            pass

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    return list(names)


@dataclass
class ReconResult:
    target: Target
    workspace: Path
    output_files: list[Path] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    web_ports: list[int] = field(default_factory=list)
    ssl_ports: list[int] = field(default_factory=list)
    smb_ports: list[int] = field(default_factory=list)
    web_urls: list[str] = field(default_factory=list)
    discovered_domains: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    has_waf: bool = False
    waf_name: str | None = None
    is_wordpress: bool = False
    total_duration: float = 0.0
    # FFUF baselines keyed by output file path, used to classify results with
    # identical rules whether they are displayed live or imported later.
    ffuf_baselines: dict[str, BaselineProfile] = field(default_factory=dict)
    # Derived body evidence per ffuf output file, by ffuf's "resultfile".
    ffuf_bodies: dict[str, dict[str, BodyEvidence]] = field(default_factory=dict)
    # Every destination considered, with the reason it was allowed or refused.
    scope_decisions: list[ScopeDecision] = field(default_factory=list)
    # Names known for scanned addresses; nmap runs without DNS, so its XML has none.
    # Each name comes with the basis it was assigned on, see reconx.core.scope.
    host_names: dict[str, dict[str, str]] = field(default_factory=dict)
    # What was asked for, by output file, where the tool only reports the address.
    request_origins: dict[str, str] = field(default_factory=dict)
    cancelled: bool = False
    # Tool failures as "tool: reason", in the order they happened.
    failures: list[str] = field(default_factory=list)
    port_scan_ok: bool = False


class ReconPipeline:
    def __init__(
        self,
        target: Target,
        workspace: Path,
        *,
        mode: str = "full",
        console: Any = None,
        no_ffuf: bool = False,
        wordlist: str | None = None,
        scope: ScopePolicy | list[ScopeEntry] | None = None,
        tool_timeout: float | None = None,
    ):
        self.target = target
        # Raises ValueError for an unusable target, before anything is created.
        self.scope = scope if isinstance(scope, ScopePolicy) else ScopePolicy(target, scope or [])
        self._observed_in: dict[str, str] = {}
        self.tool_timeout = tool_timeout
        # Absolute, because it is also the working directory of every tool.
        self.workspace = workspace = Path(workspace).absolute()
        workspace.mkdir(parents=True, exist_ok=True)
        self.mode = mode
        self.c = console or (Console() if HAS_RICH else None)
        self.no_ffuf = no_ffuf
        self.wordlist = wordlist
        # FFUF baselines keyed by output file path -> BaselineProfile. Built from
        # random nonexistent paths so soft-404 / wildcard classification is
        # origin- (and virtual-host-) specific.
        self.ffuf_baselines: dict[str, BaselineProfile] = {}
        # Whether each web port speaks TLS, as far as nmap showed it.
        self._tls: dict[int, bool] = {}

    def run(self) -> ReconResult:
        r = ReconResult(target=self.target, workspace=self.workspace, ffuf_baselines=self.ffuf_baselines)
        start = time.monotonic()
        self._banner()
        try:
            self._run_phases(r)
        except KeyboardInterrupt:
            # The running tool is already stopped; finished phases stay usable.
            r.cancelled = True
            self._say("\n  [bold yellow]Scan cancelled; keeping the results of finished phases[/]")
        finally:
            self._finish_scope(r)
            r.total_duration = time.monotonic() - start
        return r

    def _run_phases(self, r: ReconResult) -> None:
        # Passive recon for domain targets
        if self.target.kind == "domain" and self.mode != "quick":
            self._phase_passive(r)

        # Port scan (always)
        self._phase_portscan(r)

        self._report_observed(r.discovered_domains)

        if self.mode == "quick":
            return

        # Subdomain/vhost enum if we found a domain
        if r.discovered_domains and self.mode != "quick" and not self.no_ffuf:
            self._phase_vhost_enum(r)

        # Service enum on web ports
        if r.web_ports:
            self._phase_service_enum(r)
            if not self.no_ffuf:
                self._phase_dir_enum(r)

        # SMB enum
        if r.smb_ports and self._has("enum4linux"):
            self._phase_smb_enum(r)

        self._phase_optional_web_checks(r)

    # ── Scope ─────────────────────────────────────────────────────────────

    def _report_observed(self, names: list[str], source: str = "scan output") -> None:
        """Show which observed names are out of scope, and why."""

        blocked = [
            decision for name in names
            if not (decision := self.scope.check(name, source=self._observed_in.get(name, source))).allowed
        ]
        for decision in blocked[:MAX_BLOCKED_SHOWN]:
            self._say(f"    [yellow]⊘ not scanned:[/] {escape(decision.host)} — {escape(decision.reason)}")
        if len(blocked) > MAX_BLOCKED_SHOWN:
            self._say(f"    [yellow]⊘ {len(blocked) - MAX_BLOCKED_SHOWN} more not scanned; see scope.json[/]")

    def _finish_scope(self, r: ReconResult) -> None:
        r.scope_decisions = list(self.scope.decisions)
        r.host_names = self.scope.names_by_address()
        address = self.scope.primary_address
        for name, source in self._observed_in.items():
            if address and source == "PTR record":
                r.host_names.setdefault(address, {}).setdefault(name, NAME_BY_PTR)
        (self.workspace / "scope.json").write_text(
            json.dumps({"target": self.target.value, "decisions": [d.to_dict() for d in r.scope_decisions]}, indent=2),
            encoding="utf-8",
        )

    def _say(self, markup: str) -> None:
        if self.c and HAS_RICH:
            show(self.c, markup, clean(markup))

    def _timeout(self, default: float) -> float:
        return self.tool_timeout or default

    def _scheme(self, port: int) -> str:
        return "https" if self._tls.get(port, port in SSL_PORTS) else "http"

    def _origins(self, port: int) -> list[Origin]:
        """Authorised origins on a port: the target, then each ``--scope`` host."""

        scheme = self._scheme(port)
        hosts = [self.scope.target_host, *self.scope.extra_hosts]
        return [origin for host in hosts if (origin := self.scope.origin(host, port, scheme)) is not None]

    def _fingerprint_origin(self, port: int) -> Origin | None:
        """The origin for single-shot tools.

        A bare IP usually only redirects to its virtual host, so the first
        authorised name on the target address is preferred.
        """

        origins = [o for o in self._origins(port) if o.address == self.scope.primary_address]
        return next((o for o in origins if o.is_virtual_host), origins[0] if origins else None)

    # ── Phase: Passive Recon ──────────────────────────────────────────────

    def _phase_passive(self, r: ReconResult):
        domain = self.target.domain or self.target.value
        if self._has("subfinder"):
            self._header("SUBFINDER", f"Subdomain Enumeration — {domain}")
            from reconx.runners.subfinder_runner import SubfinderRunner
            runner = SubfinderRunner(self.workspace)
            run = runner.run_live(domain, timeout=self._timeout(120), console=self.c,
                line_filter=lambda l: f"    [green]→[/] [bold]{escape(l.strip())}[/]" if l.strip() else None)
            if run.output_path:
                r.subdomains = [l.strip() for l in run.output_path.read_text().splitlines() if l.strip()]
                r.output_files.append(run.output_path)
            self._done(r, run, f"{len(r.subdomains)} subdomain(s) found")

    # ── Phase: Port Scan ──────────────────────────────────────────────────

    def _phase_portscan(self, r: ReconResult):
        self._header("NMAP", f"Scanning {self.target.value}")
        from reconx.runners.nmap_runner import NmapRunner
        runner = NmapRunner(self.workspace)
        nmap_mode = "quick" if self.mode == "quick" else "full"

        def filt(line):
            l = escape(line.strip())
            if not l:
                return None
            if "/tcp" in l or "/udp" in l:
                return f"    [bold green]{l}[/]"
            if l.startswith("PORT") or l.startswith("SERVICE"):
                return f"    [bold cyan]{l}[/]"
            if "OS details:" in l or "Running:" in l:
                return f"    [bold yellow]{l}[/]"
            if l.startswith("|"):
                return f"    [dim cyan]{l}[/]"
            if l.startswith("Nmap scan report") or l.startswith("Nmap done"):
                return f"    [dim]{l}[/]"
            if "redirect" in l.lower():
                return f"    [bold magenta]{l}[/]"
            if "WARNING" in l or "Note:" in l or l.startswith("Starting"):
                return None
            return f"    [dim]{l}[/]"

        if self.target.kind != "cidr" and self.scope.primary_address is None:
            self._report_observed([self.target.value], "target")
            return
        if note := runner.privilege_note(nmap_mode):
            self._say(f"    [yellow]⚠ {note}[/]")
        # An interrupted nmap leaves no usable XML, so ranges get far more time.
        limit = self._timeout(4 * 3600 if self.target.kind == "cidr" else 900)
        run = runner.run_live(self.target.value, timeout=limit, console=self.c,
                               line_filter=filt, mode=nmap_mode, address=self.scope.primary_address,
                               hostname=self.scope.target_host if self.target.kind == "domain" else None)
        r.port_scan_ok = run.success
        if run.success and run.output_path:
            r.output_files.append(run.output_path)
            ports = self._parse_nmap_ports(run.output_path)
            r.open_ports = ports["all"]
            r.web_ports = ports["web"]
            r.ssl_ports = ports["ssl"]
            r.smb_ports = ports["smb"]
            r.web_urls = self._ports_to_urls(self.target.value, r.web_ports)

            # Extract domains from nmap (redirects, certs, hostnames)
            domains = self._extract_domains_from_nmap(run.output_path)
            if self.scope.primary_address:
                for name in reverse_lookup(self.scope.primary_address):
                    if name.lower() != self.target.value:
                        self._observed_in.setdefault(name.lower(), "PTR record")
                        domains = sorted({*domains, name.lower()})
            r.discovered_domains = domains
            if domains and self.c and HAS_RICH:
                self.c.print(f"    [bold magenta]Domains found: {escape(', '.join(domains))}[/]")

        self._done(r, run, f"{len(r.open_ports)} open ports | web: {r.web_ports}")

    # ── Phase: VHost/Subdomain Enum ───────────────────────────────────────

    def _phase_vhost_enum(self, r: ReconResult):
        runner = FfufRunner(self.workspace)

        # Vhost discovery only varies the Host header; every request goes to the
        # pinned address of an authorised domain.
        port = 80 if 80 in r.web_ports or not r.web_ports else r.web_ports[0]
        scheme = self._scheme(port)
        known = set(r.subdomains)

        for domain in r.discovered_domains:
            origin = self.scope.origin(domain, port, scheme, source=self._observed_in.get(domain))
            if origin is None:
                continue
            self._header("FFUF", f"VHost/Subdomain Enum — *.{domain}")
            port_suffix = origin.host_header.removeprefix(origin.host)
            run, classified, _ = self._run_ffuf(
                r, runner, origin.address, origin.url,
                vhost_domain=domain, url=origin.connect_url, port_suffix=port_suffix,
                sni=domain if scheme == "https" else None)

            if run.output_path:
                subs = [c.fuzz_value for c in classified if c.is_endpoint_worthy]
                for sub in subs:
                    full = f"{sub}.{domain}"
                    if full not in r.subdomains:
                        r.subdomains.append(full)

            # Show found subdomains clearly
            if r.subdomains and self.c and HAS_RICH:
                self.c.print("\n  [bold green]Found subdomains:[/]")
                for s in r.subdomains:
                    self.c.print(f"    [bold cyan]• {escape(s)}[/]")
            self._done(r, run, f"{len(r.subdomains)} subdomain(s)")
        self._report_observed([s for s in r.subdomains if s not in known], "vhost enumeration")

    # ── Phase: Service Enum ───────────────────────────────────────────────

    def _phase_service_enum(self, r: ReconResult):
        origin = self._fingerprint_origin(r.web_ports[0])
        if origin is None:
            self._report_observed([self.scope.target_host], "target")
            return
        host_header = origin.host_header if origin.is_virtual_host else None

        # WAF
        if self._has("wafw00f"):
            self._header("WAFW00F", "WAF Detection")
            from reconx.runners.wafw00f_runner import Wafw00fRunner
            runner = Wafw00fRunner(self.workspace)

            def waf_filt(l):
                l = escape(l.strip())
                if not l:
                    return None
                if "no waf" in l.lower() or "no firewall" in l.lower():
                    return "    [bold green]✓ No WAF detected[/]"
                if "is behind" in l.lower():
                    return f"    [bold red]⚠ {l}[/]"
                if l.startswith("[*]"):
                    return f"    [dim]{l}[/]"
                return None

            run = runner.run_live(origin.connect_url, timeout=self._timeout(60), console=self.c, line_filter=waf_filt,
                                  host_header=host_header)
            if run.output_path:
                r.output_files.append(run.output_path)
                if origin.is_virtual_host:
                    r.request_origins[str(run.output_path)] = origin.url
                r.has_waf, r.waf_name = self._parse_waf(run.output_path)
            if r.has_waf:
                message = f"[red]WAF: {escape(str(r.waf_name))}[/]"
            else:
                message = "[green]No WAF[/]" if run.success else "WAF check incomplete"
            self._done(r, run, message)

        # WhatWeb
        if self._has("whatweb"):
            self._header("WHATWEB", "Technology Fingerprinting")
            from reconx.runners.whatweb_runner import WhatwebRunner
            runner = WhatwebRunner(self.workspace)
            run = runner.run_live(origin.connect_url, timeout=self._timeout(120), console=self.c, host_header=host_header,
                line_filter=lambda l: f"    [cyan]{escape(l.strip())}[/]" if l.strip() and "ERROR" not in l else None)
            if run.output_path:
                r.output_files.append(run.output_path)
                r.technologies = self._parse_whatweb(run.output_path)
                r.is_wordpress = any("wordpress" in t.lower() for t in r.technologies)
            if r.technologies and self.c and HAS_RICH:
                self.c.print("\n  [bold green]Technologies detected:[/]")
                for t in r.technologies:
                    color = "bold red" if "wordpress" in t.lower() else "cyan"
                    self.c.print(f"    [{color}]• {escape(t)}[/]")
            self._done(r, run, f"{len(r.technologies)} tech(s)")

        # httpx (only if Go version is available)
        from reconx.runners.httpx_runner import HttpxRunner
        runner = HttpxRunner(self.workspace)
        if runner.available:
            self._header("HTTPX", "HTTP Probing")
            stdin_data = runner.get_stdin_urls(
                self.target.value, r.web_ports, {port: self._scheme(port) for port in r.web_ports})

            def httpx_filt(line):
                if not line.strip():
                    return None
                try:
                    d = json.loads(line)
                    code = d.get("status_code", "?")
                    url = escape(clean(str(d.get("url", "?"))))
                    title = escape(clean(str(d.get("title", ""))))
                    techs = escape(clean(", ".join(d.get("tech", []))))
                    c = "green" if 200 <= int(code) < 300 else "yellow" if int(code) < 400 else "red"
                    parts = f"[{c}][{code}][/] [bold]{url}[/]"
                    if title:
                        parts += f"  {title}"
                    if techs:
                        parts += f"  [cyan]{techs}[/]"
                    return f"    {parts}"
                except Exception:
                    if line.strip():
                        return f"    [dim]{escape(line.strip())}[/]"
                    return None

            run = runner.run_live(self.target.value, timeout=self._timeout(120), console=self.c,
                                   line_filter=httpx_filt, stdin_data=stdin_data, ports=r.web_ports,
                                   allow=self.scope.target_addresses)
            if run.output_path:
                r.output_files.append(run.output_path)
            self._done(r, run, f"{run.stdout_lines} endpoint(s)")
        else:
            if self.c and HAS_RICH:
                self.c.print("\n  [yellow]⚠ httpx-toolkit not installed (apt install httpx-toolkit) — skipping HTTP probe[/]")

        # SSL
        if r.ssl_ports and self._has("sslscan"):
            for port in r.ssl_ports[:2]:
                ssl_origin = self._fingerprint_origin(port)
                if ssl_origin is None:
                    continue
                self._header("SSLSCAN", f"SSL/TLS (port {port})")
                from reconx.runners.sslscan_runner import SslscanRunner
                sr = SslscanRunner(self.workspace)
                run = sr.run_live(self.target.value, timeout=self._timeout(60), console=self.c,
                    line_filter=lambda l: f"    [red]{escape(l.strip())}[/]" if "vulnerable" in l.lower() or "weak" in l.lower()
                        else f"    [green]{escape(l.strip())}[/]" if "accepted" in l.lower()
                        else f"    [dim]{escape(l.strip())}[/]" if l.strip() else None,
                    port=port, address=ssl_origin.address,
                    sni=ssl_origin.host if ssl_origin.is_virtual_host else None)
                if run.output_path:
                    r.output_files.append(run.output_path)
                self._done(r, run, f"Port {port}")

    # ── Phase: SMB Enum ───────────────────────────────────────────────────

    def _phase_smb_enum(self, r: ReconResult):
        self._header("ENUM4LINUX", "SMB Enumeration")
        from reconx.runners.enum4linux_runner import Enum4linuxRunner
        runner = Enum4linuxRunner(self.workspace)
        address = self.scope.primary_address
        if address is None:
            return
        run = runner.run_live(address, timeout=self._timeout(300), console=self.c,
            line_filter=lambda l: f"    [bold yellow]{escape(l)}[/]" if l.startswith("[+]")
                else f"    [red]{escape(l)}[/]" if l.startswith("[-]")
                else f"    [dim]{escape(l)}[/]" if l.strip() and not l.startswith("[*]") else None)
        if run.output_path:
            r.output_files.append(run.output_path)
        self._done(r, run, "SMB enum complete")

    # ── Phase: Dir Enum ───────────────────────────────────────────────────

    def _phase_dir_enum(self, r: ReconResult):
        runner = FfufRunner(self.workspace)

        # The target plus every host authorised with --scope. Observed domains and
        # subdomains are not in this list; _report_observed says why.
        origins = [origin for port in r.web_ports for origin in self._origins(port)]

        for origin in origins:
            base, port = origin.url, origin.port
            self._header("FFUF", f"Directory Enum → {base}")
            # Ports were found on the target; another address may not have them.
            if origin.address != self.scope.primary_address and not can_connect(origin):
                self._say(f"    [yellow]⊘ skipped: {origin.address}:{port} is not reachable[/]")
                continue
            run, classified, baseline = self._run_ffuf(
                r, runner, self.target.value, base,
                url=f"{origin.connect_url}/FUZZ", port=port, wordlist=self.wordlist,
                origin_host=origin.host,
                host_header=origin.host_header if origin.is_virtual_host else None,
                sni=origin.host if origin.is_virtual_host and origin.scheme == "https" else None)
            if run.output_path:
                self._show_ffuf(base, classified, baseline)
            self._done(r, run, f"Port {port}")

    def _phase_optional_web_checks(self, r: ReconResult) -> None:
        # Nikto
        origin = self._fingerprint_origin(r.web_ports[0]) if r.web_ports else None
        if origin is None:
            return
        vhost = origin.host if origin.is_virtual_host else None

        if self._has("nikto"):
            port = origin.port
            self._header("NIKTO", f"Web Vuln Scan (port {port})")
            from reconx.runners.nikto_runner import NiktoRunner
            nikto = NiktoRunner(self.workspace)

            def nikto_filt(l):
                l = escape(l.strip())
                if not l or l.startswith("-"):
                    return None
                if l.startswith("+"):
                    if "OSVDB" in l or "vulnerability" in l.lower():
                        return f"    [bold red]{l}[/]"
                    return f"    [yellow]{l}[/]"
                return None

            run = nikto.run_live(self.target.value, timeout=self._timeout(150), console=self.c,
                                 line_filter=nikto_filt, port=port, url=origin.connect_url, vhost=vhost)
            if run.output_path:
                r.output_files.append(run.output_path)
                items = self._parse_nikto_findings(run.output_path)
                if items and self.c and HAS_RICH:
                    self.c.print("\n  [bold green]Nikto findings:[/]")
                    for item in items:
                        self.c.print(f"    [yellow]• {escape(clean(item))}[/]")
            self._done(r, run, f"Port {port}")

        # WPScan
        if r.is_wordpress and self._has("wpscan"):
            self._header("WPSCAN", "WordPress Scan")
            from reconx.runners.wpscan_runner import WpscanRunner
            wpscan = WpscanRunner(self.workspace)
            run = wpscan.run_live(self.target.value, timeout=self._timeout(300), console=self.c,
                line_filter=lambda l: f"    [bold red]{escape(l)}[/]" if "VULNERABLE" in l
                    else f"    [yellow]{escape(l)}[/]" if l.startswith("[+]") or l.startswith("[!]")
                    else None,
                url=origin.connect_url, vhost=origin.host_header if vhost else None)
            if run.output_path:
                r.output_files.append(run.output_path)
            self._done(r, run, "WordPress scan")

    # ── Helpers ───────────────────────────────────────────────────────────

    def _has(self, name: str) -> bool:
        return check_tool(name).installed

    def _ffuf_result_filter(self, line: str):
        """Only show actual ffuf findings, skip all noise."""
        l = clean(line).strip()
        if not l:
            return None
        # Skip ffuf banner, progress, config lines
        if any(x in l for x in [":: ", "________________________________________________",
               "FUZZ", "v2.", "v1.", ":: Progress"]):
            return None
        # Result lines have [Status: XXX,
        if "[Status:" in l:
            # Extract the name and status for clean display
            parts = l.split("[Status:", 1)
            name = parts[0].strip()
            status = "[Status:" + parts[1] if len(parts) > 1 else ""
            return f"    [bold green]→[/] [bold]{escape(name)}[/]  [dim]{escape(status)}[/]"
        return None

    def _parse_nmap_ports(self, xml: Path) -> dict:
        ports: dict[str, list[int]] = {"all": [], "web": [], "ssl": [], "smb": []}
        try:
            tree = ET.parse(xml)
            for p in tree.iter("port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                pid = int(p.get("portid", 0))
                ports["all"].append(pid)
                if p.get("protocol", "tcp") != "tcp":
                    continue  # the tools below speak TCP; UDP 443 is another service
                service = read_port(p)
                tls = service.uses_tls(pid, SSL_PORTS)
                if service.is_web(pid):
                    ports["web"].append(pid)
                    self._tls[pid] = tls
                if tls:
                    ports["ssl"].append(pid)
                if pid in SMB_PORTS or "smb" in service.name or "microsoft-ds" in service.name:
                    ports["smb"].append(pid)
        except Exception as e:
            logger.warning("Nmap parse: %s", e)
        return {k: sorted(set(v)) for k, v in ports.items()}

    def _extract_domains_from_nmap(self, xml: Path) -> list[str]:
        """Extract domain names from nmap output (redirects, hostnames, certs)."""
        domains: set[str] = set()

        def observe(name: str, source: str) -> None:
            domains.add(name)
            self._observed_in.setdefault(name, source)

        try:
            raw = xml.read_text()
            # Redirect targets: "redirect to http://example.htb/"
            for m in re.finditer(r'redirect to https?://([a-zA-Z0-9._-]+\.htb)', raw, re.I):
                observe(m.group(1).lower(), "redirect")
            for m in re.finditer(r'redirect to https?://([a-zA-Z0-9._-]+\.[a-z]{2,})', raw, re.I):
                d = m.group(1).lower()
                if not d.replace(".", "").isdigit():  # Skip IPs
                    observe(d, "redirect")
            # Hostnames from nmap XML
            tree = ET.parse(xml)
            for hn in tree.iter("hostname"):
                name = hn.get("name", "").lower()
                if name and not name.replace(".", "").isdigit():
                    observe(name, "PTR record" if hn.get("type") == "PTR" else "nmap host name")
            # SSL cert commonName / altNames
            for script in tree.iter("script"):
                if script.get("id") in ("ssl-cert", "http-title"):
                    output = script.get("output", "")
                    for m in re.finditer(r'commonName=([a-zA-Z0-9._-]+\.[a-z]{2,})', output):
                        observe(m.group(1).lower(), "certificate")
        except Exception:
            pass
        # Remove the target IP itself
        domains.discard(self.target.value)
        return sorted(domains)

    def _parse_ffuf_results(self, path: Path) -> list[str]:
        """Extract found entries from ffuf JSON output."""
        results = []
        try:
            data = json.loads(path.read_text())
            for r in data.get("results", []):
                inp = r.get("input", {}).get("FUZZ", "")
                if inp:
                    results.append(inp)
        except Exception:
            pass
        return results

    def _ports_to_urls(self, target: str, ports: list[int]) -> list[str]:
        return [format_url(self._scheme(p), target, p) for p in ports]

    def _parse_waf(self, path: Path) -> tuple[bool, str | None]:
        try:
            data = json.loads(path.read_text())
            for e in (data if isinstance(data, list) else [data]):
                if e.get("firewall"):
                    return True, e["firewall"]
        except Exception:
            pass
        return False, None

    def _parse_whatweb(self, path: Path) -> list[str]:
        techs = set()
        try:
            data = json.loads(path.read_text())
            for e in (data if isinstance(data, list) else [data]):
                for n in e.get("plugins", {}):
                    if n not in ("IP", "Country", "HTTPServer", "UncommonHeaders"):
                        techs.add(n)
        except Exception:
            pass
        return sorted(techs)

    def _parse_nikto_findings(self, path: Path) -> list[str]:
        """Parse nikto text output into a list of finding summaries."""
        findings = []
        try:
            for line in path.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                # Nikto findings start with '+'
                if line.startswith("+"):
                    # Skip banner lines like "+ Target IP:" and "+ Start Time:"
                    if any(line.startswith(f"+ {k}") for k in (
                        "Target IP", "Target Hostname", "Target Port",
                        "Start Time", "End Time", "SSL Info",
                        "Server:", "-----------",
                    )):
                        continue
                    # Strip the leading '+ ' prefix
                    finding = line.lstrip("+ ").strip()
                    if finding:
                        findings.append(finding)
        except Exception:
            pass
        return findings

    # ── FFUF baseline + classification ──────────────────────────────

    def _show_ffuf(self, base: str, classified: list[FFUFClassification], baseline: BaselineProfile) -> None:
        """List results by how well they are supported, and count the rejected."""

        if baseline.weakness:
            self._say(f"    [yellow]⚠ {escape(baseline.weakness)}; results below are unverified[/]")
        confirmed = [c for c in classified if c.is_endpoint_worthy and c.classification != Classification.INCONCLUSIVE]
        unsure = [c for c in classified if c.classification == Classification.INCONCLUSIVE]
        for title, style, items in (
            ("Found directories:", "bold cyan", confirmed),
            ("Unverified (cannot be told apart from nonexistent paths):", "yellow", unsure),
        ):
            if items:
                self._say(f"\n  [bold green]{title}[/]")
            for c in items:
                note = f"{c.status_code} {c.classification} {c.confidence:.2f}"
                self._say(f"    [{style}]• {escape(f'{base}/{c.fuzz_value}')}[/] [dim]{note}[/]")
        rejected = len(classified) - len(confirmed) - len(unsure)
        if rejected:
            self._say(f"    [dim]{rejected} result(s) rejected as nonexistent-path responses[/]")

    def _run_ffuf(
        self, r: ReconResult, runner: FfufRunner, target: str, base: str, *,
        vhost_domain: str | None = None, **options: Any,
    ) -> tuple[RunResult, list[FFUFClassification], BaselineProfile]:
        """Run ffuf on one origin and classify what it reports.

        Results are compared with nonexistent paths of the same origin (or, for
        virtual hosts, with nonexistent host names), so that soft 404s and
        wildcards are not presented as discoveries. The baseline comes first:
        bodies are compared with it while ffuf runs, and then deleted.
        """

        baseline = self._build_ffuf_baseline(base, vhost_domain=vhost_domain)
        if vhost_domain:
            options["vhost_domain"] = vhost_domain
        with capture_bodies(self.workspace, ResponseClassifier(baseline=baseline), vhost_domain=vhost_domain) as bodies:
            run = runner.run_live(
                target, timeout=self._timeout(300), console=self.c, line_filter=self._ffuf_result_filter,
                body_dir=bodies.path, **options)
            path = run.output_path
            evidence = bodies.finish() if path else {}
        if path is None:
            return run, [], baseline

        classified = self._classify_ffuf_results(path, baseline, evidence)
        if self._behaviour_changed(classified, baseline):
            baseline = self._build_ffuf_baseline(base, vhost_domain=vhost_domain, earlier=baseline)
            classified = self._classify_ffuf_results(path, baseline, evidence)
        r.output_files.append(path)
        self.ffuf_baselines[str(path)] = r.ffuf_baselines[str(path)] = baseline
        r.ffuf_bodies[str(path)] = evidence
        self._write_ffuf_evidence(runner, path, baseline, classified)
        return run, classified, baseline

    @staticmethod
    def _behaviour_changed(classified: list[FFUFClassification], baseline: BaselineProfile) -> bool:
        """Many errors that no nonexistent path got before the scan.

        Typically a WAF or rate limit that started to block during the scan,
        whose answers would otherwise look like restricted endpoints.
        """

        counts = Counter(c.status_code for c in classified if c.status_code >= 400)
        return any(n >= 10 and status not in baseline.statuses for status, n in counts.items())

    def _write_ffuf_evidence(
        self, runner: FfufRunner, path: Path, baseline: BaselineProfile, classified: list[FFUFClassification]
    ) -> None:
        """Record why each result was accepted or rejected, next to ffuf's file.

        The response bodies are gone by now. The name does not end in ``.json``
        so that importing a workspace does not mistake it for scanner output.
        """

        evidence_path = path.with_suffix(".evidence")
        data = {
            "source": path.name,
            "baseline": baseline.to_dict(),
            "results": [
                {
                    "word": c.fuzz_value, "classification": c.classification, "confidence": c.confidence,
                    "reasons": c.reasons, **c.fingerprint.to_dict(),
                }
                for c in classified
            ],
        }
        try:
            runner.set_aside(evidence_path)
            evidence_path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        except OSError as exc:
            self._say(f"    [yellow]⚠ classification evidence not saved: {escape(str(exc))}[/]")

    def _build_ffuf_baseline(
        self, base_url: str, *, vhost_domain: str | None = None, earlier: BaselineProfile | None = None
    ) -> BaselineProfile:
        """Probe several random nonexistent paths to build an error baseline.

        With ``vhost_domain`` the random part is the virtual host instead of the
        path. Probes go to the pinned address of an authorised origin and, like
        ffuf, do not follow redirects. An out-of-scope URL is not contacted.

        The baseline is origin-specific: multiple random paths are used so a
        single anomalous error response cannot poison calibration. Failures to
        connect are tolerated and simply reduce the sample count. ``earlier``
        is a previous baseline of the same origin to extend.
        """

        import random
        import string

        parts = urlsplit(base_url)
        origin = self.scope.origin(
            parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80), parts.scheme or "http")
        if origin is None:
            return build_baseline([])

        fingerprints = []
        session_seed = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))
        for index in range(BASELINE_PROBES):
            # Different lengths show how much a page grows with the path it repeats.
            padding = "".join(random.choice(string.ascii_lowercase) for _ in range(3 + 5 * index))
            token = f"reconx-null-{session_seed}-{index}-{padding}"
            path, host_header = f"/{token}", origin.host_header
            if vhost_domain:
                path, host_header = "/", f"{token}.{vhost_domain}{origin.host_header.removeprefix(origin.host)}"
            try:
                resp = fetch(origin, path, host_header=host_header, max_bytes=FFUF_MAX_BODY, user_agent=USER_AGENT)
            except (OSError, http.client.HTTPException, ValueError, zlib.error):
                continue

            # ffuf does not read larger bodies: it reports the declared length
            # with zero words and lines.
            size: dict[str, Any] = {"body": resp.body}
            if resp.truncated:
                size = {"length": safe_int(resp.headers.get("content-length")) or 0, "words": 0, "lines": 0}
            fp = build_fingerprint(
                status_code=resp.status,
                url=f"{origin.scheme}://{host_header}{path}",
                redirect_location=resp.headers.get("location"),
                headers=resp.headers,
                fuzz_value=token,
                **size,
            )
            fingerprints.append(fp)

        baseline = build_baseline(fingerprints, requested=BASELINE_PROBES)
        return merge_baselines(earlier, baseline) if earlier else baseline

    def _classify_ffuf_results(
        self, path: Path, baseline: BaselineProfile | None, bodies: dict[str, BodyEvidence] | None = None
    ) -> list[FFUFClassification]:
        """Classify every record in an ffuf JSON output file.

        Returns one :class:`FFUFClassification` per record. Runtime and imported
        results are classified by the same rules (the adapter applies the
        identical :class:`ResponseClassifier` logic).
        """

        classified: list[FFUFClassification] = []
        try:
            data = json.loads(path.read_text())
            records = data.get("results", []) if isinstance(data, dict) else data
        except Exception:
            return classified

        classifier = ResponseClassifier(baseline=baseline)
        for record in records:
            if not isinstance(record, dict):
                continue
            fingerprint = fingerprint_from_record(record, str(pick_first(record, ["url"]) or ""), bodies)
            result = classifier.classify(fingerprint)
            classified.append(FFUFClassification(
                fuzz_value=fingerprint.fuzz_value,
                url=fingerprint.url,
                status_code=fingerprint.status_code,
                classification=result.classification,
                confidence=result.confidence,
                reasons=result.reasons,
                fingerprint=fingerprint,
            ))
        return classified

    # ── Output ────────────────────────────────────────────────────────────

    def _banner(self):
        if self.c and HAS_RICH:
            g = Table.grid(padding=(0, 2))
            g.add_column(style="bold cyan"); g.add_column()
            g.add_row("Target", escape(self.target.value))
            g.add_row("Type", self.target.kind)
            g.add_row("Mode", self.mode)
            self.c.print(Panel(g, title="[bold green]⚡ ReconX", border_style="green", padding=(1, 2)))

    def _header(self, tool: str, desc: str):
        if self.c and HAS_RICH:
            self.c.print(f"\n  [bold white on blue] {tool} [/] [bold]{escape(desc)}[/]")
        else:
            print(f"\n  [{tool}] {desc}")

    def _done(self, r: ReconResult, run: RunResult, msg: str):
        if run.error:
            r.failures.append(f"{run.tool}: {run.error}")
        dur = f" [dim][{run.duration:.1f}s][/]" if run.duration > 0 else ""
        if self.c and HAS_RICH:
            icon = "[bold green]✓[/]" if run.success else "[bold red]✗[/]"
            error = f" [red]{escape(run.error)}[/]" if run.error else ""
            self._say(f"  {icon} {msg}{dur}{error}")
            if run.timed_out:
                self._say("    [dim]--tool-timeout SECONDS raises the limit[/]")
        else:
            print(f"  {'OK' if run.success else 'FAIL'}: {msg}" + (f" ({run.error})" if run.error else ""))
