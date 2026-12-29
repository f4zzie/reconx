"""What a scanner's port entry says about the service behind it.

Used both by the live scan, to decide what to probe, and by the nmap adapter,
so that a port is not a website in one place and something else in the other.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass

# Exact nmap service names that mean a web server. Substrings are not enough:
# "ncacn_http" and "http-rpc-epmap" are Microsoft RPC, not websites.
WEB_SERVICES = frozenset({
    "http", "https", "http-alt", "https-alt", "http-proxy", "http-mgmt", "www", "www-http", "webcache",
})
RPC_SERVICES = frozenset({"ncacn_http", "http-rpc-epmap", "msrpc", "epmap", "rpcbind", "sunrpc"})
# nmap got an answer or a connection, but does not know what it was.
UNIDENTIFIED = frozenset({"", "unknown", "tcpwrapped"})

# Only for ports whose service nmap could not identify.
COMMON_WEB_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9090})
COMMON_TLS_PORTS = frozenset({443, 465, 993, 995, 8443})

PROBED = "probed"  # the service answered as this
PORT_TABLE = "port number"  # the usual service of this port number, nothing was seen


@dataclass(frozen=True, slots=True)
class PortReading:
    """One nmap port entry, reduced to what it supports."""

    name: str  # nmap's service name without an "ssl/" prefix
    basis: str
    tls: bool | None  # None: nothing shows whether the port speaks TLS
    speaks_http: bool  # an HTTP answer was seen

    @property
    def identified(self) -> bool:
        return self.basis == PROBED and self.name not in UNIDENTIFIED

    def is_web(self, port: int) -> bool:
        """Whether to treat the port as a web server.

        Unidentified ports with a usual web port number count too: probing them
        is worthwhile, and only an answer creates an asset.
        """

        if self.name in RPC_SERVICES:
            return False
        if self.speaks_http or self.name in WEB_SERVICES:
            return True
        return not self.identified and port in COMMON_WEB_PORTS

    def uses_tls(self, port: int, tls_ports: frozenset[int] | set[int] = COMMON_TLS_PORTS) -> bool:
        """Whether to speak TLS; the port number only decides without evidence."""

        if self.tls is not None:
            return self.tls
        return self.name in ("https", "https-alt") or port in tls_ports


def read_port(port_node: ET.Element) -> PortReading:
    """Read a ``<port>`` element of nmap's XML output."""

    service = port_node.find("service")
    attributes = service.attrib if service is not None else {}
    name = attributes.get("name", "").strip().lower()
    scripts = {script.get("id", "") for script in port_node.findall("script")}
    # Unidentified services carry nmap's record of their answers.
    speaks_http = "HTTP/1." in attributes.get("servicefp", "") or any(s.startswith("http-") for s in scripts)
    # Without "method" the file is not from nmap itself; take its word.
    basis = PORT_TABLE if attributes.get("method") == "table" else PROBED

    tls: bool | None = None
    if name.startswith("ssl/") or attributes.get("tunnel") == "ssl" or (name == "https" and basis == PROBED):
        tls = True
    elif "ssl-cert" in scripts and (name in WEB_SERVICES or name in UNIDENTIFIED or basis == PORT_TABLE):
        tls = True  # other services, such as smtp, may show a certificate through STARTTLS
    elif attributes.get("method") == "probed" and name not in UNIDENTIFIED:
        tls = False  # version detection tries TLS and would have reported the tunnel
    return PortReading(name.removeprefix("ssl/"), basis, tls, speaks_http)
