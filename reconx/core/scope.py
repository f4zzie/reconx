"""Default-deny scope policy for active reconnaissance.

Only the target the operator typed is in scope. Names found along the way (PTR
records, certificates, redirects, vhost fuzzing) are observations; they receive
no traffic unless the operator lists them with ``--scope``.

``--scope`` entries, each matched exactly:

``HOST``
    Authorise this one name. It may only be contacted at an address that is
    already authorised. A name without DNS is bound to the target address and
    reached with a Host header, which is the usual ``.htb`` situation.
``HOST=IP``
    Authorise this one name at this one address. DNS is not consulted.
``IP``
    Authorise this address, as a host to scan and as a destination for names.
``CIDR``
    Authorise a range as a destination for names. It starts no scans by itself.

There are no wildcards and a name never implies its subdomains or its parent.
Names are resolved once, when the policy is built. Connections use the pinned
address, so later DNS changes cannot move a destination.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from reconx.recon.target import Target

logger = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]

# How a name came to belong to an address.
NAME_BY_DNS = "dns"  # resolved by this machine (hosts file or DNS)
NAME_BY_OPERATOR = "operator"  # stated with --scope HOST=IP
NAME_ASSUMED = "assumed"  # does not resolve; tried at the target's address
NAME_BY_PTR = "ptr"  # reverse DNS, which the owner of the address can set to anything

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def system_resolver(host: str) -> list[str]:
    """Resolve a name with the operating system (hosts file and DNS)."""

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _parse_ip(value: str) -> IPAddress | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if mapped is not None else address


def _normalize_name(value: str) -> str | None:
    """Return a canonical hostname, or None when the value is not one.

    An all-numeric last label is refused: resolvers read ``127.1`` or
    ``2130706433`` as an IP address, which would hide the real destination.
    """

    name = value.strip().lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        name = name.encode("ascii").decode() if name.isascii() else name.encode("idna").decode()
    except UnicodeError:
        return None
    labels = name.split(".")
    if len(name) > 253 or not all(_LABEL.match(label) for label in labels):
        return None
    if re.fullmatch(r"\d+|0x[0-9a-f]*", labels[-1]):
        return None
    return name


@dataclass(frozen=True, slots=True)
class ScopeEntry:
    """One parsed ``--scope`` value."""

    raw: str
    host: str | None = None
    address: IPAddress | None = None
    network: IPNetwork | None = None


def parse_scope_entry(raw: str) -> ScopeEntry:
    """Parse one ``--scope`` value, refusing anything ambiguous."""

    value = raw.strip()

    def invalid(why: str) -> ValueError:
        return ValueError(f"invalid scope entry {raw!r}: {why}")

    if "*" in value or value.startswith("."):
        raise invalid("wildcard and suffix entries are not supported; list each host")
    if "://" in value:
        raise invalid("use a host name or address, not a URL")

    if "=" in value:
        name_part, _, address_part = value.partition("=")
        name, address = _normalize_name(name_part), _parse_ip(address_part.strip())
        if name is None or address is None:
            raise invalid("expected HOST=IP with one host name and one IP address")
        return ScopeEntry(raw=value, host=name, address=address)

    if "/" in value:
        try:
            network = ipaddress.ip_network(value)
        except ValueError as exc:
            raise invalid(f"not a CIDR range ({exc})") from None
        if network.prefixlen == 0:
            raise invalid("a range covering every address is not a scope")
        return ScopeEntry(raw=value, network=network)

    address = _parse_ip(value)
    if address is not None:
        return ScopeEntry(raw=value, address=address)

    name = _normalize_name(value)
    if name is None:
        raise invalid("expected HOST, HOST=IP, IP or CIDR (ports and lists are not supported)")
    return ScopeEntry(raw=value, host=name)


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Why one destination was allowed or refused."""

    host: str
    allowed: bool
    reason: str
    address: str | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "allowed": self.allowed,
            "reason": self.reason,
            "address": self.address,
            "source": self.source,
        }


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host else host


@dataclass(frozen=True, slots=True)
class Origin:
    """An authorised web origin with its connection address pinned."""

    scheme: str
    host: str
    port: int
    address: str

    @property
    def _port_suffix(self) -> str:
        return "" if self.port == _DEFAULT_PORTS.get(self.scheme) else f":{self.port}"

    @property
    def host_header(self) -> str:
        return f"{_bracket(self.host)}{self._port_suffix}"

    @property
    def url(self) -> str:
        """URL as a user sees it, using the logical host name."""

        return f"{self.scheme}://{self.host_header}"

    @property
    def connect_url(self) -> str:
        """URL that connects to the pinned address without using DNS."""

        return f"{self.scheme}://{_bracket(self.address)}{self._port_suffix}"

    @property
    def is_virtual_host(self) -> bool:
        return self.host != self.address


class ScopePolicy:
    """Decides which hosts may receive traffic, and at which address."""

    def __init__(
        self,
        target: Target,
        entries: Iterable[ScopeEntry] = (),
        *,
        resolver: Resolver = system_resolver,
    ) -> None:
        self.decisions: list[ScopeDecision] = []
        self._addresses: set[IPAddress] = set()
        self._networks: list[IPNetwork] = []
        self._pins: dict[str, IPAddress] = {}
        self._basis: dict[str, str] = {}
        self._refused: dict[str, str] = {}
        self._extra_hosts: list[str] = []
        self._primary: IPAddress | None = None

        entries = list(entries)
        for entry in entries:
            if entry.network is not None:
                self._networks.append(entry.network)
            elif entry.address is not None and entry.host is None:
                self._addresses.add(entry.address)
            elif entry.address is not None and entry.host is not None:
                self._pins[entry.host] = entry.address
                self._basis[entry.host] = NAME_BY_OPERATOR

        self.target_host = self._authorise_target(target, resolver)

        for entry in entries:
            if entry.host is not None:
                if entry.address is None and entry.host not in self._pins:
                    self._authorise_name(entry.host, resolver)
                host = entry.host
            elif entry.address is not None:
                host = str(entry.address)
            else:
                continue
            if host != self.target_host and host not in self._extra_hosts and host not in self._refused:
                self._extra_hosts.append(host)

    # ── Construction ──────────────────────────────────────────────────────

    def _authorise_target(self, target: Target, resolver: Resolver) -> str:
        if target.kind == "cidr":
            self._networks.append(ipaddress.ip_network(target.value, strict=False))
            return target.value
        if target.kind == "ip":
            self._primary = _parse_ip(target.value)
            if self._primary is None:
                raise ValueError(f"invalid target {target.raw!r}: not an IP address")
            self._addresses.add(self._primary)
            return str(self._primary)

        name = _normalize_name(target.value)
        if name is None:
            raise ValueError(f"invalid target {target.raw!r}: expected an IP address, CIDR range or host name")
        if name in self._pins:
            self._primary = self._pins[name]
            self._addresses.add(self._primary)
            return name

        # The operator named this host, so its addresses at this moment are the
        # target. IPv4 is preferred because nmap needs -6 for IPv6.
        resolved = [ip for ip in map(_parse_ip, resolver(name)) if ip is not None]
        resolved.sort(key=lambda ip: ip.version)
        if resolved:
            self._primary = self._pins[name] = resolved[0]
            self._basis[name] = NAME_BY_DNS
            self._addresses.update(resolved)
        else:
            self._refused[name] = (
                f"target {name} does not resolve; add it to /etc/hosts or use --scope {name}=IP"
            )
        return name

    def _authorise_name(self, name: str, resolver: Resolver) -> None:
        if name in self._refused:
            return
        resolved = [ip for ip in map(_parse_ip, resolver(name)) if ip is not None]
        usable = [ip for ip in resolved if self._address_authorised(ip)]
        if usable:
            self._pins[name] = self._primary if self._primary in usable and self._primary else usable[0]
            self._basis[name] = NAME_BY_DNS
        elif resolved:
            found = ", ".join(map(str, resolved))
            self._refused[name] = (
                f"{name} resolves to {found}, which is not authorised; "
                f"use --scope {name}={resolved[0]} to authorise that address"
            )
        elif self._primary is not None:
            self._pins[name] = self._primary
            self._basis[name] = NAME_ASSUMED
        else:
            self._refused[name] = f"{name} does not resolve; use --scope {name}=IP"

    # ── Queries ───────────────────────────────────────────────────────────

    @property
    def primary_address(self) -> str | None:
        """Pinned address of the target (None for ranges and unresolved names)."""

        return str(self._primary) if self._primary is not None else None

    @property
    def extra_hosts(self) -> list[str]:
        """Usable hosts named with ``--scope``, in the order given."""

        return list(self._extra_hosts)

    @property
    def target_addresses(self) -> list[str]:
        """Every individually authorised address."""

        return sorted({str(ip) for ip in self._addresses} | {str(ip) for ip in self._pins.values()})

    def names_by_address(self) -> dict[str, dict[str, str]]:
        """Authorised names by the address they are pinned to, each with its basis."""

        grouped: dict[str, dict[str, str]] = {}
        for name, address in self._pins.items():
            grouped.setdefault(str(address), {})[name] = self._basis[name]
        return grouped

    def _address_authorised(self, address: IPAddress) -> bool:
        return address in self._addresses or any(address in network for network in self._networks)

    def check(self, host: str, *, source: str | None = None) -> ScopeDecision:
        """Decide whether a host may receive traffic, and record the decision."""

        decision = self._decide(host, source)
        if decision not in self.decisions:
            self.decisions.append(decision)
            logger.debug("scope %s %r: %s", "allow" if decision.allowed else "block", decision.host, decision.reason)
        return decision

    def _decide(self, host: str, source: str | None) -> ScopeDecision:
        origin = f" (seen in {source})" if source else ""
        address = _parse_ip(host.strip())
        if address is not None:
            if self._address_authorised(address):
                return ScopeDecision(str(address), True, "authorised address", str(address), source)
            return ScopeDecision(
                str(address), False, f"address not authorised{origin}; add --scope {address} to allow it", None, source)

        name = _normalize_name(host)
        if name is None:
            reason = (
                "a CIDR target is port-scanned only; web phases need a single host"
                if host == self.target_host
                else f"not a valid host name{origin}"
            )
            return ScopeDecision(host, False, reason, None, source)
        if name in self._pins:
            pinned = str(self._pins[name])
            return ScopeDecision(name, True, f"authorised name pinned to {pinned}", pinned, source)
        if name in self._refused:
            return ScopeDecision(name, False, self._refused[name], None, source)
        return ScopeDecision(
            name, False, f"observed only, not authorised{origin}; add --scope {name} to allow it", None, source)

    def origin(self, host: str, port: int, scheme: str, *, source: str | None = None) -> Origin | None:
        """Return a pinned origin for an authorised host, or None if refused."""

        decision = self.check(host, source=source)
        if not decision.allowed or decision.address is None:
            return None
        return Origin(scheme=scheme, host=decision.host, port=port, address=decision.address)
