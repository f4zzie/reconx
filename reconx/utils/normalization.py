"""Canonicalization helpers for ingest pipelines.

The ingestion layer receives heterogeneous formats from multiple scanners and
normalization is where we enforce deterministic representations. Deterministic
 canonical values are foundational for stable IDs and deduplication.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ssh": 22,
    "ftp": 21,
    "smtp": 25,
    "imap": 143,
    "imaps": 993,
    "mysql": 3306,
    "postgresql": 5432,
    "rdp": 3389,
}

SERVICE_ALIASES: dict[str, str] = {
    "www": "http",
    "www-http": "http",
    "ssl/http": "https",
    "https-alt": "https",
    "microsoft-ds": "smb",
    "ms-sql-s": "mssql",
    "domain": "dns",
}

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(slots=True)
class CanonicalHost:
    """Normalized host information used for Host assets."""

    value: str
    kind: str
    ip: str | None = None
    hostname: str | None = None


def is_ip(value: str) -> bool:
    """Return True when ``value`` parses as IPv4 or IPv6."""

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def normalize_ip(value: str) -> str:
    """Normalize an IPv4/IPv6 string and raise ValueError on invalid input.

    An IPv4 address written as IPv6 (``::ffff:10.0.0.1``) is the IPv4 address.
    """

    ip_obj = ipaddress.ip_address(value.strip())
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return (mapped or ip_obj).compressed


def normalize_hostname(value: str) -> str:
    """Normalize hostname/domain values.

    - trims whitespace
    - strips trailing dot
    - lowercases
    - converts IDN into ASCII-compatible encoding for stable comparisons
    """

    cleaned = value.strip().rstrip(".").lower()
    if not cleaned:
        return ""
    labels = []
    for label in cleaned.split("."):
        if not label:
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            labels.append(label)  # not a valid DNS label, but still what the tool reported
    return ".".join(labels)


def canonical_host(value: str) -> CanonicalHost:
    """Convert user-provided host string into canonical host metadata."""

    raw = value.strip()
    raw = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    if is_ip(raw):
        normalized_ip = normalize_ip(raw)
        return CanonicalHost(
            value=normalized_ip,
            kind="ip",
            ip=normalized_ip,
            hostname=None,
        )
    normalized_host = normalize_hostname(raw)
    return CanonicalHost(
        value=normalized_host,
        kind="domain",
        ip=None,
        hostname=normalized_host,
    )


def normalize_protocol(value: str | None, default: str = "tcp") -> str:
    """Normalize transport protocol names."""

    if not value:
        return default
    return value.strip().lower()


def normalize_service_name(value: str | None) -> str:
    """Map known aliases to canonical service names."""

    if not value:
        return "unknown"
    key = value.strip().lower()
    return SERVICE_ALIASES.get(key, key)


def normalize_path(path: str | None) -> str:
    """Normalize URL path for deterministic IDs and dedup."""

    if not path:
        return "/"
    cleaned = re.sub(r"/{2,}", "/", path.strip())
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    return cleaned


def split_host_port(netloc: str) -> tuple[str, int | None]:
    """Split a URL authority into the bare host and the port, if one is given.

    Knows IPv6 literals with and without brackets. Raises ValueError for a port
    that is not one: guessing would name a different service.
    """

    host, port = netloc.rsplit("@", 1)[-1], ""
    if host.startswith("["):
        host, _, rest = host[1:].partition("]")
        if rest and not rest.startswith(":"):
            raise ValueError(f"invalid address in URL: {netloc!r}")
        port = rest[1:]
        host = host.replace("%25", "%", 1)
    elif ":" in host and not is_ip(host):
        host, _, port = host.rpartition(":")
    if not port:
        return host, None
    if not (port.isascii() and port.isdigit()) or not 0 < int(port) < 65536:
        raise ValueError(f"invalid port in URL: {netloc!r}")
    return host, int(port)


def format_host(host: str) -> str:
    """Write a bare host the way a URL needs it: IPv6 addresses in brackets."""

    return f"[{host.replace('%', '%25', 1)}]" if ":" in host else host


def format_url(scheme: str, host: str, port: int | None, path: str = "", query: str = "") -> str:
    """Build a URL, leaving out the default port of the scheme."""

    suffix = "" if port is None or port == DEFAULT_PORTS.get(scheme) else f":{port}"
    return urlunsplit((scheme, f"{format_host(host)}{suffix}", path, query, ""))


def _split_url(url: str, default_scheme: str = "http") -> tuple[str, str, int | None, str, str]:
    """Scheme, canonical host, port, path and query of a URL."""

    candidate = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = f"{default_scheme}://{candidate}"
    split = urlsplit(candidate)
    scheme = split.scheme.lower() or default_scheme
    host, port = split_host_port(split.netloc)
    return scheme, canonical_host(host).value, port or DEFAULT_PORTS.get(scheme), split.path, split.query


def normalize_url(url: str, default_scheme: str = "http") -> str:
    """Normalize a URL into a deterministic canonical representation."""

    scheme, host, port, path, query = _split_url(url, default_scheme)
    pairs = sorted(parse_qsl(query, keep_blank_values=True))
    return format_url(scheme, host, port, normalize_path(path), urlencode(pairs, doseq=True))


def extract_host_from_url(url: str) -> Optional[str]:
    """Extract the bare normalized host from a URL; None for invalid values."""

    try:
        return _split_url(url)[1] or None
    except ValueError:
        return None


def extract_port_from_url(url: str) -> int | None:
    """Extract the port of a URL, or the default port of its scheme."""

    return _split_url(url)[2]


def extract_scheme_from_url(url: str) -> str:
    """Extract normalized scheme from URL."""

    return _split_url(url)[0]


def normalize_tech_list(values: Iterable[str] | None) -> list[str]:
    """Normalize technology fingerprints for endpoint assets."""

    if not values:
        return []
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        cleaned = value.strip().lower()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        output.append(cleaned)
    return sorted(output)


def normalize_severity(value: str | None) -> str:
    """Normalize severity labels to a known finite set."""

    if not value:
        return "info"
    cleaned = value.strip().lower()
    if cleaned == "informational":
        return "info"
    if cleaned == "moderate":
        return "medium"
    return cleaned if cleaned in SEVERITY_ORDER else "info"


def severity_rank(value: str | None) -> int:
    """Return monotonic numeric rank for a normalized severity label."""

    return SEVERITY_ORDER.get(normalize_severity(value), 0)


def choose_higher_severity(first: str | None, second: str | None) -> str:
    """Return the stronger of two severity labels."""

    first_norm = normalize_severity(first)
    second_norm = normalize_severity(second)
    if severity_rank(first_norm) >= severity_rank(second_norm):
        return first_norm
    return second_norm


def normalize_cve_id(cve: str) -> str:
    """Canonicalize CVE identifiers."""

    cleaned = cve.strip().upper()
    if re.match(r"^CVE-\d{4}-\d{4,}$", cleaned):
        return cleaned
    return cleaned


def clamp_confidence(value: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    """Clamp confidence into a numeric probability range."""

    return max(minimum, min(maximum, value))
