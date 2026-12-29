"""Identify the software behind a service fingerprint.

Every candidate says where its identity comes from. Only exact vendor/product
names count: a scanner CPE, or a product string from the curated table. Guessed
and ambiguous names stay in the list for the analyst, with ``matchable`` unset,
and are never looked up in the CVE dataset.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from reconx.enrichment.cpe import CPE, parse_cpe
from reconx.enrichment.versions import VersionReading, read_version

# Exact product strings, as written by Nmap and by HTTP Server headers.
KNOWN_VENDORS: dict[str, tuple[str, str]] = {
    "apache httpd": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "openresty": ("openresty", "openresty"),
    "openresty web app server": ("openresty", "openresty"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "caddy": ("caddyserver", "caddy"),
    "tomcat": ("apache", "tomcat"),
    "apache tomcat": ("apache", "tomcat"),
    "apache tomcat httpd": ("apache", "tomcat"),
    # These report the version of the connector (always 1.1), not of Tomcat.
    "apache tomcat/coyote jsp engine": ("apache", "coyote_http_connector"),
    "apache-coyote": ("apache", "coyote_http_connector"),
    "openssh": ("openbsd", "openssh"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "dropbear sshd": ("dropbear_ssh_project", "dropbear_ssh"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "postgresql db": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "redis key-value store": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "elasticsearch rest api": ("elastic", "elasticsearch"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "bind": ("isc", "bind"),
    "isc bind": ("isc", "bind"),
    "haproxy": ("haproxy", "haproxy"),
    "haproxy http proxy": ("haproxy", "haproxy"),
    "varnish": ("varnish-cache", "varnish_cache"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "jenkins": ("jenkins", "jenkins"),
    "grafana": ("grafana", "grafana"),
    "gitlab": ("gitlab", "gitlab"),
    "openssl": ("openssl", "openssl"),
    "postfix": ("postfix", "postfix"),
    "postfix smtpd": ("postfix", "postfix"),
    "exim": ("exim", "exim"),
    "exim smtpd": ("exim", "exim"),
    "dovecot": ("dovecot", "dovecot"),
    "dovecot imapd": ("dovecot", "dovecot"),
    "dovecot pop3d": ("dovecot", "dovecot"),
    "dovecot lmtpd": ("dovecot", "dovecot"),
    "samba smbd": ("samba", "samba"),
    "fortios": ("fortinet", "fortios"),
    "rabbitmq": ("vmware", "rabbitmq"),
}

# Names that several products share, with the most likely one.
AMBIGUOUS_NAMES: dict[str, tuple[str, str]] = {
    "apache": ("apache", "http_server"),  # Tomcat and others also answer "Server: Apache"
}


@dataclass(slots=True)
class CPECandidate:
    """One CPE candidate with confidence and provenance."""
    cpe23: str
    vendor: str
    product: str
    version: str
    confidence: float
    reasoning: str
    source_product: str
    source_version: str | None
    source: str = "guess"
    original: str = ""
    reading: VersionReading = field(default_factory=lambda: read_version(None))
    matchable: bool = False


@dataclass(slots=True)
class CPEGeneratorResult:
    """Result of CPE generation for one service fingerprint."""
    candidates: list[CPECandidate] = field(default_factory=list)
    raw_product: str | None = None
    raw_version: str | None = None

    @property
    def best(self) -> CPECandidate | None:
        if not self.candidates:
            return None
        return max(self.candidates, key=lambda c: c.confidence)


def _sanitize_cpe(value: str) -> str:
    """Sanitize a string for CPE component use."""
    cleaned = re.sub(r"[\s/\\]+", "_", value.strip().lower())
    cleaned = re.sub(r"[^a-z0-9._\-]", "", cleaned)
    cleaned = re.sub(r"_{2,}", "_", cleaned)
    return cleaned.strip("_") or "unknown"


def _normalize_version(raw: str | None) -> str:
    """The upstream version for a CPE name, or ``*`` if no single one is known."""

    reading = read_version(raw)
    return reading.text.lower() if reading.is_exact and reading.text else "*"


def _candidate(
    identity: tuple[str, str], reading: VersionReading, confidence: float, source: str, original: str,
    product: str | None, version: str | None, *, matchable: bool = True, note: str = "",
) -> CPECandidate:
    vendor, name = identity
    text = reading.text.lower() if reading.is_exact and reading.text else "*"
    return CPECandidate(
        cpe23=CPE("a", vendor, name, text).to_cpe23(), vendor=vendor, product=name, version=text,
        confidence=confidence, reasoning=note or f"{source}: '{original}' names {vendor}:{name}",
        source_product=product or "", source_version=version,
        source=source, original=original, reading=reading, matchable=matchable,
    )


def generate_cpe_candidates(
    product: str | None,
    version: str | None = None,
    *,
    existing_cpes: list[str] | None = None,
    banner: str | None = None,
) -> CPEGeneratorResult:
    """Generate CPE candidates from service fingerprint.

    Strategy order:
    1. Scanner-provided CPEs (highest trust)
    2. Exact product names, also as ``name/version`` from a Server header
    3. Exact ``name/version`` tokens in the banner
    4. A guess from the product text, for display only
    """
    result = CPEGeneratorResult(raw_product=product, raw_version=version)
    name, name_version, name_source = (product or "").strip(), version, "product name"
    # Server headers carry the version in the product text: "nginx/1.24.0 (Ubuntu)".
    header = None if version else re.fullmatch(r"([A-Za-z][A-Za-z0-9 ._-]*)/(\d\S*)((?:\s.*)?)", name)
    if header:
        name, name_source = header[1], "Server header"
        comment = re.match(r"\s*\([^()]*\)", header[3])
        name_version = header[2] + (comment[0] if comment else "")
        banner = " ".join(part for part in (header[3], banner) if part)
    key = " ".join(name.lower().split())
    known = KNOWN_VENDORS.get(key)
    if header and key == "apache":
        known = ("apache", "http_server")  # "Apache/2.4.58" is written by httpd itself
    # NGINX Plus is a separate product with its own release numbers.
    plus = re.search(r"nginx-plus", f"{name_version} {banner}", re.IGNORECASE) is not None

    def separate(identity: tuple[str, str]) -> tuple[str, str]:
        return ("f5", "nginx_plus") if plus and identity == ("f5", "nginx") else identity

    known = separate(known) if known else None
    reading = read_version(name_version)

    found = [(raw, separate(cpe.identity), read_version(cpe.version_text))
             for raw in existing_cpes or [] if (cpe := parse_cpe(raw)) and cpe.part == "a"]
    for raw, identity, of_cpe in found:
        # Prefer the service's own text: unlike the CPE it names the distribution.
        chosen = reading if identity == known and reading.low else of_cpe
        stated = {(r.low, r.high): r.raw for _, other, r in found if other == identity and r.low}
        if identity == known and reading.low:
            stated.setdefault((reading.low, reading.high), reading.raw)
        if len(stated) > 1:
            chosen = VersionReading(raw=chosen.raw, problem=f"versions disagree: {', '.join(sorted(stated.values()))}")
        result.candidates.append(_candidate(identity, chosen, 0.90, "scanner CPE", raw, product, version))

    if known:
        if all((c.vendor, c.product) != known for c in result.candidates):
            confidence = 0.75 if header else 0.82
            result.candidates.append(_candidate(known, reading, confidence, name_source, product or "",
                                                product, version))
    elif key in AMBIGUOUS_NAMES:
        result.candidates.append(_candidate(
            AMBIGUOUS_NAMES[key], reading, 0.40, "ambiguous name", product or "", product, version, matchable=False,
            note=f"'{name}' is used by several products; this is only the most likely one"))
    elif key:
        guess = (_sanitize_cpe(key.split()[0]), _sanitize_cpe(key))
        result.candidates.append(_candidate(
            guess, reading, 0.45, "guess", product or "", product, version, matchable=False,
            note=f"Guessed from the unknown product name '{name}'"))

    for match in re.finditer(r"(?<![\w/.-])([A-Za-z][\w.-]*)/(\d[^\s;,|()]*)", banner or ""):
        hint = KNOWN_VENDORS.get(match[1].lower())
        if key and hint and all((c.vendor, c.product) != hint for c in result.candidates):
            result.candidates.append(_candidate(
                hint, read_version(match[2]), 0.55, "service banner", match[0], product, version))

    # Deduplicate keeping highest confidence
    seen: dict[str, CPECandidate] = {}
    for c in result.candidates:
        if c.cpe23 not in seen or c.confidence > seen[c.cpe23].confidence:
            seen[c.cpe23] = c
    result.candidates = sorted(seen.values(), key=lambda x: x.confidence, reverse=True)
    return result
