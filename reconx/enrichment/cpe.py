"""Parsing of CPE names in the 2.2 URI and the 2.3 formatted-string binding."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

ANY = "*"
NOT_APPLICABLE = "-"

# One product under the names different sources use for it. Nmap still writes
# nginx's original vendor, and the NVD moved it from nginx:nginx to f5:nginx.
_SAME_PRODUCT: dict[tuple[str, str], tuple[str, str]] = {
    ("igor_sysoev", "nginx"): ("f5", "nginx"),
    ("nginx", "nginx"): ("f5", "nginx"),
    ("f5", "nginx_open_source"): ("f5", "nginx"),
    ("openresty", "ngx_openresty"): ("openresty", "openresty"),
    ("mysql", "mysql"): ("oracle", "mysql"),
    ("vsftpd", "vsftpd"): ("vsftpd_project", "vsftpd"),
    ("matt_johnston", "dropbear_ssh_server"): ("dropbear_ssh_project", "dropbear_ssh"),
    ("redislabs", "redis"): ("redis", "redis"),
    ("elasticsearch", "elasticsearch"): ("elastic", "elasticsearch"),
    ("cloudbees", "jenkins"): ("jenkins", "jenkins"),
}


@dataclass(frozen=True, slots=True)
class CPE:
    """The parts of a CPE name that identify a product and its version."""

    part: str  # "a" application, "o" operating system, "h" hardware
    vendor: str
    product: str
    version: str = ANY
    update: str = ANY

    @property
    def identity(self) -> tuple[str, str]:
        """Vendor and product, with known alternative names unified."""

        return _SAME_PRODUCT.get((self.vendor, self.product), (self.vendor, self.product))

    @property
    def version_text(self) -> str | None:
        """Version and update as one text, or None if the CPE names no version."""

        if self.version in (ANY, NOT_APPLICABLE):
            return None
        if self.update in (ANY, NOT_APPLICABLE):
            return self.version
        # OpenSSH writes 8.9p1; pre-releases are written 9.0.0-milestone1.
        separator = "" if re.fullmatch(r"p\d+", self.update) else "-"
        return f"{self.version}{separator}{self.update}"

    def to_cpe23(self) -> str:
        fields = [_bind(value) for value in (self.vendor, self.product, self.version, self.update)]
        return ":".join(["cpe", "2.3", self.part, *fields, *["*"] * 6])


def parse_cpe(text: str) -> CPE | None:
    """Parse either CPE binding; None for anything malformed."""

    cleaned = text.strip().lower()
    if cleaned.startswith("cpe:2.3:"):
        fields = [re.sub(r"\\(.)", r"\1", f) for f in re.split(r"(?<!\\):", cleaned[len("cpe:2.3:"):])]
        if len(fields) != 11:
            return None
    elif cleaned.startswith("cpe:/"):
        fields = [unquote(field) for field in cleaned[len("cpe:/"):].split(":")]
        if len(fields) > 7:
            return None
    else:
        return None
    # A part that is left out or empty means "any" in the URI binding.
    fields = [field or ANY for field in fields] + [ANY] * (5 - len(fields))
    part, vendor, product, version, update = fields[:5]
    if part not in ("a", "o", "h") or ANY in (vendor, product) or NOT_APPLICABLE in (vendor, product):
        return None
    return CPE(part, vendor, product, version, update)


def _bind(value: str) -> str:
    if value in (ANY, NOT_APPLICABLE):
        return value
    return re.sub(r"([^a-z0-9._-])", r"\\\1", value)
