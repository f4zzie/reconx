"""Report external dependency availability without installing anything."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import NotRequired, TypedDict

SECLISTS_PATHS = [
    "/usr/share/seclists",
    "/usr/share/wordlists/seclists",
    "/opt/seclists",
    os.path.expanduser("~/.reconx/wordlists/seclists"),
]

WORDLIST_MAP = {
    "common": "Discovery/Web-Content/common.txt",
    "medium": "Discovery/Web-Content/directory-list-2.3-medium.txt",
    "big": "Discovery/Web-Content/big.txt",
    "dns": "Discovery/DNS/subdomains-top1million-5000.txt",
    "dns-large": "Discovery/DNS/subdomains-top1million-20000.txt",
    "raft-dirs": "Discovery/Web-Content/raft-medium-directories.txt",
    "raft-files": "Discovery/Web-Content/raft-medium-files.txt",
    "params": "Discovery/Web-Content/burp-parameter-names.txt",
    "vhosts": "Discovery/DNS/namelist.txt",
}


@dataclass
class ToolStatus:
    """Status of one external dependency."""
    name: str
    path: str | None
    installed: bool
    version: str | None = None
    required: bool = True  # False = optional enhancement


@dataclass
class DepsReport:
    """Full dependency check report."""
    tools: dict[str, ToolStatus]
    seclists_path: str | None
    all_ready: bool
    critical_ready: bool  # Only required tools


class ToolSpec(TypedDict):
    check: str
    alt_check: NotRequired[str]
    version_flag: NotRequired[str]
    required: bool


TOOLS: dict[str, ToolSpec] = {
    # ── Core (required) ───────────────────────────────────────────────────
    "nmap": {
        "check": "nmap",
        "version_flag": "--version", "required": True,
    },
    "httpx": {
        "check": "httpx-toolkit", "alt_check": "httpx",
        "version_flag": "-version", "required": True,
    },
    "ffuf": {
        "check": "ffuf",
        "version_flag": "-V", "required": True,
    },
    # ── Web Enum ──────────────────────────────────────────────────────────
    "whatweb": {
        "check": "whatweb",
        "version_flag": "--version", "required": False,
    },
    "nikto": {
        "check": "nikto",
        "version_flag": "-Version", "required": False,
    },
    "wafw00f": {
        "check": "wafw00f",
        "version_flag": "--version", "required": False,
    },
    "wpscan": {
        "check": "wpscan",
        "version_flag": "--version", "required": False,
    },
    # ── DNS / Subdomain ───────────────────────────────────────────────────
    "dnsrecon": {
        "check": "dnsrecon",
        "version_flag": "--version", "required": False,
    },
    "subfinder": {
        "check": "subfinder",
        "version_flag": "-version", "required": False,
    },
    # ── SSL ────────────────────────────────────────────────────────────────
    "sslscan": {
        "check": "sslscan",
        "version_flag": "--version", "required": False,
    },
    # ── Network Enum ──────────────────────────────────────────────────────
    "enum4linux": {
        "check": "enum4linux", "alt_check": "enum4linux-ng",
        "version_flag": "-h", "required": False,
    },
    # ── Screenshot ─────────────────────────────────────────────────────────
    "gowitness": {
        "check": "gowitness",
        "version_flag": "version", "required": False,
    },
}


def _which(name: str) -> str | None:
    return shutil.which(name)


def _get_version(binary: str, flag: str) -> str | None:
    try:
        result = subprocess.run(
            [binary, flag], capture_output=True, text=True, timeout=10,
        )
        output = (result.stdout + result.stderr).strip()
        for line in output.split("\n"):
            line = line.strip()
            if line:
                return line[:80]
    except Exception:
        pass
    return None


def _find_seclists() -> str | None:
    for path in SECLISTS_PATHS:
        expanded = os.path.expanduser(path)
        if os.path.isdir(expanded):
            common = os.path.join(expanded, WORDLIST_MAP["common"])
            if os.path.isfile(common):
                return expanded
    return None


def get_wordlist(name: str = "common") -> str | None:
    """Get path to a specific wordlist."""
    seclists = _find_seclists()
    if not seclists:
        # Fallback to common system wordlists
        fallbacks = {
            "common": "/usr/share/wordlists/dirb/common.txt",
            "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
            "big": "/usr/share/wordlists/dirb/big.txt",
        }
        fallback = fallbacks.get(name)
        if fallback and os.path.isfile(fallback):
            return fallback
        return None

    relative = WORDLIST_MAP.get(name, name)
    full_path = os.path.join(seclists, relative)
    return full_path if os.path.isfile(full_path) else None


def check_tool(name: str) -> ToolStatus:
    """Check if a single tool is installed."""
    info: ToolSpec = TOOLS.get(name, {"check": name, "required": False})

    path = _which(info["check"])
    if not path and "alt_check" in info:
        path = _which(info["alt_check"])

    if path:
        version = _get_version(path, info.get("version_flag", "--version"))
        return ToolStatus(
            name=name, path=path, installed=True,
            version=version, required=info.get("required", False),
        )

    return ToolStatus(
        name=name, path=None, installed=False,
        required=info.get("required", False),
    )


def check_all() -> DepsReport:
    """Check all dependencies."""
    tools = {name: check_tool(name) for name in TOOLS}
    seclists = _find_seclists()
    critical = [t for t in tools.values() if t.required]
    critical_ready = all(t.installed for t in critical) and seclists is not None
    all_ready = all(t.installed for t in tools.values()) and seclists is not None

    return DepsReport(
        tools=tools, seclists_path=seclists,
        all_ready=all_ready, critical_ready=critical_ready,
    )
