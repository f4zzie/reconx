"""Nmap runner — port scanning and service detection."""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from reconx.runners.base import BaseRunner


class NmapRunner(BaseRunner):
    """Execute nmap with service/OS detection and XML output."""

    name = "nmap"
    binary = "nmap"
    requires_output = True

    @staticmethod
    def privileged() -> bool:
        """Whether nmap may send raw packets, by the same rules nmap applies."""

        if os.environ.get("NMAP_UNPRIVILEGED") is not None:
            return False
        return os.environ.get("NMAP_PRIVILEGED") is not None or os.geteuid() == 0

    def privilege_note(self, mode: str) -> str | None:
        """What this mode has to leave out for an unprivileged user."""

        if self.privileged() or mode == "quick":
            return None
        if mode == "stealth":
            return "SYN scan needs root; using a TCP connect scan, which is easier to notice"
        return "OS detection skipped: it needs root (run with sudo to include it)"

    def output_problem(self, path: Path) -> str | None:
        try:
            ET.parse(path)
        except (OSError, ValueError, ET.ParseError):
            return "nmap output is not complete XML"
        return None

    def output_file(self, target: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", target)
        return self.workspace / f"nmap_{safe}.xml"

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        mode = kwargs.get("mode", "full")
        out = str(self.output_file(target))
        # Scan the pinned address, not a name nmap would resolve again. NSE
        # follows redirects to any host sharing the scanned host's domain, taken
        # from the given name or its PTR record, so -n is needed as well.
        address = kwargs.get("address") or target
        hostname = kwargs.get("hostname")
        script_args = ["--script-args", f"http.host={hostname},tls.servername={hostname}"] if hostname else []

        # Without -6 nmap refuses an IPv6 address and scans nothing.
        family = ["-6"] if ":" in address else []

        if mode == "quick":
            # Fast top-1000 port scan
            return [
                self.binary, *family, "-sV", "-n", "--top-ports", "1000",
                "-T4", "--open", "-oX", out, address,
            ]
        elif mode == "stealth":
            # SYN scan if possible, no DNS, slower but quieter
            return [
                self.binary, *family, "-sS" if self.privileged() else "-sT", "-sV", "-Pn", "-n",
                "-T2", "--open", "-oX", out, address,
            ]
        else:
            # Full scan: all ports + service + scripts, and OS when allowed.
            # nmap refuses to run at all if -O is given without privileges.
            return [
                self.binary, *family, "-sV", "-sC", *(["-O"] if self.privileged() else []), "-Pn", "-n",
                "-p-", "-T4", "--open",
                "--min-rate", "1000",
                *script_args,
                "-oX", out, address,
            ]
