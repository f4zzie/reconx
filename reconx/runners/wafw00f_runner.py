"""Wafw00f runner — WAF detection."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reconx.runners.base import BaseRunner


class Wafw00fRunner(BaseRunner):
    """Execute wafw00f to detect web application firewalls."""

    name = "wafw00f"
    binary = "wafw00f"

    def output_file(self, target: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", target)
        return self.workspace / f"wafw00f_{safe}.json"

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        out = str(self.output_file(target))
        host_args: list[str] = []
        if kwargs.get("host_header"):
            # wafw00f takes headers from a file, which replaces its defaults. It
            # silently drops any line with a second colon, so no port is sent.
            host = kwargs["host_header"].rsplit(":", 1)[0]
            headers = self.workspace / "wafw00f_headers.txt"
            headers.write_text(
                f"Host: {host}\n"
                "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0\n"
                "Accept: text/html,application/xhtml+xml,*/*;q=0.8\n"
                "Accept-Language: en-US,en;q=0.5\n",
                encoding="utf-8",
            )
            host_args = ["-H", str(headers)]
        return [
            self.binary,
            target,
            "-r",  # do not follow redirects
            *host_args,
            "-o", out,
            "-f", "json",
            "-a",  # Test all WAF signatures
        ]
