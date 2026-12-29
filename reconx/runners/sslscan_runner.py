"""SSLScan runner — SSL/TLS analysis."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reconx.runners.base import BaseRunner


class SslscanRunner(BaseRunner):
    """Execute sslscan for SSL/TLS certificate and cipher analysis."""

    name = "sslscan"
    binary = "sslscan"

    def output_file(self, target: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", target)
        return self.workspace / f"sslscan_{safe}.xml"

    def output_path_for(self, target: str, **kwargs: Any) -> Path:
        path = self.output_file(target)
        port = kwargs.get("port", 443)
        return path if port == 443 else path.with_name(f"{path.stem}_{port}.xml")

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        out = str(self.output_path_for(target, **kwargs))
        port = kwargs.get("port", 443)
        address = kwargs.get("address") or target
        host_port = f"{address}:{port}" if port != 443 else address
        sni = kwargs.get("sni")

        return [
            self.binary,
            f"--xml={out}",
            "--no-colour",
            *([f"--sni-name={sni}"] if sni else []),
            host_port,
        ]
