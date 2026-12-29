"""ffuf runner — directory, file, and vhost discovery.

Supports:
  - Directory enumeration: ffuf -u http://target/FUZZ
  - VHost enumeration: ffuf -u http://target -H "Host: FUZZ.domain"

The runner is responsible only for building a correct ffuf command, executing
it, and surfacing a usable output file. It does **not** perform soft-404
classification itself; that lives in ``reconx.core.ffuf_classification`` and is
applied by the pipeline and the FFUF adapter so that runtime and imported
results are classified with identical rules.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from reconx.runners.base import BaseRunner
from reconx.runners.deps import get_wordlist

# Sent by ffuf and by the baseline probes, so that a server or WAF that treats
# clients differently answers both the same way.
USER_AGENT = "Mozilla/5.0 (compatible; ReconX)"


class FfufRunner(BaseRunner):
    name = "ffuf"
    binary = "ffuf"
    requires_output = True  # ffuf writes its file even when nothing matched

    # Status codes ffuf reports on by default. We deliberately keep 401/403 so
    # authentication-restricted endpoints are preserved rather than discarded.
    DEFAULT_MATCH_CODES = "200,201,204,301,302,307,308,401,403,405,500"

    def output_file(self, target: str, port: int | None = None) -> Path:
        """Output path used by both ``build_command`` and the result reader.

        ``port`` is part of the path so that enumerating several ports on the
        same host cannot clobber an earlier run's results before they are read.
        """
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", target)
        suffix = f"_{port}" if port is not None else ""
        return self.workspace / f"ffuf_{safe}{suffix}.json"

    def output_path_for(self, target: str, **kwargs: Any) -> Path:
        """One file per origin.

        ``origin_host`` names the host when it is not the target itself, so
        virtual hosts sharing an address and port do not overwrite each other.
        """

        if kwargs.get("vhost_domain"):
            return self.output_file(f"vhost_{kwargs['vhost_domain']}")
        path = self.output_file(target, kwargs.get("port"))
        origin_host = kwargs.get("origin_host")
        if origin_host and origin_host != target:
            safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", origin_host)
            path = path.with_name(f"{path.stem}_{safe}.json")
        return path

    def output_problem(self, path: Path) -> str | None:
        try:
            data = json.loads(path.read_bytes())
        except (OSError, ValueError, RecursionError):
            return "ffuf output is not valid JSON"
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list) or not all(isinstance(item, dict) for item in results):
            return "ffuf output has no usable 'results' list"
        return None

    def _resolve_wordlist(self, wordlist: str | None, kind: str) -> str:
        """Resolve a wordlist, preferring the caller's explicit choice."""
        if wordlist:
            # ffuf runs in the workspace, not in the user's directory.
            return str(Path(wordlist).expanduser().absolute())
        resolved = get_wordlist(kind)
        if resolved:
            return resolved
        # Last-resort fallback — never silently install anything.
        return "/usr/share/wordlists/dirb/common.txt"

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        if kwargs.get("vhost_domain"):
            options = dict(kwargs)
            return self.build_vhost_command(target, options.pop("vhost_domain"), **options)

        url = kwargs.get("url", f"http://{target}/FUZZ")
        wordlist = kwargs.get("wordlist")
        threads = kwargs.get("threads", 50)
        timeout = kwargs.get("timeout", 10)
        match_codes = kwargs.get("match_codes", self.DEFAULT_MATCH_CODES)
        filter_codes = kwargs.get("filter_codes", "404")
        auto_calibrate = kwargs.get("auto_calibrate", True)
        per_host_calibrate = kwargs.get("per_host_calibrate", False)

        # The same call the execution methods use to find the results.
        out_path = str(self.output_path_for(target, **kwargs))

        if "FUZZ" not in url:
            url = url.rstrip("/") + "/FUZZ"

        cmd = [
            self.binary,
            "-u", url,
            "-w", self._resolve_wordlist(wordlist, "common"),
            "-o", out_path,
            "-of", "json",
            "-t", str(threads),
            "-mc", match_codes,
            "-fc", filter_codes,
            "-timeout", str(timeout),
            "-r=false",  # a user ffufrc must not send us to another host
        ]
        cmd += ["-H", f"User-Agent: {USER_AGENT}"]
        # The URL holds the pinned address; the logical name travels here.
        if kwargs.get("host_header"):
            cmd += ["-H", f"Host: {kwargs['host_header']}"]
        if kwargs.get("sni"):
            cmd += ["-sni", kwargs["sni"]]
        if kwargs.get("body_dir"):
            cmd += ["-od", str(kwargs["body_dir"])]

        # Auto-calibration reduces static soft-404 / wildcard false positives,
        # but it cannot catch dynamic soft 404s (unique body per request). We
        # enable it because it helps, and rely on the classifier for the rest.
        if auto_calibrate:
            cmd.append("-ac")
        if per_host_calibrate:
            cmd.append("-ach")

        return cmd

    def build_vhost_command(
        self, target_ip: str, domain: str, **kwargs: Any,
    ) -> list[str]:
        """Build ffuf command for vhost/subdomain enumeration.

        Per-host calibration is enabled here because virtual-host discovery
        benefits from calibrating against the specific ``Host`` header context.
        ``url`` overrides the base URL; it must point at an authorised address.
        """
        url = kwargs.get("url", f"http://{target_ip}")
        port_suffix = kwargs.get("port_suffix", "")
        wordlist = kwargs.get("wordlist")
        threads = kwargs.get("threads", 50)
        timeout = kwargs.get("timeout", 10)
        match_codes = kwargs.get("match_codes", "200,204,301,302,307,308,401,403,405")
        filter_codes = kwargs.get("filter_codes", "404")

        out_path = str(self.output_path_for(target_ip, vhost_domain=domain))

        cmd = [
            self.binary,
            "-u", url,
            "-H", f"Host: FUZZ.{domain}{port_suffix}",
            "-H", f"User-Agent: {USER_AGENT}",
            "-w", self._resolve_wordlist(wordlist, "dns"),
            "-o", out_path,
            "-of", "json",
            "-t", str(threads),
            "-mc", match_codes,
            "-fc", filter_codes,
            "-timeout", str(timeout),
            "-r=false",
            "-ac",   # calibrate against this Host/virtual-host context
            "-ach",  # per-host calibration matters for vhost enumeration
        ]
        if kwargs.get("sni"):
            cmd += ["-sni", kwargs["sni"]]
        if kwargs.get("body_dir"):
            cmd += ["-od", str(kwargs["body_dir"])]
        return cmd
