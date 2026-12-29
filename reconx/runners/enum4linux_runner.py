"""Enum4linux runner — SMB/NetBIOS enumeration."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reconx.runners.base import BaseRunner


class Enum4linuxRunner(BaseRunner):
    """Execute enum4linux for SMB/NetBIOS enumeration."""

    name = "enum4linux"
    binary = "enum4linux"
    captures_stdout = True  # it has no output option

    def output_file(self, target: str) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "_", target)
        return self.workspace / f"enum4linux_{safe}.txt"

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        return [self.binary, "-a", target]
