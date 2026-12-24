"""Dependency checks must not provision tools or wordlists."""

from pathlib import Path
from unittest.mock import patch

import pytest

from reconx.runners import deps


def test_empty_path_does_not_trigger_installation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(deps, "SECLISTS_PATHS", [str(tmp_path / "missing")])
    with patch("subprocess.Popen") as spawn:
        report = deps.check_all()
    spawn.assert_not_called()
    assert not report.critical_ready
    assert not report.all_ready
    assert report.seclists_path is None
    assert not any(tool.installed for tool in report.tools.values())
    assert not list(tmp_path.iterdir())


def test_required_dependency_allowlist() -> None:
    required = {name for name, spec in deps.TOOLS.items() if spec["required"]}
    assert required == {"nmap", "httpx", "ffuf"}
    assert all(set(spec) <= {"check", "alt_check", "version_flag", "required"} for spec in deps.TOOLS.values())
