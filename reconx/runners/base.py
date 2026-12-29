"""Base runner framework for executing external tools.

Supports two modes:
  - run()      — capture output silently, return results
  - run_live() — stream tool output to terminal in real time
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reconx.runners.process import LaunchError, ProcessOutcome, execute
from reconx.utils.terminal import clean, escape, show

logger = logging.getLogger(__name__)

try:
    from rich.console import Console
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


@dataclass
class RunResult:
    """Result of executing an external tool."""
    tool: str
    success: bool
    output_path: Path | None
    duration: float
    return_code: int
    stdout_lines: int = 0
    stderr_preview: str = ""
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    timed_out: bool = False


class BaseRunner(ABC):
    """Abstract base for tool runners."""

    name: str = "base"
    binary: str = "echo"

    # Tools that always write their file when they work. For these, a missing
    # or empty file is a failure rather than "no results".
    requires_output: bool = False

    # Exit codes that mean the tool did its job.
    success_codes: frozenset[int] = frozenset({0})

    # For tools without an output option: save what they print to output_file().
    captures_stdout: bool = False

    def __init__(self, workspace: Path) -> None:
        # Tools run with the workspace as their directory, so paths handed to
        # them must not be relative to ours.
        self.workspace = Path(workspace).absolute()
        self.workspace.mkdir(parents=True, exist_ok=True)

    @abstractmethod
    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        ...

    @abstractmethod
    def output_file(self, target: str) -> Path:
        ...

    def output_path_for(self, target: str, **kwargs: Any) -> Path:
        """Where a run with these arguments writes, and is read from.

        ``build_command`` and the execution methods both call this with the same
        arguments. Runners whose file name depends on more than the target
        override it.
        """

        return self.output_file(target)

    def output_problem(self, path: Path) -> str | None:
        """Describe why an existing, non-empty output file is unusable."""

        return None

    def run(self, target: str, *, timeout: float = 600, **kwargs: Any) -> RunResult:
        """Execute tool silently, capture all output."""

        return self._execute(target, timeout, kwargs, on_line=lambda _line: None, merge_stderr=False)

    def run_live(
        self,
        target: str,
        *,
        timeout: float = 600,
        console: Any = None,
        line_filter: Any = None,
        stdin_data: str | None = None,
        **kwargs: Any,
    ) -> RunResult:
        """Execute tool with live output streaming to terminal.

        Args:
            line_filter: Optional callable(line) -> str|None.
                         Return styled string to print, or None to skip. Lines
                         arrive without control characters; escape them before
                         putting them inside Rich markup.
            stdin_data:  Optional string to pipe to tool's stdin.
        """

        def on_line(raw: str) -> None:
            line = clean(raw)
            plain = f"    {line}"
            display: str | None = f"    [dim]{escape(line)}[/]"
            if line_filter:
                try:
                    display = line_filter(line)
                except Exception:  # a display problem must not end the scan
                    logger.debug("line filter failed for %s", self.name, exc_info=True)
            if display is None:
                return
            if console and HAS_RICH:
                show(console, display, plain)
            else:
                print(display if line_filter else plain)

        return self._execute(target, timeout, kwargs, on_line=on_line, stdin_data=stdin_data, merge_stderr=True)

    def _execute(
        self, target: str, timeout: float, kwargs: dict[str, Any], *,
        on_line: Callable[[str], None], merge_stderr: bool, stdin_data: str | None = None,
    ) -> RunResult:
        """The one place where a tool is started and its result is judged."""

        cmd = self.build_command(target, **kwargs)
        out_path = self.output_path_for(target, **kwargs)
        self._set_aside(out_path)
        try:
            outcome = execute(
                cmd, cwd=self.workspace, timeout=timeout, on_line=on_line, stdin_data=stdin_data,
                merge_stderr=merge_stderr or self.captures_stdout,
                capture_to=out_path if self.captures_stdout else None,
            )
        except LaunchError as exc:
            return RunResult(
                tool=self.name, success=False, output_path=None, duration=0, return_code=-1, error=str(exc))
        return self._judge(out_path, outcome, timeout)

    @staticmethod
    def _set_aside(path: Path) -> None:
        """Move an earlier result out of the way, so that any file found after
        the run was written by it. Earlier evidence is renamed, not deleted."""

        if not path.exists():
            return
        number = 1
        while (backup := path.with_name(f"{path.name}.prev{number}")).exists():
            number += 1
        path.rename(backup)

    def _judge(self, out_path: Path, outcome: ProcessOutcome, timeout: float) -> RunResult:
        """Decide success from the deadline, the exit code and the output file."""

        exists = out_path.exists()
        has_data = exists and out_path.stat().st_size > 0
        problem = self.output_problem(out_path) if has_data else None
        if not has_data and self.requires_output:
            problem = f"{self.name} left an empty output file" if exists else f"{self.name} wrote no output file"
        usable = has_data and problem is None

        detail = " ".join(clean(outcome.tail.replace("\n", " ")).split())[-200:]
        error = problem
        if outcome.timed_out:
            error = f"Timeout after {timeout:g}s; " + ("partial results kept" if usable else "no usable results")
        elif outcome.return_code not in self.success_codes:
            error = f"Exit code {outcome.return_code}" + (f": {detail}" if detail else "")
            if problem:
                error += f" ({problem})"

        metadata: dict[str, Any] = {}
        if problem and exists:
            metadata["rejected_output"] = str(out_path)
        elif not has_data and error is None:
            metadata["note"] = "No results"
        return RunResult(
            tool=self.name, success=error is None, output_path=out_path if usable else None,
            duration=outcome.duration, return_code=outcome.return_code, stdout_lines=outcome.lines,
            stderr_preview=detail, error=error, timed_out=outcome.timed_out, metadata=metadata,
        )
