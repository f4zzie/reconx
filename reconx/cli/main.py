"""ReconX command line entrypoint.

Supports two modes:
  Active:  reconx <target>           — runs full recon pipeline
  Ingest:  reconx ingest <files>     — passive file ingestion (legacy)
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from reconx.cli.commands import print_summary, print_warnings, run_ingest_command
from reconx.config.settings import load_settings
from reconx.core.scope import ScopeEntry, parse_scope_entry
from reconx.utils.logging import configure_logging

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


BANNER = r"""
    ____                      _  __
   / __ \___  _________  ____| |/ /
  / /_/ / _ \/ ___/ __ \/ __ \   /
 / _, _/  __/ /__/ /_/ / / / /  |
/_/ |_|\___/\___/\____/_/ /_/_/|_|
"""


def _scope_entry(value: str) -> ScopeEntry:
    """argparse adapter that keeps the reason a scope entry was refused."""

    try:
        return parse_scope_entry(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _positive_seconds(value: str) -> int:
    if not value.isdecimal() or int(value) == 0:
        raise argparse.ArgumentTypeError(f"expected a positive whole number of seconds, got {value!r}")
    return int(value)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""

    parser = argparse.ArgumentParser(
        prog="reconx",
        description="ReconX — Modular reconnaissance and enumeration companion for authorized CTF, Hack The Box, TryHackMe and lab environments",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  reconx 10.10.11.194              Full recon on a target\n"
            "  reconx example.htb --web         Web-focused recon\n"
            "  reconx 10.10.11.194 --quick      Quick port scan only\n"
            "  reconx ingest scan.xml           Passive file ingestion\n"
        ),
    )
    parser.add_argument("--config", help="Path to YAML/JSON config file", default=None)
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument("--version", action="version", version="reconx 1.0.0")

    subparsers = parser.add_subparsers(dest="command")

    # ── Active scan mode ──────────────────────────────────────────────────
    scan = subparsers.add_parser("scan", help="Active recon scan (also the default)")
    scan.add_argument("target", help="Target IP, domain, or CIDR")
    scan.add_argument("--mode", default="full", choices=["quick", "web", "full"],
                       help="Scan mode (default: full)")
    scan.add_argument("--quick", action="store_const", const="quick", dest="mode",
                       help="Quick mode: nmap port scan only")
    scan.add_argument("--web", action="store_const", const="web", dest="mode",
                       help="Web mode: ports + HTTP + dirs + optional checks")
    scan.add_argument("--output-dir", default=None, help="Custom output directory")
    scan.add_argument("--no-ffuf", action="store_true", help="Skip directory enumeration")
    scan.add_argument("--wordlist", default=None, help="Custom wordlist for ffuf")

    scan.add_argument("--scope", action="append", type=_scope_entry, default=None, metavar="ENTRY",
                       help="Authorise one more destination: HOST, HOST=IP, IP or CIDR. Repeatable. "
                            "Exact match, no wildcards. Discovered names are never scanned without it")

    scan.add_argument("--tool-timeout", type=_positive_seconds, default=None, metavar="SECONDS",
                       help="Time limit for each tool run, instead of the built-in limits (nmap: 900)")

    # ── Passive ingest mode (legacy) ──────────────────────────────────────
    ingest = subparsers.add_parser("ingest", help="Ingest existing scan output files")
    ingest.add_argument("inputs", nargs="+", help="Input files/directories")
    ingest.add_argument("--profile", default="default",
                         choices=["default", "web", "deep"], help="Execution profile")
    ingest.add_argument("--output", default="json",
                         choices=["json", "jsonl", "none"], help="Export format")
    ingest.add_argument("--output-path", default=None, help="Explicit export path")
    ingest.add_argument("--show-raw", action="store_true", help="Show raw findings")
    ingest.add_argument("--no-console", action="store_true", help="Disable TUI")
    ingest.add_argument("--text", action="store_true", help="Text summary output")

    return parser


MAX_FINDINGS_SHOWN = 20


def _run_active_scan(args: argparse.Namespace, settings) -> int:
    """Execute active recon pipeline."""
    from reconx.recon.target import parse_target
    from reconx.recon.pipeline import ReconPipeline
    from reconx.runners.deps import check_all

    console = Console() if HAS_RICH else None

    # Print banner
    if console and HAS_RICH:
        console.print(f"[bold green]{BANNER}[/]")
    else:
        print(BANNER)

    # Parse target
    target = parse_target(args.target)

    # Dependency check
    if console:
        console.print("\n  [bold cyan]Checking dependencies...[/]")

    report = check_all()

    if console and HAS_RICH:
        dep_table = Table(show_header=False, box=None, padding=(0, 1))
        dep_table.add_column(width=12)
        dep_table.add_column(width=8)
        dep_table.add_column()
        for name, status in report.tools.items():
            icon = "[green]✓[/]" if status.installed else "[red]✗[/]"
            path = status.path or "not found"
            dep_table.add_row(f"  {name}", icon, f"[dim]{path}[/]")
        sl_icon = "[green]✓[/]" if report.seclists_path else "[red]✗[/]"
        dep_table.add_row("  seclists", sl_icon,
                          f"[dim]{report.seclists_path or 'not found'}[/]")
        console.print(dep_table)

    # Check critical tools
    if not report.tools["nmap"].installed:
        if console:
            console.print("\n  [bold red]✗ nmap is required but not installed[/]")
        else:
            print("ERROR: nmap is required but not installed")
        return 1

    # Setup workspace
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.output_dir:
        workspace = Path(args.output_dir)
    else:
        workspace = Path.home() / ".reconx" / "scans" / f"{target.safe_name}_{timestamp}"

    # Run recon pipeline (creates the workspace once the target is accepted)
    try:
        pipeline = ReconPipeline(
            target=target,
            workspace=workspace,
            mode=args.mode,
            console=console,
            no_ffuf=args.no_ffuf,
            wordlist=args.wordlist,
            scope=args.scope,
            tool_timeout=args.tool_timeout,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2
    recon_result = pipeline.run()

    # Feed output files into analysis pipeline silently
    if recon_result.output_files:
        from reconx.core.orchestrator import Orchestrator

        settings.storage.db_path = str(workspace / "reconx.db")
        settings.storage.export_dir = str(workspace)
        settings.ui.enabled = False

        extra_context_metadata: dict[str, Any] = {}
        if recon_result.host_names:
            extra_context_metadata["host_names"] = recon_result.host_names
        if recon_result.request_origins:
            extra_context_metadata["request_origins"] = recon_result.request_origins
        if recon_result.ffuf_baselines:
            extra_context_metadata["ffuf_baselines"] = {
                path: baseline.to_dict()
                for path, baseline in recon_result.ffuf_baselines.items()
            }

        if recon_result.ffuf_bodies:
            extra_context_metadata["ffuf_bodies"] = {
                path: {name: evidence.to_dict() for name, evidence in bodies.items()}
                for path, bodies in recon_result.ffuf_bodies.items()
            }

        orchestrator = Orchestrator(settings=settings)
        try:
            summary = orchestrator.ingest_sync(
                inputs=[str(p) for p in recon_result.output_files],
                profile_name="deep",
                output_format="json",
                output_path=str(workspace / "analysis.json"),
                debug=args.debug,
                show_raw_findings=True,
                enable_console=False,
                extra_context_metadata=extra_context_metadata or None,
            )

            print_warnings(summary)

            _print_findings(summary, orchestrator.findings(), console)
        finally:
            orchestrator.close()

    return _scan_exit_code(recon_result, console)


def _print_findings(summary: Any, findings: list[Any], console: Any) -> None:
    """Show how many findings claim what, and the ones that need attention."""

    from reconx.core.assets import FINDING_STATUS_LABELS, OBSERVATION
    from reconx.ui.console import FINDING_STATUS_COLORS, ConsoleRenderer

    def line(text: str, style: str) -> None:
        if console and HAS_RICH:
            console.print(text, style=style, markup=False)
        else:
            sys.stdout.write(f"{text}\n")

    line("\n  FINDINGS  Analysis Summary", "bold")
    line(f"    Assets: {sum(summary.asset_counts.values())}  Relations: {summary.relation_count}", "dim")
    for status, count in summary.finding_counts_by_status.items():
        line(f"    {FINDING_STATUS_LABELS[status]}: {count}", FINDING_STATUS_COLORS.get(status, "dim"))
    # Plain discoveries were listed while scanning.
    notable = [item for item in findings if item[0].status != OBSERVATION]
    ConsoleRenderer().print_findings_summary(notable[:MAX_FINDINGS_SHOWN])
    if len(notable) > MAX_FINDINGS_SHOWN:
        line(f"    {len(notable) - MAX_FINDINGS_SHOWN} more in analysis.json", "dim")


def _scan_exit_code(result: Any, console: Any) -> int:
    """Summarise failures; 130 after Ctrl-C, 1 without a usable port scan."""

    if result.failures:
        lines = [f"    - {failure}" for failure in result.failures]
        if console and HAS_RICH:
            console.print(f"\n  [yellow]{len(lines)} tool run(s) did not complete:[/]")
            console.print("\n".join(lines), markup=False)
        else:
            print(f"\n  {len(lines)} tool run(s) did not complete:")
            print("\n".join(lines))
    if result.cancelled is True:
        return 130
    return 0 if result.port_scan_ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI program entrypoint."""

    parser = build_parser()

    # Handle bare target: `reconx 10.10.11.194` → treat as scan command
    raw_args = list(argv or sys.argv[1:])
    if raw_args and raw_args[0] not in ("scan", "ingest", "-h", "--help", "--version"):
        # Check if first arg looks like a target (not a flag)
        if not raw_args[0].startswith("-"):
            raw_args.insert(0, "scan")

    args = parser.parse_args(raw_args)

    if not args.command:
        parser.print_help()
        return 0

    settings = load_settings(args.config)
    configure_logging(
        level="DEBUG" if args.debug else settings.logging.level,
        json_logs=settings.logging.json,
    )

    try:
        if args.command == "scan":
            return _run_active_scan(args, settings)

        if args.command == "ingest":
            summary = run_ingest_command(args, settings)
            print_warnings(summary)
            print_summary(summary, as_json=not args.text)
            return 0
    except KeyboardInterrupt:
        sys.stderr.write("Cancelled. What was stored so far is kept; ingest the files again to complete it.\n")
        return 130

    parser.error(f"Unsupported command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
