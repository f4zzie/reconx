"""Subprocess execution: deadlines, process groups, hostile output, freshness."""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from reconx.cli.main import main
from reconx.recon.pipeline import ReconPipeline, ReconResult
from reconx.recon.target import parse_target
from reconx.runners.base import BaseRunner, RunResult
from reconx.runners.enum4linux_runner import Enum4linuxRunner
from reconx.runners.ffuf_runner import FfufRunner
from reconx.runners.nmap_runner import NmapRunner
from reconx.runners.wpscan_runner import WpscanRunner

REPO = Path(__file__).parent.parent
Install = Callable[[str, str], Path]


class StubRunner(BaseRunner):
    """Runs the stub installed as ``tool`` with the output path as argument."""

    name = "tool"
    binary = "tool"

    def output_file(self, target: str) -> Path:
        return self.workspace / "tool.out"

    def build_command(self, target: str, **kwargs: Any) -> list[str]:
        return [self.binary, str(self.output_path_for(target)), target]


def alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):  # gone before open() or before read()
        return False


def wait_dead(pid: int, limit: float = 1.0) -> bool:
    end = time.monotonic() + limit
    while alive(pid) and time.monotonic() < end:
        time.sleep(0.02)
    return not alive(pid)


def rich_console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=400), buffer


# Starts a child that inherits stdout, records both pids, then runs BODY.
WITH_CHILD = """
import os, signal, subprocess, sys, time
{setup}
child = subprocess.Popen([sys.executable, "-c", {child!r}])
open(sys.argv[1] + ".pids", "w").write(f"{{os.getpid()}} {{child.pid}}")
{body}
"""
SLEEP = "import time; time.sleep(30)"
STUBBORN = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"


def pids(tmp_path: Path) -> list[int]:
    return [int(p) for p in (tmp_path / "tool.out.pids").read_text().split()]


class TestDeadlines:
    @pytest.mark.parametrize("method", ["run", "run_live"])
    @pytest.mark.parametrize(
        ("setup", "child", "body"),
        [
            ("", SLEEP, "time.sleep(30)"),
            ("signal.signal(signal.SIGTERM, signal.SIG_IGN)", STUBBORN, "time.sleep(0.3)\nwhile True: time.sleep(1)"),
            ("", SLEEP, "while True: print('noise ' * 20, flush=True)"),
        ],
        ids=["silent", "ignores-sigterm", "endless-output"],
    )
    def test_timeout_is_enforced_on_the_whole_group(
        self, method: str, setup: str, child: str, body: str, install_stub: Install, tmp_path: Path
    ) -> None:
        install_stub("tool", WITH_CHILD.format(setup=setup, child=child, body=body))
        options: dict[str, Any] = {"line_filter": lambda _l: None} if method == "run_live" else {}
        start = time.monotonic()
        result: RunResult = getattr(StubRunner(tmp_path), method)("t", timeout=1, **options)
        assert time.monotonic() - start < 3.0
        assert not result.success and result.timed_out and "Timeout after 1s" in (result.error or "")
        assert all(wait_dead(pid) for pid in pids(tmp_path))

    def test_background_child_cannot_hold_a_finished_tool_open(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", WITH_CHILD.format(setup="", child=SLEEP, body="print('done')"))
        start = time.monotonic()
        result = StubRunner(tmp_path).run_live("t", timeout=20, line_filter=lambda _l: None)
        assert time.monotonic() - start < 3.0
        assert result.success and result.stdout_lines == 1
        assert wait_dead(pids(tmp_path)[1])

    def test_partial_output_survives_a_timeout_without_counting_as_success(
        self, install_stub: Install, tmp_path: Path
    ) -> None:
        # Real ffuf writes a complete JSON file when it receives SIGTERM.
        install_stub("ffuf", """
import signal, sys, time
def stop(*_):
    open(sys.argv[sys.argv.index("-o") + 1], "w").write('{"results": [{"status": 200}]}')
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
time.sleep(30)
""")
        result = FfufRunner(tmp_path).run_live("t", timeout=1, wordlist="/dev/null")
        assert not result.success and result.timed_out
        assert result.output_path is not None and "partial" in (result.error or "")


INTERRUPT_SCRIPT = """
import sys
from pathlib import Path
sys.path[:0] = [{repo!r}]
import signal
signal.signal(signal.SIGINT, signal.default_int_handler)
from tests.test_process import StubRunner
StubRunner(Path({ws!r})).run_live("t", timeout=30)
print("NOT INTERRUPTED")
"""


class TestCancellation:
    @pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
    def test_signal_to_reconx_stops_the_tool_and_its_children(
        self, sig: signal.Signals, install_stub: Install, tmp_path: Path
    ) -> None:
        install_stub("tool", WITH_CHILD.format(setup="", child=SLEEP, body="time.sleep(30)"))
        proc = subprocess.Popen(
            [sys.executable, "-c", INTERRUPT_SCRIPT.format(repo=str(REPO), ws=str(tmp_path))],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            path = tmp_path / "tool.out.pids"
            if path.exists() and len(path.read_text().split()) == 2:
                break
            time.sleep(0.05)
        time.sleep(0.2)
        proc.send_signal(sig)
        out, _ = proc.communicate(timeout=5)
        assert proc.returncode != 0 and "NOT INTERRUPTED" not in out
        assert all(wait_dead(pid) for pid in pids(tmp_path))

    def test_cancelled_scan_keeps_finished_phases_and_exits_130(
        self, install_stub: Install, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        install_stub("nmap", STUB_NMAP)

        def interrupted(*_args: Any) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr(ReconPipeline, "_phase_service_enum", interrupted)
        ws = tmp_path / "ws"
        assert main(["scan", "127.0.0.1", "--output-dir", str(ws)]) == 130
        assets = json.loads((ws / "analysis.json").read_text())["assets"]
        assert [a["number"] for a in assets if a["asset_type"] == "port"] == [9]


HOSTILE = [
    b"[/x] [/bold] [bold",
    b"[link=http://evil.example]click[/link] \\",
    b"bad utf8 \xff\xfe\x80",
    b"\x1b]0;owned\x07\x1b[2Jcleared\x1b[31m red \x9b31m \x07",
    "rtl \u202e override".encode(),
]


class TestHostileOutput:
    def test_lines_reach_filter_and_console_sanitised(self, install_stub: Install, tmp_path: Path) -> None:
        payload = b"\n".join(HOSTILE)
        install_stub("tool", f"import sys\nsys.stdout.buffer.write({payload!r})\n")
        console, buffer = rich_console()
        seen: list[str] = []

        def raw_filter(line: str) -> str:
            seen.append(line)
            return f"[red]{line}[/]"  # a filter that forgets to escape

        result = StubRunner(tmp_path).run_live("t", timeout=10, console=console, line_filter=raw_filter)
        assert result.success and result.stdout_lines == len(HOSTILE)
        assert seen[2] == "bad utf8 \ufffd\ufffd\ufffd"
        text = buffer.getvalue()
        assert "[/x] [/bold] [bold" in text and "cleared" in text
        assert not any((ord(c) < 32 and c not in "\n\t") or c in "\x7f\x9b\u202e" for c in "".join(seen) + text)

    def test_broken_filter_does_not_abort(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "print('payload')")
        console, buffer = rich_console()
        result = StubRunner(tmp_path).run_live("t", timeout=10, console=console, line_filter=lambda _l: 1 / 0)
        assert result.success and "payload" in buffer.getvalue()

    @pytest.mark.parametrize("prefix", ["", "[+] ", "+ ", "| ", "80/tcp ", "is behind ", "x [Status: 200"])
    def test_every_phase_survives_hostile_tools(self, prefix: str, install_stub: Install, tmp_path: Path) -> None:
        lines = b"\n".join(prefix.encode() + line for line in HOSTILE)
        name = "[/evil]\\"
        payloads = {
            "wafw00f": [{"firewall": name}], "whatweb": [{"plugins": {name: {}, "WordPress": {}}}],
            "ffuf": {"results": [{"input": {"FUZZ": name}, "status": 200, "url": "http://127.0.0.1/x", "length": 9}]},
        }
        for tool in ("wafw00f", "whatweb", "sslscan", "enum4linux", "ffuf", "nikto", "wpscan", "subfinder"):
            install_stub(tool, f"""
import json, sys
sys.stdout.buffer.write({lines!r})
a = sys.argv
out = next((x.split("=", 1)[1] for x in a if x.startswith("--xml=")), None)
for flag in ("-o", "--log-json", "--output"):
    out = a[a.index(flag) + 1] if flag in a else out
if out:
    payload = {payloads.get(tool)!r}
    open(out, "wb").write(json.dumps(payload).encode() if payload else {lines!r})
""")
        console, buffer = rich_console()
        pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path / "ws", console=console,
                             wordlist="/dev/null")
        result = ReconResult(pipe.target, pipe.workspace, web_ports=[9], ssl_ports=[9], web_urls=["http://127.0.0.1:9"])
        for phase in (pipe._phase_service_enum, pipe._phase_smb_enum, pipe._phase_dir_enum,
                      pipe._phase_optional_web_checks):
            phase(result)
        assert "[/evil]" in buffer.getvalue()
        assert result.is_wordpress and "\x1b" not in buffer.getvalue()

    def test_tool_closing_stdin_early(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import os; os.close(0); print('ok')")
        result = StubRunner(tmp_path).run_live(
            "t", timeout=10, stdin_data="http://127.0.0.1/\n" * 100_000, line_filter=lambda _l: None)
        assert result.success and result.stdout_lines == 1

    def test_large_stdin_and_stdout_do_not_deadlock(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import sys\nfor line in sys.stdin: print(line, end='')")
        result = StubRunner(tmp_path).run_live(
            "t", timeout=20, stdin_data="0123456789\n" * 50_000, line_filter=lambda _l: None)
        assert result.success and result.stdout_lines == 50_000


class TestExitCodesAndFreshness:
    @pytest.mark.parametrize("method", ["run", "run_live"])
    def test_stale_file_is_not_a_result(self, method: str, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import sys; print('nope'); sys.exit(7)")
        (tmp_path / "tool.out").write_text("old evidence")
        result = getattr(StubRunner(tmp_path), method)("t", timeout=10)
        assert not result.success and result.return_code == 7 and result.output_path is None
        assert "Exit code 7" in (result.error or "") and "nope" in (result.error or "")
        # Earlier evidence is moved aside, never deleted.
        assert [p.read_text() for p in tmp_path.glob("tool.out*")] == ["old evidence"]

    def test_repeated_runs_keep_every_earlier_file(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import sys, os; open(sys.argv[1], 'w').write(sys.argv[2])")
        for target in ("one", "two", "three"):
            result = StubRunner(tmp_path).run_live(target, timeout=10)
        assert result.output_path is not None and result.output_path.read_text() == "three"
        assert sorted(p.read_text() for p in tmp_path.glob("tool.out*")) == ["one", "three", "two"]

    def test_fresh_output_with_failing_exit_is_kept_but_failed(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import sys; open(sys.argv[1], 'w').write('partial'); sys.exit(2)")
        result = StubRunner(tmp_path).run_live("t", timeout=10)
        assert not result.success and result.output_path == tmp_path / "tool.out"

    @pytest.mark.parametrize(("code", "ok"), [(0, True), (5, True), (4, False)])
    def test_wpscan_exit_5_means_vulnerabilities_found(
        self, code: int, ok: bool, install_stub: Install, tmp_path: Path
    ) -> None:
        install_stub("wpscan", f"import sys; sys.exit({code})")
        assert WpscanRunner(tmp_path).run_live("t", timeout=10, url="http://127.0.0.1").success is ok

    def test_unusable_binaries_are_failures(self, install_stub: Install, tmp_path: Path) -> None:
        assert "not found" in (StubRunner(tmp_path).run_live("t").error or "")
        path = install_stub("tool", "")
        path.write_bytes(b"\x00garbage")
        result = StubRunner(tmp_path).run("t")
        assert not result.success and result.error

    def test_arguments_are_never_interpreted_by_a_shell(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("tool", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])")
        text = f"$(touch {tmp_path}/pwned); `id` && x"
        result = StubRunner(tmp_path).run_live(text, timeout=10)
        assert result.output_path is not None and result.output_path.read_text() == text
        assert not (tmp_path / "pwned").exists()

    @pytest.mark.parametrize("method", ["run", "run_live"])
    def test_enum4linux_output_is_saved(self, method: str, install_stub: Install, tmp_path: Path) -> None:
        install_stub("enum4linux", "import sys; print('[+] share IPC$'); print('warn', file=sys.stderr)")
        result = getattr(Enum4linuxRunner(tmp_path), method)("10.0.0.5", timeout=10)
        assert result.success and result.output_path is not None
        assert {"[+] share IPC$", "warn"} == set(result.output_path.read_text().split("\n")) - {""}


STUB_NMAP = """
import sys
a = sys.argv
if "-O" in a or "-sS" in a:
    print("TCP/IP fingerprinting (for OS scan) requires root privileges.\\nQUITTING!"); sys.exit(1)
open(a[a.index("-oX") + 1], "w").write('<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="9"><state state="open"/><service name="http"/></port></ports></host></nmaprun>')
"""


class TestNmapPrivileges:
    @pytest.fixture(autouse=True)
    def clean_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NMAP_PRIVILEGED", raising=False)
        monkeypatch.delenv("NMAP_UNPRIVILEGED", raising=False)

    def test_non_root_full_scan_works_and_says_what_was_skipped(
        self, install_stub: Install, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        install_stub("nmap", STUB_NMAP)
        console, buffer = rich_console()
        pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path, console=console)
        result = ReconResult(pipe.target, tmp_path)
        pipe._phase_portscan(result)
        assert result.open_ports == [9]
        assert "OS detection skipped" in buffer.getvalue()

    def test_non_root_stealth_uses_connect_scan(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        cmd = NmapRunner(tmp_path).build_command("t", mode="stealth")
        assert "-sT" in cmd and "-sS" not in cmd

    @pytest.mark.parametrize(("uid", "env", "privileged"), [
        (0, {}, True), (0, {"NMAP_UNPRIVILEGED": "1"}, False),
        (1000, {"NMAP_PRIVILEGED": "1"}, True), (1000, {}, False),
    ])
    def test_privilege_detection(
        self, uid: int, env: dict[str, str], privileged: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: uid)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        assert ("-O" in NmapRunner(tmp_path).build_command("t")) is privileged


class TestScanStatus:
    @pytest.mark.parametrize("body", ["sys.exit(1)", "open(a[a.index('-oX') + 1], 'w').write('<nmaprun><host>')"])
    def test_failed_port_scan_is_not_a_clean_exit(
        self, body: str, install_stub: Install, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        install_stub("nmap", f"import sys\na = sys.argv\n{body}\n")
        assert main(["scan", "127.0.0.1", "--output-dir", str(tmp_path / "ws")]) == 1
        assert "✗" in capsys.readouterr().out

    def test_tool_timeout_option(
        self, install_stub: Install, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        install_stub("nmap", "import sys, time\nif '--version' not in sys.argv: time.sleep(30)")
        start = time.monotonic()
        assert main(["scan", "127.0.0.1", "--tool-timeout", "1", "--output-dir", str(tmp_path / "ws")]) == 1
        assert time.monotonic() - start < 6
        out = " ".join(capsys.readouterr().out.split())
        assert "Timeout after 1s" in out and "--tool-timeout" in out

    def test_relative_output_dir_and_wordlist(
        self, install_stub: Install, stub_ffuf: Path, wordlist: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        install_stub("nmap", STUB_NMAP)
        monkeypatch.chdir(tmp_path)
        assert main(["scan", "127.0.0.1", "--output-dir", "rel", "--wordlist", Path(wordlist).name]) == 0
        assert (tmp_path / "rel" / "nmap_127.0.0.1.xml").exists() and not (tmp_path / "rel" / "rel").exists()
        assert (tmp_path / "rel" / "analysis.json").exists()

    def test_failed_waf_check_does_not_claim_no_waf(self, install_stub: Install, tmp_path: Path) -> None:
        install_stub("wafw00f", "import sys; sys.exit(1)")
        console, buffer = rich_console()
        pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path, console=console)
        pipe._phase_service_enum(ReconResult(pipe.target, tmp_path, web_ports=[9]))
        assert "No WAF" not in buffer.getvalue() and "Exit code 1" in buffer.getvalue()
