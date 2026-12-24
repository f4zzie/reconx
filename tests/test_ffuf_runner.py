"""Tests for the FFUF runner: command construction, output path, wordlist resolution.

These tests do not require the ffuf binary or network access — they verify that
``build_command`` produces the exact ffuf invocation the pipeline expects.
"""

from __future__ import annotations

from pathlib import Path

from reconx.runners.ffuf_runner import FfufRunner


class TestFfufRunnerOutputFile:
    def test_output_file_includes_port(self):
        runner = FfufRunner(workspace=Path("/tmp/ws"))
        p = runner.output_file("example.com", port=8080)
        assert p.name == "ffuf_example.com_8080.json"
        assert p == Path("/tmp/ws/ffuf_example.com_8080.json")

    def test_output_file_without_port(self):
        runner = FfufRunner(workspace=Path("/tmp/ws"))
        p = runner.output_file("example.com")
        assert p.name == "ffuf_example.com.json"

    def test_output_file_sanitizes_target(self):
        runner = FfufRunner(workspace=Path("/tmp/ws"))
        p = runner.output_file("http://example.com:8443", port=443)
        assert ":" not in p.name
        assert "/" not in p.name


class TestFfufRunnerBuildCommand:
    def _runner(self) -> FfufRunner:
        return FfufRunner(workspace=Path("/tmp/ws"))

    def test_build_command_defaults(self):
        runner = self._runner()
        cmd = runner.build_command("example.com")
        assert cmd[0] == "ffuf"
        assert "-u" in cmd
        assert cmd[cmd.index("-u") + 1] == "http://example.com/FUZZ"
        assert "-o" in cmd
        assert "-of" in cmd and cmd[cmd.index("-of") + 1] == "json"
        assert "-ac" in cmd  # auto-calibrate enabled by default
        assert "-ach" not in cmd  # per-host calibration off by default
        assert "-fc" in cmd and cmd[cmd.index("-fc") + 1] == "404"
        assert "-mc" in cmd
        assert "-t" in cmd and cmd[cmd.index("-t") + 1] == "50"
        assert "-timeout" in cmd and cmd[cmd.index("-timeout") + 1] == "10"
        assert "-w" in cmd

    def test_build_command_explicit_url_and_wordlist(self):
        runner = self._runner()
        cmd = runner.build_command(
            "example.com",
            url="http://example.com/api/FUZZ",
            wordlist="/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
        )
        uidx = cmd.index("-u")
        assert cmd[uidx + 1] == "http://example.com/api/FUZZ"
        widx = cmd.index("-w")
        assert cmd[widx + 1] == "/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"

    def test_build_command_adds_fuzz_to_url(self):
        runner = self._runner()
        cmd = runner.build_command("example.com", url="http://example.com/api")
        uidx = cmd.index("-u")
        assert cmd[uidx + 1] == "http://example.com/api/FUZZ"

    def test_build_command_custom_match_codes(self):
        runner = self._runner()
        cmd = runner.build_command("example.com", match_codes="200,301,302")
        mcidx = cmd.index("-mc")
        assert cmd[mcidx + 1] == "200,301,302"

    def test_build_command_disable_auto_calibrate(self):
        runner = self._runner()
        cmd = runner.build_command("example.com", auto_calibrate=False)
        assert "-ac" not in cmd

    def test_build_command_enable_per_host_calibrate(self):
        runner = self._runner()
        cmd = runner.build_command("example.com", per_host_calibrate=True)
        assert "-ach" in cmd

    def test_output_file_matches_command_output_path(self):
        """build_command writes to the same path output_file() returns — the
        bug that caused dir-enum results to be silently dropped."""
        runner = self._runner()
        out_path = runner.output_file("example.com", port=8080)
        cmd = runner.build_command("example.com", port=8080)
        oidx = cmd.index("-o")
        assert cmd[oidx + 1] == str(out_path)


class TestFfufRunnerBuildVHostCommand:
    def _runner(self) -> FfufRunner:
        return FfufRunner(workspace=Path("/tmp/ws"))

    def test_build_vhost_command_defaults(self):
        runner = self._runner()
        cmd = runner.build_vhost_command("10.0.0.1", "example.com")
        assert cmd[0] == "ffuf"
        assert "-u" in cmd and cmd[cmd.index("-u") + 1] == "http://10.0.0.1"
        assert "-H" in cmd and cmd[cmd.index("-H") + 1] == "Host: FUZZ.example.com"
        # VHost enumeration uses both -ac and -ach
        assert "-ac" in cmd
        assert "-ach" in cmd
        assert "-fc" in cmd and cmd[cmd.index("-fc") + 1] == "404"

    def test_vhost_output_file_matches_command(self):
        runner = self._runner()
        out_path = runner.output_file("vhost_example.com", None)
        cmd = runner.build_vhost_command("10.0.0.1", "example.com")
        oidx = cmd.index("-o")
        assert cmd[oidx + 1] == str(out_path)
