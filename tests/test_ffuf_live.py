"""FFUF results from live execution to the asset graph, using a stub ffuf."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from reconx.cli.main import main
from reconx.core.ffuf_classification import BaselineProfile, Classification, ResponseClassifier, build_fingerprint
from reconx.core.scope import ScopePolicy, parse_scope_entry
from reconx.recon.pipeline import ReconPipeline, ReconResult
from reconx.recon.target import parse_target
from reconx.runners.ffuf_runner import FfufRunner
from tests.conftest import LabServer

PAGE = b"<title>Real page</title>" + b"real content " * 60


def make(tmp_path: Path, wordlist: str, *scope: str) -> ReconPipeline:
    target = parse_target("127.0.0.1")
    policy = ScopePolicy(target, [parse_scope_entry(e) for e in scope], resolver=lambda _h: [])
    return ReconPipeline(target=target, workspace=tmp_path / "ws", wordlist=wordlist, scope=policy)


def result_for(pipe: ReconPipeline, *ports: int, **kwargs: Any) -> ReconResult:
    return ReconResult(pipe.target, pipe.workspace, web_ports=list(ports), **kwargs)


def urls(path: Path) -> set[tuple[str, str]]:
    return {(r["host"], r["input"]["FUZZ"]) for r in json.loads(path.read_text())["results"]}


class TestOneOutputPath:
    @pytest.mark.parametrize(
        "kwargs",
        [{}, {"port": 8080}, {"port": 8080, "origin_host": "a.htb"}, {"vhost_domain": "box.htb"}],
    )
    def test_command_writes_where_the_result_is_read(self, tmp_path: Path, kwargs: dict[str, Any]) -> None:
        runner = FfufRunner(tmp_path)
        cmd = runner.build_command("10.0.0.5", **kwargs)
        assert cmd[cmd.index("-o") + 1] == str(runner.output_path_for("10.0.0.5", **kwargs))

    def test_paths_differ_per_origin(self, tmp_path: Path) -> None:
        runner = FfufRunner(tmp_path)
        paths = {
            runner.output_path_for("10.0.0.5", port=port, origin_host=host)
            for port in (80, 8080) for host in (None, "a.htb", "b.htb", "10.0.0.9")
        }
        assert len(paths) == 8


def test_sslscan_ports_do_not_share_a_file(tmp_path: Path) -> None:
    from reconx.runners.sslscan_runner import SslscanRunner

    runner = SslscanRunner(tmp_path)
    paths = {runner.output_path_for("10.0.0.5", port=port) for port in (443, 8443)}
    assert len(paths) == 2
    # sslscan only understands --xml=FILE; "--xml FILE" makes FILE the target.
    assert f"--xml={runner.output_path_for('10.0.0.5', port=8443)}" in runner.build_command("10.0.0.5", port=8443)


class TestDirEnum:
    def test_result_file_and_baseline_are_collected(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        server = lab()
        server.sites["127.0.0.1"] = {"/admin": (200, PAGE, None)}
        pipe = make(tmp_path, wordlist)
        result = result_for(pipe, server.port)
        pipe._phase_dir_enum(result)
        assert [p.name for p in result.output_files] == [f"ffuf_127.0.0.1_{server.port}.json"]
        baseline = result.ffuf_baselines[str(result.output_files[0])]
        assert baseline.sample_count == 6 and baseline.statuses == {404}

    def test_ports_stay_independent(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        first, second = lab(), lab()
        first.sites["*"] = {"/admin": (200, PAGE, None)}
        second.default = (200, b"<title>Soft</title>gone", None)
        pipe = make(tmp_path, wordlist)
        result = result_for(pipe, first.port, second.port)
        pipe._phase_dir_enum(result)
        one, two = result.output_files
        assert {word for _, word in urls(one)} == {"admin"}
        assert {word for _, word in urls(two)} == {"admin", "missing"}
        assert result.ffuf_baselines[str(one)].statuses == {404}
        assert result.ffuf_baselines[str(two)].titles == {"Soft"}

    def test_vhosts_on_one_port_keep_results_and_baselines(
        self, lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str
    ) -> None:
        server = lab()
        server.sites["a.htb"] = {"/admin": (200, PAGE, None)}
        server.sites["b.htb"] = {"*": (200, b"<title>Catch-all</title>b", None)}
        pipe = make(tmp_path, wordlist, "a.htb", "b.htb")
        result = result_for(pipe, server.port)
        pipe._phase_dir_enum(result)
        files = {p.name: p for p in result.output_files}
        assert len(files) == 3
        a, b = (files[f"ffuf_127.0.0.1_{server.port}_{h}.json"] for h in ("a.htb", "b.htb"))
        assert urls(a) == {(f"a.htb:{server.port}", "admin")}
        assert urls(b) == {(f"b.htb:{server.port}", "admin"), (f"b.htb:{server.port}", "missing")}
        assert result.ffuf_baselines[str(a)].titles == {"404 Not Found"}
        assert result.ffuf_baselines[str(b)].titles == {"Catch-all"}


class TestBadOutput:
    """Each stub behaves badly in one way; none may look like a clean scan."""

    CASES = {  # noqa: RUF012
        "missing": ("pass", "no output"),
        "empty": ("open(out, 'w').close()", "empty"),
        "malformed": ("open(out, 'w').write('{\"results\": [')", "not valid JSON"),
        "no_results_key": ("open(out, 'w').write('{\"error\": 1}')", "results"),
        "wrong_type": ("open(out, 'w').write('{\"results\": [1]}')", "results"),
        "binary": ("open(out, 'wb').write(b'\\xff\\xfe\\x00')", "not valid JSON"),
        "failed": ("print('boom'); sys.exit(3)", "3"),
    }

    @pytest.mark.parametrize("case", CASES)
    def test_reported_as_failure(
        self, case: str, lab: Callable[..., LabServer], install_stub: Callable[[str, str], Path],
        tmp_path: Path, wordlist: str, capsys: pytest.CaptureFixture[str],
    ) -> None:
        body, expected = self.CASES[case]
        install_stub("ffuf", f"import sys\nout = sys.argv[sys.argv.index('-o') + 1]\n{body}\n")
        server = lab()
        pipe = make(tmp_path, wordlist)
        result = result_for(pipe, server.port)
        pipe._phase_dir_enum(result)
        assert result.output_files == [] and result.ffuf_baselines == {}
        out = " ".join(capsys.readouterr().out.split())  # undo console wrapping
        assert "✗" in out and "✓" not in out and expected in out

    def test_invalid_file_is_kept_for_inspection(
        self, install_stub: Callable[[str, str], Path], tmp_path: Path, wordlist: str
    ) -> None:
        install_stub("ffuf", "import sys\nopen(sys.argv[sys.argv.index('-o') + 1], 'w').write('{oops')\n")
        run = FfufRunner(tmp_path).run_live("127.0.0.1", port=80, wordlist=wordlist)
        assert not run.success and run.output_path is None
        assert (tmp_path / "ffuf_127.0.0.1_80.json").read_text() == "{oops"

    def test_zero_results_is_a_valid_scan(
        self, install_stub: Callable[[str, str], Path], tmp_path: Path, wordlist: str
    ) -> None:
        install_stub("ffuf", "import sys\nopen(sys.argv[sys.argv.index('-o') + 1], 'w').write('{\"results\": []}')\n")
        run = FfufRunner(tmp_path).run_live("127.0.0.1", port=80, wordlist=wordlist)
        assert run.success and run.output_path is not None and run.error is None


def test_vhost_enumeration_collects_file_and_host_baseline(
    lab: Callable[..., LabServer], stub_ffuf: Path, tmp_path: Path, wordlist: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("reconx.runners.ffuf_runner.get_wordlist", lambda _kind: wordlist)
    server = lab()
    server.sites["admin.box.htb"] = {"/": (200, PAGE, None)}
    pipe = make(tmp_path, wordlist, "box.htb")
    result = result_for(pipe, server.port, discovered_domains=["box.htb"])
    pipe._phase_vhost_enum(result)
    assert result.subdomains == ["admin.box.htb"]
    assert [p.name for p in result.output_files] == ["ffuf_vhost_box.htb.json"]
    assert result.ffuf_baselines[str(result.output_files[0])].sample_count == 6
    probes = [host for host, _ in server.hits if host.startswith("reconx-null-")]
    assert len(set(probes)) == 6


STUB_NMAP = """
import sys
args = sys.argv[1:]
xml = ('<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
       '<ports>{ports}</ports></host></nmaprun>')
open(args[args.index("-oX") + 1], "w").write(xml)
"""


def test_cli_scan_puts_endpoints_in_the_asset_graph(
    lab: Callable[..., LabServer], install_stub: Callable[[str, str], Path], stub_ffuf: Path,
    tmp_path: Path, wordlist: str,
) -> None:
    """Command line to analysis.json, with two vhosts sharing one port."""

    server = lab()
    server.sites["127.0.0.1"] = {"/admin": (200, PAGE, None)}
    server.sites["a.htb"] = {"/admin": (200, PAGE + b"a" * 900, None)}
    install_stub("nmap", STUB_NMAP.format(
        ports=f'<port protocol="tcp" portid="{server.port}"><state state="open"/><service name="http"/></port>'))
    ws = tmp_path / "out"
    code = main(["scan", "127.0.0.1", "--scope", "a.htb=127.0.0.1", "--wordlist", wordlist, "--output-dir", str(ws)])
    assert code == 0

    assets = json.loads((ws / "analysis.json").read_text())["assets"]
    endpoints = {a["url"]: a for a in assets if a.get("url")}
    direct, vhost = (f"http://{h}:{server.port}/admin" for h in ("127.0.0.1", "a.htb"))
    assert set(endpoints) == {direct, vhost}
    # A baseline was used: without one a 200 can only be "inconclusive".
    assert {e["metadata"]["ffuf_classification"] for e in endpoints.values()} == {Classification.VALID_DISCOVERY}
    evidence = json.dumps(endpoints[vhost])
    assert f"ffuf_127.0.0.1_{server.port}_a.htb.json" in evidence  # provenance: the raw file
    assert f"http://127.0.0.1:{server.port}/admin" in evidence  # provenance: the address contacted


def test_size_match_with_a_redirecting_baseline_is_not_suppressed() -> None:
    """Baselines no longer follow redirects, so /x -> /login and /admin -> /admin/ look alike."""

    baseline = BaselineProfile(sample_count=6, median_length=150, median_words=5, median_lines=7,
                               min_length=150, max_length=150, statuses={302})
    record = build_fingerprint(status_code=302, url="http://h/admin", length=152, words=5, lines=7)
    assert ResponseClassifier(baseline=baseline).classify(record).classification == Classification.INCONCLUSIVE
    # With a 404 baseline the status differs, so equal sizes mean nothing.
    baseline.statuses = {404}
    assert ResponseClassifier(baseline=baseline).classify(record).classification == Classification.PROBABLE_DISCOVERY
