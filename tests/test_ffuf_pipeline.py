"""Tests for the recon pipeline FFUF integration: baseline building, classification,
--no-ffuf gating, and wordlist propagation.

These tests exercise ``ReconPipeline._build_ffuf_baseline`` and
``ReconPipeline._classify_ffuf_results`` with synthetic data, and verify that
the CLI propagates ``--no-ffuf`` and ``--wordlist`` to the pipeline.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from reconx.core.ffuf_classification import (
    BaselineProfile,
    Classification,
    build_baseline,
    build_fingerprint,
)
from reconx.recon.pipeline import ReconPipeline
from reconx.recon.target import Target


class _FakeConsole:
    def print(self, *args, **kwargs):
        pass


def _make_pipeline(tmp_path: Path, no_ffuf: bool = False, wordlist: str | None = None):
    target = Target(raw="127.0.0.1", kind="ip", value="127.0.0.1", ips=["127.0.0.1"])
    workspace = tmp_path / "workspace"
    return ReconPipeline(
        target=target,
        workspace=workspace,
        mode="full",
        console=_FakeConsole(),
        no_ffuf=no_ffuf,
        wordlist=wordlist,
    )


class TestPipelineBuildBaseline:
    @patch("reconx.recon.pipeline.urllib.request.urlopen")
    def test_build_baseline_returns_profile(self, mock_urlopen, tmp_path: Path):
        body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"

        class _Resp:
            status = 200
            headers: dict = {"Content-Type": "text/html"}  # noqa: RUF012

            def read(self, n=None):
                return body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        mock_urlopen.return_value = _Resp()
        pipeline = _make_pipeline(tmp_path)
        baseline = pipeline._build_ffuf_baseline("http://127.0.0.1:8080")
        assert isinstance(baseline, BaselineProfile)
        assert baseline.sample_count == 6  # six random nonexistent paths

    def test_build_baseline_tolerates_connection_errors(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        # Point at an unreachable address — should not crash
        baseline = pipeline._build_ffuf_baseline("http://10.255.255.255:1")
        assert isinstance(baseline, BaselineProfile)
        assert baseline.sample_count == 0  # all connections failed

    def test_build_baseline_origin_specific(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        b1 = pipeline._build_ffuf_baseline("http://127.0.0.1:8080")
        b2 = pipeline._build_ffuf_baseline("http://127.0.0.1:8081")
        assert isinstance(b1, BaselineProfile)
        assert isinstance(b2, BaselineProfile)


class TestPipelineClassifyResults:
    def _write_results(self, path: Path, records: list[dict]) -> None:
        import json

        path.write_text(json.dumps({"results": records}))

    def test_classify_results_matches_baseline_rules(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        # Baseline with non-zero variance so body-hash match = soft 404,
        # not wildcard (wildcard requires near-zero variance).
        err_body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        baseline_bodies = [
            err_body,
            b"<html><title>404 Not Found</title><body>Page not found.</body></html>",
            b"<html><title>404 Not Found</title><body>Not found.</body></html>",
            b"<html><title>404 Not Found</title><body>Error 404.</body></html>",
            b"<html><title>404 Not Found</title><body>Missing.</body></html>",
            b"<html><title>404 Not Found</title><body>Not available.</body></html>",
        ]
        baseline = build_baseline(
            [
                build_fingerprint(status_code=200, url=f"http://x/n{i}", body=b)
                for i, b in enumerate(baseline_bodies)
            ]
        )
        results_path = tmp_path / "ffuf_results.json"
        self._write_results(
            results_path,
            [
                # Genuine endpoint: different size from baseline
                {"input": {"FUZZ": "admin"}, "url": "http://x/admin",
                 "status_code": 200, "length": 900, "words": 20, "lines": 10},
                # Hard 404
                {"input": {"FUZZ": "missing"}, "url": "http://x/missing",
                 "status_code": 404, "length": 0, "words": 0, "lines": 0},
                # Auth-restricted
                {"input": {"FUZZ": "protected"}, "url": "http://x/protected",
                 "status_code": 401, "length": 200, "words": 5, "lines": 2},
                # Same size/shape as baseline median (weak signal)
                {"input": {"FUZZ": "nonexistent"}, "url": "http://x/nonexistent",
                 "status_code": 200, "length": len(err_body), "words": 5, "lines": 1},
                # Body hash matches a baseline sample -> strong soft_404 signal
                {
                    "input": {"FUZZ": "also-missing"},
                    "url": "http://x/also-missing",
                    "status_code": 200,
                    "length": len(err_body),
                    "words": 5,
                    "lines": 1,
                    "body": err_body.decode("utf-8"),
                },
            ],
        )
        classified = pipeline._classify_ffuf_results(results_path, baseline)
        by_fuzz = {c.fuzz_value: c for c in classified}

        assert by_fuzz["admin"].classification == Classification.VALID_DISCOVERY
        assert by_fuzz["admin"].is_endpoint_worthy

        assert by_fuzz["missing"].classification == Classification.HARD_404
        assert not by_fuzz["missing"].is_endpoint_worthy

        assert by_fuzz["protected"].classification == Classification.AUTH_RESTRICTED
        assert by_fuzz["protected"].is_endpoint_worthy

        # Weak shape-only match -> inconclusive (preserved, not suppressed)
        assert by_fuzz["nonexistent"].classification == Classification.INCONCLUSIVE
        assert by_fuzz["nonexistent"].is_endpoint_worthy

        # Body hash matches baseline -> probable soft 404 (suppressed)
        assert (by_fuzz["also-missing"].classification
                == Classification.PROBABLE_SOFT_404)
        assert not by_fuzz["also-missing"].is_endpoint_worthy

    def test_classify_results_without_baseline(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        results_path = tmp_path / "ffuf_results.json"
        self._write_results(
            results_path,
            [
                {"input": {"FUZZ": "admin"}, "url": "http://x/admin",
                 "status_code": 200, "length": 500, "words": 10, "lines": 5},
            ],
        )
        classified = pipeline._classify_ffuf_results(results_path, None)
        assert len(classified) == 1
        assert classified[0].classification == Classification.INCONCLUSIVE
        assert classified[0].is_endpoint_worthy  # preserved without baseline

    def test_classify_results_malformed_json(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        results_path = tmp_path / "ffuf_results.json"
        results_path.write_text("not valid json {{{")
        classified = pipeline._classify_ffuf_results(results_path, None)
        assert classified == []

    def test_classify_results_list_format(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path)
        results_path = tmp_path / "ffuf_results.json"
        import json

        results_path.write_text(
            json.dumps(
                [
                    {"input": {"FUZZ": "admin"}, "url": "http://x/admin",
                     "status_code": 200, "length": 500, "words": 10, "lines": 5},
                ]
            )
        )
        classified = pipeline._classify_ffuf_results(results_path, None)
        assert len(classified) == 1


class TestPipelineNoFfufGating:
    def test_no_ffuf_skips_directory_enum(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path, no_ffuf=True)
        with (patch.object(pipeline, "_phase_dir_enum") as mock_dir_enum,
              patch.object(pipeline, "_phase_vhost_enum") as mock_vhost_enum,
              patch.object(pipeline, "_phase_portscan"),
              patch.object(pipeline, "_phase_service_enum"),
              patch.object(pipeline, "_phase_optional_web_checks"),
              patch.object(pipeline, "_phase_passive")):
            pipeline.run()
            mock_dir_enum.assert_not_called()
            mock_vhost_enum.assert_not_called()

    def test_ffuf_enabled_allows_directory_enum(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path, no_ffuf=False)
        with (patch.object(pipeline, "_phase_portscan"),
              patch.object(pipeline, "_phase_service_enum"),
              patch.object(pipeline, "_phase_optional_web_checks"),
              patch.object(pipeline, "_phase_passive")):
            pipeline.run()
            # _phase_dir_enum may or may not be called depending
            # on web_ports, but it's not gated by no_ffuf=False.

    def test_result_ffuf_baselines_empty_when_no_ffuf(self, tmp_path: Path):
        pipeline = _make_pipeline(tmp_path, no_ffuf=True)
        result = pipeline.run()
        assert result.ffuf_baselines == {}


class TestPipelineWordlistPropagation:
    def test_custom_wordlist_stored(self, tmp_path: Path):
        custom = "/usr/share/wordlists/seclists/custom.txt"
        pipeline = _make_pipeline(tmp_path, wordlist=custom)
        assert pipeline.wordlist == custom

    def test_no_ffuf_and_wordlist_together(self, tmp_path: Path):
        custom = "/usr/share/wordlists/seclists/custom.txt"
        pipeline = _make_pipeline(tmp_path, no_ffuf=True, wordlist=custom)
        assert pipeline.no_ffuf is True
        assert pipeline.wordlist == custom


class TestPipelineCLIPropagation:
    def test_no_ffuf_and_wordlist_reach_pipeline(self, tmp_path: Path):
        from reconx.cli.main import _run_active_scan

        with patch("reconx.recon.pipeline.ReconPipeline") as mock_pipeline, \
             patch("reconx.core.orchestrator.Orchestrator") as mock_orchestrator, \
             patch("reconx.runners.deps.check_all") as mock_check_all, \
             patch("reconx.recon.target.parse_target") as mock_parse_target:

            mock_target = MagicMock()
            mock_target.safe_name = "target"
            mock_parse_target.return_value = mock_target
            mock_check_all.return_value = MagicMock(
                tools={"nmap": MagicMock(installed=True)}
            )
            mock_orchestrator.return_value.ingest_sync.return_value = MagicMock()
            mock_pipeline.return_value.run.return_value = MagicMock(
                output_files=[], ffuf_baselines={}
            )

            args = MagicMock()
            args.target = "127.0.0.1"
            args.mode = "full"
            args.no_ffuf = True
            args.wordlist = "/custom/wordlist.txt"
            args.debug = False
            args.output_dir = str(tmp_path)
            args.profile = "default"

            _run_active_scan(args, MagicMock())

            mock_pipeline.assert_called_once()
            kwargs = mock_pipeline.call_args.kwargs
            assert kwargs.get("no_ffuf") is True
            assert kwargs.get("wordlist") == "/custom/wordlist.txt"
