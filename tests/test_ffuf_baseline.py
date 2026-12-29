"""Like-for-like comparison of FFUF results with nonexistent-path responses."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from reconx.core.ffuf_classification import (
    BaselineProfile,
    Classification,
    ClassificationResult,
    ResponseClassifier,
    build_baseline,
    build_fingerprint,
)
from reconx.recon.pipeline import ReconPipeline
from reconx.recon.target import parse_target
from tests.conftest import LabServer
from tests.ffuf_labs import nginx, page

C = Classification
TOKENS = [f"reconx-null-{'q' * (3 + i)}{i}" for i in range(6)]


def baseline(reply: Callable[[str], tuple[int, bytes, str | None]], count: int = 6) -> BaselineProfile:
    samples = []
    for token in TOKENS[:count]:
        status, body, location = reply(token)
        samples.append(build_fingerprint(
            status_code=status, url=f"http://h/{token}", body=body, redirect_location=location, fuzz_value=token))
    return build_baseline(samples, requested=6)


def classify(base: BaselineProfile | None, word: str, status: int, body: bytes | None = None,
             location: str | None = None, **sizes: int) -> ClassificationResult:
    return ResponseClassifier(baseline=base).classify(build_fingerprint(
        status_code=status, url=f"http://h/{word}", body=body, redirect_location=location, fuzz_value=word, **sizes))


def as_ffuf_counts(body: bytes) -> dict[str, int]:
    """What real ffuf 2.1 reports for a body (checked in test_ffuf_matrix.py)."""

    return {"length": len(body), "words": body.count(b" ") + 1, "lines": body.count(b"\n") + 1}


class TestMeasurement:
    @pytest.mark.parametrize("body", [b"", b"one", b"a b  c\n\td\n", b"\n\n", page("T", "x y", 3)])
    def test_counts_match_ffuf(self, body: bytes) -> None:
        fp = build_fingerprint(status_code=200, url="http://h/", body=body)
        assert {"length": fp.length, "words": fp.words, "lines": fp.lines} == as_ffuf_counts(body)

    def test_title_search_is_linear_on_hostile_input(self) -> None:
        import time

        start = time.process_time()
        for body in (b"<title>" * 140_000, b"<" * 1_000_000, b"<a" * 500_000):
            build_fingerprint(status_code=200, url="http://h/", body=body)
        assert time.process_time() - start < 3


class TestStatusComparison:
    def test_nginx_301_directory_is_kept(self) -> None:
        """404 and 301 pages have almost the same size; the audit's regression trap."""

        base = baseline(lambda _t: (404, nginx("404 Not Found"), None))
        moved = nginx("301 Moved Permanently")
        for sizes in ({}, as_ffuf_counts(moved)):
            result = classify(base, "images", 301, None if sizes else moved, "/images/", **sizes)
            assert result.classification == C.PROBABLE_DISCOVERY and result.confidence >= 0.8

    def test_status_never_seen_for_nonexistent_paths_is_strong_evidence(self) -> None:
        base = baseline(lambda _t: (404, b"x" * 300, None))
        assert classify(base, "a", 200, length=300, words=1, lines=1).classification == C.VALID_DISCOVERY


class TestRedirects:
    @pytest.mark.parametrize("pattern", [
        "/login", "/login?next=/{}", "https://h/{}", "/{}/", "/sso?u=http%3A%2F%2Fh%2F{}"])
    def test_same_target_as_nonexistent_paths_is_a_wildcard(self, pattern: str) -> None:
        base = baseline(lambda t: (302, b"", pattern.format(t)))
        result = classify(base, "admin", 302, location=pattern.format("admin"), length=0, words=1, lines=1)
        assert result.classification == C.PROBABLE_WILDCARD

    def test_different_target_is_kept_even_with_an_identical_body(self) -> None:
        base = baseline(lambda _t: (302, nginx("302 Found"), "/login"))
        result = classify(base, "dash", 302, nginx("302 Found"), "/dashboard")
        assert result.classification == C.PROBABLE_DISCOVERY

    def test_random_query_values_are_not_a_difference(self) -> None:
        base = baseline(lambda t: (302, b"", f"/login?sid={hash(t)}"))
        assert classify(base, "x", 302, location="/login?sid=99").classification == C.PROBABLE_WILDCARD

    def test_fixed_query_values_are_a_difference(self) -> None:
        base = baseline(lambda _t: (302, b"", "/index.php?page=error"))
        assert classify(base, "x", 302, location="/index.php?page=stats").classification == C.PROBABLE_DISCOVERY

    def test_unknown_target_is_inconclusive(self) -> None:
        base = baseline(lambda _t: (302, b"", "/login"))
        assert classify(base, "x", 302, length=0, words=1, lines=1).classification == C.INCONCLUSIVE


class TestRestricted:
    @pytest.mark.parametrize("status", [401, 403])
    def test_static_wildcard_is_identified_from_sizes_alone(self, status: int) -> None:
        body = nginx(str(status))
        base = baseline(lambda _t: (status, body, None))
        assert classify(base, "x", status, **as_ffuf_counts(body)).classification == C.PROBABLE_WILDCARD

    @pytest.mark.parametrize("status", [401, 403])
    def test_restricted_endpoint_on_a_normal_site_is_kept(self, status: int) -> None:
        base = baseline(lambda _t: (404, nginx("404 Not Found"), None))
        result = classify(base, "admin", status, nginx("403 Forbidden"))
        assert result.classification == C.AUTH_RESTRICTED and result.confidence == 0.90

    def test_different_restricted_page_on_a_wildcard_site_is_kept(self) -> None:
        base = baseline(lambda _t: (403, nginx("403 Forbidden"), None))
        result = classify(base, "vault", 403, page("Staff only", "ask for access", 9))
        assert result.classification == C.AUTH_RESTRICTED and result.confidence < 0.90

    def test_varying_wildcard_without_a_body_is_only_inconclusive(self) -> None:
        base = baseline(lambda t: (403, b"ref " + b"ab " * (len(t) * 3), None))
        assert classify(base, "x", 403, length=130, words=44, lines=1).classification == C.INCONCLUSIVE


class TestTitleIsNeverEnough:
    def test_shared_title_with_other_content(self) -> None:
        base = baseline(lambda t: (200, page("Acme", f"nothing at {t} today", 5), None))
        for body in (page("Acme", "real admin console", 90), b"<title>Acme</title>\n" + b"<li>doc</li>\n" * 50):
            assert classify(base, "admin", 200, body).is_endpoint_worthy

    def test_same_title_and_layout_with_small_text_difference(self) -> None:
        layout = "<title>Acme</title><ul>" + "<li>menu item</li>" * 40 + "</ul><h1>{}</h1>"
        base = baseline(lambda _t: (200, layout.format("Nothing at this address").encode(), None))
        assert classify(base, "users", 200, layout.format("Users").encode()).is_endpoint_worthy

    def test_error_titled_site_does_not_hide_long_articles(self) -> None:
        base = baseline(lambda _t: (200, page("404 Media", "page not found", 1), None))
        article = page("404 Media", " ".join(f"word{i}" for i in range(300)), 1)
        assert classify(base, "story", 200, article).is_endpoint_worthy

    def test_same_title_and_nothing_else_to_compare_is_inconclusive(self) -> None:
        base = baseline(lambda t: (
            200, b"<title>Acme</title>" + " ".join(t[-1] * n for n in range(2, 30)).encode(), None))
        result = classify(base, "x", 200, b"<title>Acme</title>some plain words")
        assert result.classification == C.INCONCLUSIVE


class TestBaselineReliability:
    @pytest.mark.parametrize("base", [None, build_baseline([], requested=6)])
    def test_missing_baseline_gives_no_confident_label(self, base: BaselineProfile | None) -> None:
        for status in (200, 301, 401, 403, 500):
            result = classify(base, "x", status, length=10, words=1, lines=1)
            assert result.classification in (C.INCONCLUSIVE, C.AUTH_RESTRICTED)
            assert result.confidence < 0.60 and "baseline" in " ".join(result.reasons)

    def test_few_samples_cannot_confirm_or_reject(self) -> None:
        base = baseline(lambda _t: (404, b"gone", None), count=2)
        result = classify(base, "x", 200, b"<title>Admin</title>")
        assert result.classification == C.PROBABLE_DISCOVERY and result.confidence < 0.60
        assert "2 of 6" in " ".join(result.reasons)

    @pytest.mark.parametrize("status", [429, 500, 503])
    def test_failing_server_is_not_a_reference(self, status: int) -> None:
        base = baseline(lambda _t: (status, b"try later", None))
        assert classify(base, "x", 200, b"<title>Admin</title>").classification != C.VALID_DISCOVERY


class TestSizesWithoutBodies:
    """Ordinary ffuf JSON: only length, words and lines are known."""

    @pytest.mark.parametrize("change", [{"length": 700}, {"words": 90}, {"lines": 60}])
    def test_each_measure_can_show_a_difference(self, change: dict[str, int]) -> None:
        body = page("Not found", "sorry nothing here", 15)
        base = baseline(lambda _t: (200, body, None))
        same = as_ffuf_counts(body)
        assert classify(base, "x", 200, **same).classification == C.PROBABLE_WILDCARD
        assert classify(base, "x", 200, **{**same, **change}).classification == C.VALID_DISCOVERY

    def test_small_equal_size_is_not_enough(self) -> None:
        base = baseline(lambda _t: (200, b"nope", None))
        assert classify(base, "x", 200, length=4, words=1, lines=1).classification == C.INCONCLUSIVE

    def test_noisy_soft_404_is_never_valid(self) -> None:
        base = baseline(lambda t: (200, b"ab cd\n" * (len(t) - 14) ** 2, None))
        for length in (10, 200, 900, 5000):
            result = classify(base, "x", 200, length=length, words=length // 4, lines=length // 9)
            assert result.classification == C.INCONCLUSIVE


def test_baseline_survives_serialisation() -> None:
    base = baseline(lambda t: (302, b"moved", f"/login?next={t}"))
    copy = BaselineProfile.from_dict(json.loads(json.dumps(base.to_dict())))
    assert copy.requested == 6 and copy.sample_count == 6
    assert classify(copy, "x", 302, location="/login?next=x").classification == C.PROBABLE_WILDCARD


@pytest.mark.parametrize("junk", [{}, {"samples": 3}, {"samples": [None, {"status": "x"}]}, {"sample_count": "many"}])
def test_malformed_serialised_baseline_is_empty_not_fatal(junk: dict[str, Any]) -> None:
    assert BaselineProfile.from_dict(junk).sample_count == 0


class TestCollection:
    def collect(self, tmp_path: Path, port: int) -> BaselineProfile:
        pipe = ReconPipeline(target=parse_target("127.0.0.1"), workspace=tmp_path)
        return pipe._build_ffuf_baseline(f"http://127.0.0.1:{port}")

    def test_large_pages_are_measured_in_full(self, lab: Callable[..., LabServer], tmp_path: Path) -> None:
        body = page("Big", "filler text here", 3000)
        server = lab()
        server.default = (200, body, None)
        base = self.collect(tmp_path, server.port)
        assert base.median_length == len(body) > 4096 and len(base.body_hashes) == 1

    def test_probes_vary_in_length_and_look_like_ffuf(self, lab: Callable[..., LabServer], tmp_path: Path) -> None:
        from reconx.runners.ffuf_runner import USER_AGENT, FfufRunner

        server = lab()
        self.collect(tmp_path, server.port)
        assert len({len(path) for _, path in server.hits}) >= 4  # exposes pages that reflect the path
        for cmd in (FfufRunner(tmp_path).build_command("t"), FfufRunner(tmp_path).build_vhost_command("t", "d.htb")):
            assert f"User-Agent: {USER_AGENT}" in cmd

    def test_unreachable_target_is_recorded(self, tmp_path: Path) -> None:
        base = self.collect(tmp_path, 1)
        assert (base.sample_count, base.requested) == (0, 6)


class TestNearMisses:
    """Pages that share almost everything with the error page, but are not it."""

    def test_same_words_repeated_into_a_much_longer_page(self) -> None:
        base = baseline(lambda _t: (200, page("Acme", "one menu item here", 3), None))
        assert classify(base, "list", 200, page("Acme", "one menu item here", 300)).is_endpoint_worthy

    @pytest.mark.parametrize("status", [401, 403])
    def test_denial_that_names_a_reason(self, status: int) -> None:
        base = baseline(lambda _t: (status, page("Forbidden", "access denied by server policy", 2), None))
        same = classify(base, "x", status, page("Forbidden", "access denied by server policy", 2))
        reason = "access denied by server policy requires manager role"
        other = classify(base, "hr", status, page("Forbidden", reason, 2))
        assert same.classification == C.PROBABLE_WILDCARD and other.is_endpoint_worthy
