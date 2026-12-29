"""Deterministic tests for the FFUF HTTP response classifier.

These tests exercise ``reconx.core.ffuf_classification`` directly with
synthetic responses. No network, no public site, no ffuf binary required.
"""

from __future__ import annotations

from reconx.core.ffuf_classification import (
    Classification,
    ClassificationResult,
    FFUFClassification,
    ResponseClassifier,
    build_baseline,
    build_fingerprint,
)


def _fp(*, status=200, url="http://x/t", body=None, title_hint=None, **kw):
    return build_fingerprint(status_code=status, url=url, body=body, **kw)


class TestBuildFingerprint:
    def test_derives_length_words_lines_from_body(self):
        body = b"<html><title>Hi</title><body>a b c</body></html>\n"
        fp = build_fingerprint(status_code=200, url="http://x/t", body=body)
        assert fp.length == len(body)
        # ffuf splits on single spaces and on "\n", so a trailing newline does
        # add a line; test_ffuf_matrix.py checks this against the real tool.
        assert fp.words == body.count(b" ") + 1 == 3
        assert fp.lines == body.count(b"\n") + 1 == 2
        assert fp.title == "Hi"
        assert fp.body_sha256 is not None

    def test_no_body_uses_explicit_length(self):
        fp = build_fingerprint(status_code=404, url="http://x/t", length=0, words=0, lines=0)
        assert fp.length == 0
        assert fp.body_sha256 is None


class TestBaselineProfile:
    def test_build_baseline_aggregates(self):
        fps = [
            build_fingerprint(status_code=200, url=f"http://x/n{i}", body=b"err page one")
            for i in range(4)
        ]
        base = build_baseline(fps)
        assert base.sample_count == 4
        assert base.median_length is not None
        assert base.median_length == len(b"err page one")
        assert 200 in base.statuses

    def test_length_variance_ratio_zero_for_identical(self):
        body = b"identical error page"
        fps = [build_fingerprint(status_code=200, url=f"http://x/n{i}", body=body) for i in range(5)]
        base = build_baseline(fps)
        assert base.length_variance_ratio == 0.0

    def test_empty_baseline(self):
        base = build_baseline([])
        assert base.sample_count == 0
        assert base.median_length is None


class TestClassifierHard404:
    def test_404_is_hard_404(self):
        clf = ResponseClassifier()
        r = clf.classify(build_fingerprint(status_code=404, url="http://x/missing"))
        assert r.classification == Classification.HARD_404
        assert r.is_false_positive
        assert not r.is_endpoint_worthy

    def test_404_with_baseline_still_hard_404(self):
        base = build_baseline([build_fingerprint(status_code=200, url="http://x/n", body=b"err")])
        clf = ResponseClassifier(baseline=base)
        r = clf.classify(build_fingerprint(status_code=404, url="http://x/missing"))
        assert r.classification == Classification.HARD_404


class TestClassifierAuth:
    def test_401_auth_restricted(self):
        clf = ResponseClassifier()
        r = clf.classify(build_fingerprint(status_code=401, url="http://x/protected"))
        assert r.classification == Classification.AUTH_RESTRICTED
        assert r.is_endpoint_worthy  # preserved, not discarded

    def test_403_auth_restricted(self):
        clf = ResponseClassifier()
        r = clf.classify(build_fingerprint(status_code=403, url="http://x/forbidden"))
        assert r.classification == Classification.AUTH_RESTRICTED


class TestClassifierNoBaseline:
    def test_200_without_baseline_is_inconclusive(self):
        clf = ResponseClassifier()
        r = clf.classify(_fp(status=200, body=b"some body content here"))
        assert r.classification == Classification.INCONCLUSIVE
        assert r.is_endpoint_worthy

    def test_redirect_without_baseline_is_inconclusive(self):
        clf = ResponseClassifier()
        r = clf.classify(build_fingerprint(status_code=302, url="http://x/r"))
        assert r.classification == Classification.INCONCLUSIVE


class TestClassifierStaticSoft404:
    """Identical error body across paths -> probable_soft_404 / wildcard."""

    def _static_soft404_baseline(self):
        body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        return build_baseline(
            [build_fingerprint(status_code=200, url=f"http://x/n{i}", body=body) for i in range(6)]
        )

    def test_identical_body_is_soft_404(self):
        clf = ResponseClassifier(baseline=self._static_soft404_baseline())
        body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/n7", body=body))
        assert r.classification in (Classification.PROBABLE_SOFT_404, Classification.PROBABLE_WILDCARD)
        assert r.is_false_positive
        assert not r.is_endpoint_worthy

    def test_zero_variance_baseline_is_wildcard(self):
        clf = ResponseClassifier(baseline=self._static_soft404_baseline())
        body = b"<html><title>404 Not Found</title><body>Sorry, not found.</body></html>"
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/anything", body=body))
        assert r.classification == Classification.PROBABLE_WILDCARD
        assert r.is_false_positive


class TestClassifierDynamicSoft404:
    """Unique body per request but stable title/size -> soft 404."""

    def _dynamic_soft404_baseline(self):
        # Baseline responses share a static error title and size.
        return build_baseline(
            [
                build_fingerprint(
                    status_code=200,
                    url=f"http://x/n{i}",
                    body=b"<html><title>404 Not Found</title><body>error page</body></html>",
                )
                for i in range(6)
            ]
        )

    def test_dynamic_body_static_title_is_soft_404(self):
        clf = ResponseClassifier(baseline=self._dynamic_soft404_baseline())
        # Same title, similar size, unique body content per request
        body = b"<html><title>404 Not Found</title><body>error page (id: 99223)</body></html>"
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/dyn/abc", body=body))
        assert r.classification == Classification.PROBABLE_SOFT_404
        assert r.is_false_positive


class TestClassifierGenuineEndpoint:
    """Genuine endpoints must not be discarded merely for resembling an error page."""

    def _soft404_baseline(self):
        body = b"<html><title>404 Not Found</title><body>Sorry, page not found.</body></html>"
        return build_baseline(
            [build_fingerprint(status_code=200, url=f"http://x/n{i}", body=body) for i in range(6)]
        )

    def test_genuine_page_is_valid_discovery(self):
        clf = ResponseClassifier(baseline=self._soft404_baseline())
        body = b"<html><title>Admin Panel</title><body>Admin login panel v1.2 unique content.</body></html>"
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/admin", body=body))
        assert r.classification == Classification.VALID_DISCOVERY
        assert r.is_endpoint_worthy

    def test_ambiguous_size_overlap_is_inconclusive_not_discarded(self):
        # A response whose size overlaps the baseline but whose content/title
        # differs must be preserved as inconclusive, not suppressed.
        clf = ResponseClassifier(baseline=self._soft404_baseline())
        body = b"<html><title>Small Page</title><body>just a tiny page here</body></html>"
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/small", body=body))
        assert r.classification == Classification.INCONCLUSIVE
        assert r.is_endpoint_worthy  # preserved for investigation


class TestClassifierWildcard:
    def test_wildcard_baseline_detects_wildcard(self):
        body = b"<html><title>Default Site</title><body>Welcome to the default vhost.</body></html>"
        base = build_baseline(
            [build_fingerprint(status_code=200, url=f"http://x/a{i}", body=body) for i in range(6)]
        )
        clf = ResponseClassifier(baseline=base)
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/random-path", body=body))
        assert r.classification == Classification.PROBABLE_WILDCARD
        assert r.is_false_positive

    def test_genuine_page_past_wildcard_baseline_is_valid(self):
        body = b"<html><title>Default Site</title><body>Welcome to the default vhost.</body></html>"
        base = build_baseline(
            [build_fingerprint(status_code=200, url=f"http://x/a{i}", body=body) for i in range(6)]
        )
        clf = ResponseClassifier(baseline=base)
        # Clearly different size and title from the wildcard baseline
        different = (
            b"<html><title>Real Application</title><body>"
            b"This is the real application with substantial unique content "
            b"that is clearly larger than the default error page.</body></html>"
        )
        r = clf.classify(build_fingerprint(status_code=200, url="http://x/real", body=different))
        assert r.classification == Classification.VALID_DISCOVERY


class TestClassificationResult:
    def test_to_dict_shape(self):
        fp = build_fingerprint(status_code=200, url="http://x/t", body=b"x")
        r = ClassificationResult(Classification.VALID_DISCOVERY, 0.8, ["reason"], fp)
        d = r.to_dict()
        assert d["classification"] == Classification.VALID_DISCOVERY
        assert d["confidence"] == 0.8
        assert d["reasons"] == ["reason"]
        assert d["fingerprint"]["status_code"] == 200


class TestFFUFClassification:
    def test_fields(self):
        fp = build_fingerprint(status_code=200, url="http://x/t", body=b"ab")
        fc = FFUFClassification(
            fuzz_value="admin",
            url="http://x/admin",
            status_code=200,
            classification=Classification.VALID_DISCOVERY,
            confidence=0.8,
            reasons=["ok"],
            fingerprint=fp,
        )
        assert fc.fuzz_value == "admin"
        assert fc.is_endpoint_worthy
        assert not fc.is_false_positive
