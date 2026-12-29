"""HTTP response fingerprinting and FFUF result classification.

This module provides a reusable, dependency-light component for classifying
directory-enumeration responses (e.g. from ffuf) into meaningful discovery
categories. Its purpose is to reduce false positives caused by:

* hard 404 responses
* static soft 404 pages (HTTP 200 with an error body)
* dynamic soft 404 pages (HTTP 200 whose body reflects the request, so every
  response is unique but structurally similar)
* wildcard responses (the same content for nearly every path)
* redirects to generic error / login pages
* authentication-restricted endpoints (401 / 403)

It intentionally does *not* discard a genuine endpoint merely because its
response resembles an error page, and it never invents certainty: when there is
insufficient information, the observation is reported as ``inconclusive``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar

__all__ = [
    "BaselineProfile",
    "Classification",
    "ClassificationResult",
    "FFUFClassification",
    "HttpFingerprint",
    "ResponseClassifier",
    "build_baseline",
    "build_fingerprint",
]


class Classification:
    """Stable classification labels for an HTTP response observation."""

    VALID_DISCOVERY = "valid_discovery"
    PROBABLE_DISCOVERY = "probable_discovery"
    HARD_404 = "hard_404"
    PROBABLE_SOFT_404 = "probable_soft_404"
    PROBABLE_WILDCARD = "probable_wildcard"
    AUTH_RESTRICTED = "auth_restricted"
    INCONCLUSIVE = "inconclusive"

    # Classifications that should NOT become a confirmed Endpoint asset.
    FALSE_POSITIVE: ClassVar[set[str]] = {
        HARD_404,
        PROBABLE_SOFT_404,
        PROBABLE_WILDCARD,
    }

    # Classifications that represent real, reachable endpoints worth keeping.
    ENDPOINT_WORTHY: ClassVar[set[str]] = {
        VALID_DISCOVERY,
        PROBABLE_DISCOVERY,
        AUTH_RESTRICTED,
        INCONCLUSIVE,
    }

    @classmethod
    def is_false_positive(cls, value: str) -> bool:
        return value in cls.FALSE_POSITIVE

    @classmethod
    def is_endpoint_worthy(cls, value: str) -> bool:
        return value in cls.ENDPOINT_WORTHY


# Length-ratio window for "this response is shaped like the baseline". Kept
# deliberately narrow so a legitimate small endpoint is not suppressed merely
# because its size happens to overlap an error page. Dynamic soft 404s (unique
# body per request, stable size) are caught here; static soft 404s and
# wildcards are caught by the stronger body-hash / title signals.
_LENGTH_RATIO_MIN = 0.85
_LENGTH_RATIO_MAX = 1.18
_WORDS_RATIO_MIN = 0.75
_WORDS_RATIO_MAX = 1.35
_LINES_RATIO_MIN = 0.75
_LINES_RATIO_MAX = 1.35

# When the baseline shows almost zero length variance, every path returns the
# same content -> wildcard behaviour.
_WILDCARD_LENGTH_VARIANCE_RATIO = 0.10


@dataclass(slots=True)
class HttpFingerprint:
    """Normalized metadata describing a single HTTP response observation."""

    status_code: int
    url: str
    final_url: str | None = None
    redirect_location: str | None = None
    length: int | None = None
    words: int | None = None
    lines: int | None = None
    title: str | None = None
    body_sha256: str | None = None
    content_type: str | None = None
    server: str | None = None

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400

    @property
    def is_client_error(self) -> bool:
        return 400 <= self.status_code < 500

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "url": self.url,
            "final_url": self.final_url,
            "redirect_location": self.redirect_location,
            "length": self.length,
            "words": self.words,
            "lines": self.lines,
            "title": self.title,
            "body_sha256": self.body_sha256,
            "content_type": self.content_type,
            "server": self.server,
        }


def _extract_title(body: bytes) -> str | None:
    """Best-effort extraction of the HTML ``<title>`` from a response body."""

    if not body:
        return None
    match = re.search(rb"<title[^>]*>\s*(.*?)\s*</title>", body, re.I | re.S)
    if not match:
        return None
    title = match.group(1).decode("utf-8", "ignore").strip()
    return title or None


def build_fingerprint(
    *,
    status_code: int,
    url: str,
    body: bytes | None = None,
    final_url: str | None = None,
    redirect_location: str | None = None,
    length: int | None = None,
    words: int | None = None,
    lines: int | None = None,
    headers: dict[str, str] | None = None,
) -> HttpFingerprint:
    """Build an :class:`HttpFingerprint` from raw response data.

    When ``body`` is provided, ``length``/``words``/``lines``/``title`` are
    derived from it unless explicitly overridden.
    """

    headers = headers or {}
    if body is not None:
        if length is None:
            length = len(body)
        if words is None:
            words = len(body.split())
        if lines is None:
            lines = body.count(b"\n") + (1 if body and not body.endswith(b"\n") else 0)
    elif length is None:
        length = 0

    title: str | None = None
    body_sha256: str | None = None
    if body is not None:
        body_sha256 = hashlib.sha256(body).hexdigest()
        title = _extract_title(body)

    return HttpFingerprint(
        status_code=status_code,
        url=url,
        final_url=final_url or url,
        redirect_location=redirect_location,
        length=length,
        words=words,
        lines=lines,
        title=title,
        body_sha256=body_sha256,
        content_type=headers.get("Content-Type") or headers.get("content-type"),
        server=headers.get("Server") or headers.get("server"),
    )


@dataclass(slots=True)
class BaselineProfile:
    """Statistical baseline built from several nonexistent paths on one origin.

    The baseline is origin- and (where relevant) virtual-host specific. It is
    intentionally built from multiple random paths so that a single anomalous
    error response cannot poison calibration.
    """

    sample_count: int = 0
    median_length: float | None = None
    median_words: float | None = None
    median_lines: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    statuses: set[int] = field(default_factory=set)
    titles: set[str] = field(default_factory=set)
    body_hashes: set[str] = field(default_factory=set)
    sample_urls: list[str] = field(default_factory=list)

    @property
    def length_variance_ratio(self) -> float | None:
        """Relative spread of response lengths (0 = identical, 1+ = varied)."""

        if self.sample_count < 2 or self.median_length in (None, 0):
            return None
        if self.min_length is None or self.max_length is None:
            return None
        span = self.max_length - self.min_length
        if span <= 0:
            return 0.0
        return span / max(abs(self.median_length), 1)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "median_length": self.median_length,
            "median_words": self.median_words,
            "median_lines": self.median_lines,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "statuses": sorted(self.statuses),
            "titles": sorted(self.titles),
            "body_hashes": sorted(self.body_hashes),
            "length_variance_ratio": self.length_variance_ratio,
        }


def _median(values: Iterable[float | int]) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _ratio_within(value: float | None, median: float | None, lo: float, hi: float) -> bool:
    if value is None or median is None or median == 0:
        return False
    ratio = value / median
    return lo <= ratio <= hi


def _length_similar(value: float | None, median: float | None) -> bool:
    return _ratio_within(value, median, _LENGTH_RATIO_MIN, _LENGTH_RATIO_MAX)


def _shape_similar(fingerprint: HttpFingerprint, baseline: BaselineProfile) -> bool:
    """True when length, words and lines all resemble the baseline (weak signal)."""

    return (
        _length_similar(fingerprint.length, baseline.median_length)
        and _ratio_within(fingerprint.words, baseline.median_words, _WORDS_RATIO_MIN, _WORDS_RATIO_MAX)
        and _ratio_within(fingerprint.lines, baseline.median_lines, _LINES_RATIO_MIN, _LINES_RATIO_MAX)
    )


def _baseline_match_strength(
    fingerprint: HttpFingerprint, baseline: BaselineProfile
) -> str | None:
    """Return ``"strong"``, ``"weak"`` or ``None`` for baseline resemblance.

    ``"strong"`` means body hash or (title + length) matches an error baseline
    — reliable evidence of static soft 404 / wildcard. ``"weak"`` means only the
    size/shape overlaps — ambiguous, so callers should preserve the observation
    as inconclusive rather than invent certainty.
    """

    # Strong: byte-identical content to a baseline response.
    if fingerprint.body_sha256 and fingerprint.body_sha256 in baseline.body_hashes:
        return "strong"
    # Strong: same error title (catches dynamic soft 404s whose body reflects
    # the request but keeps a static error title). Length may differ because
    # the body embeds request-specific content, so we do not gate on it here.
    if fingerprint.title and fingerprint.title in baseline.titles:
        return "strong"
    # Weak: only the size/shape overlaps.
    if _shape_similar(fingerprint, baseline):
        return "weak"
    return None


class ResponseClassifier:
    """Classifies HTTP fingerprint observations using an optional baseline."""

    def __init__(self, *, baseline: BaselineProfile | None = None) -> None:
        self.baseline = baseline

    def classify(self, fingerprint: HttpFingerprint) -> ClassificationResult:
        """Classify one fingerprint against the configured baseline.

        Returns a :class:`ClassificationResult` with a label, confidence and
        human-readable reasons. No classification invents certainty: when the
        evidence is insufficient the label is ``inconclusive``.
        """

        reasons: list[str] = []

        # 1. Hard 404 is never a discovery.
        if fingerprint.status_code == 404:
            reasons.append("HTTP 404 Not Found")
            return ClassificationResult(
                Classification.HARD_404, 0.98, reasons, fingerprint
            )

        # 2. Authentication-restricted responses are preserved, never discarded.
        if fingerprint.status_code in (401, 403):
            reasons.append(f"HTTP {fingerprint.status_code} requires authentication")
            return ClassificationResult(
                Classification.AUTH_RESTRICTED, 0.90, reasons, fingerprint
            )

        # 3. With no baseline we cannot perform soft-404 / wildcard analysis.
        if self.baseline is None or self.baseline.sample_count == 0:
            if fingerprint.is_success:
                reasons.append("HTTP 2xx with no baseline for soft-404 comparison")
                return ClassificationResult(
                    Classification.INCONCLUSIVE, 0.45, reasons, fingerprint
                )
            if fingerprint.is_redirect:
                reasons.append(
                    f"HTTP {fingerprint.status_code} redirect with no baseline"
                )
                return ClassificationResult(
                    Classification.INCONCLUSIVE, 0.45, reasons, fingerprint
                )
            reasons.append(
                f"HTTP {fingerprint.status_code} with no baseline for comparison"
            )
            return ClassificationResult(
                Classification.INCONCLUSIVE, 0.40, reasons, fingerprint
            )

        # 4. Baseline available: detect soft 404 / wildcard.
        strength = _baseline_match_strength(fingerprint, self.baseline)
        if strength is not None:
            reasons.append("Response resembles the nonexistent-path baseline")
            if fingerprint.is_success:
                variance = self.baseline.length_variance_ratio
                is_wildcard = (
                    variance is not None
                    and variance <= _WILDCARD_LENGTH_VARIANCE_RATIO
                    # Only wildcard when the body is actually identical to a
                    # baseline response. Same title + different body is a
                    # dynamic soft 404, not wildcard.
                    and fingerprint.body_sha256 in self.baseline.body_hashes
                )
                if strength == "strong" and is_wildcard:
                    reasons.append("Baseline shows near-identical responses (wildcard)")
                    return ClassificationResult(
                        Classification.PROBABLE_WILDCARD, 0.85, reasons, fingerprint
                    )
                if strength == "strong":
                    reasons.append("Likely static or dynamic soft 404")
                    return ClassificationResult(
                        Classification.PROBABLE_SOFT_404, 0.82, reasons, fingerprint
                    )
                # Weak (size-only) match: ambiguous, preserve as inconclusive.
                reasons.append("Size overlaps baseline but content differs (inconclusive)")
                return ClassificationResult(
                    Classification.INCONCLUSIVE, 0.52, reasons, fingerprint
                )
            # Unknown paths redirect here, and so does this one. Redirect bodies
            # are all alike, so size cannot tell /x -> /login from /admin -> /admin/.
            if strength == "weak" and fingerprint.is_redirect and any(300 <= s < 400 for s in self.baseline.statuses):
                reasons.append("Baseline also redirects and only the size matches (inconclusive)")
                return ClassificationResult(
                    Classification.INCONCLUSIVE, 0.50, reasons, fingerprint
                )
            # Non-200 matching the baseline is still error-shaped.
            reasons.append("Error-shaped response matching the baseline")
            return ClassificationResult(
                Classification.PROBABLE_SOFT_404, 0.80, reasons, fingerprint
            )

        # 5. Does not resemble the baseline -> a genuine candidate.
        if fingerprint.is_success:
            confidence = 0.80
            reasons.append("HTTP 200 and does not match the error baseline")
            return ClassificationResult(
                Classification.VALID_DISCOVERY, confidence, reasons, fingerprint
            )

        if fingerprint.is_redirect:
            reasons.append(
                f"HTTP {fingerprint.status_code} redirect not resembling baseline"
            )
            return ClassificationResult(
                Classification.PROBABLE_DISCOVERY, 0.68, reasons, fingerprint
            )

        reasons.append(
            f"HTTP {fingerprint.status_code} response not matching baseline"
        )
        return ClassificationResult(
            Classification.INCONCLUSIVE, 0.55, reasons, fingerprint
        )


@dataclass(slots=True)
class ClassificationResult:
    """Outcome of classifying one HTTP fingerprint."""

    classification: str
    confidence: float
    reasons: list[str]
    fingerprint: HttpFingerprint

    @property
    def is_false_positive(self) -> bool:
        return Classification.is_false_positive(self.classification)

    @property
    def is_endpoint_worthy(self) -> bool:
        return Classification.is_endpoint_worthy(self.classification)

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "confidence": self.confidence,
            "reasons": self.reasons,
            "fingerprint": self.fingerprint.to_dict(),
        }


def build_baseline(fingerprints: Iterable[HttpFingerprint]) -> BaselineProfile:
    """Build a :class:`BaselineProfile` from collected nonexistent-path responses."""

    fingerprints = list(fingerprints)
    lengths = [f.length for f in fingerprints if f.length is not None]
    words = [f.words for f in fingerprints if f.words is not None]
    lines = [f.lines for f in fingerprints if f.lines is not None]

    return BaselineProfile(
        sample_count=len(fingerprints),
        median_length=_median(lengths),
        median_words=_median(words),
        median_lines=_median(lines),
        min_length=min(lengths) if lengths else None,
        max_length=max(lengths) if lengths else None,
        statuses={f.status_code for f in fingerprints},
        titles={f.title for f in fingerprints if f.title},
        body_hashes={f.body_sha256 for f in fingerprints if f.body_sha256},
        sample_urls=[f.url for f in fingerprints],
    )


@dataclass(slots=True)
class FFUFClassification:
    """The classified outcome of one ffuf result record."""

    fuzz_value: str
    url: str
    status_code: int
    classification: str
    confidence: float
    reasons: list[str]
    fingerprint: HttpFingerprint

    @property
    def is_endpoint_worthy(self) -> bool:
        return Classification.is_endpoint_worthy(self.classification)

    @property
    def is_false_positive(self) -> bool:
        return Classification.is_false_positive(self.classification)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fuzz_value": self.fuzz_value,
            "url": self.url,
            "status_code": self.status_code,
            "classification": self.classification,
            "confidence": self.confidence,
            "reasons": self.reasons,
            "fingerprint": self.fingerprint.to_dict(),
        }
