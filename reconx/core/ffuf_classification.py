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
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlsplit

from reconx.core.body_features import (
    MAX_FEATURE_BYTES,
    BodyComparison,
    BodyFeatures,
    build_template,
    expand_word,
    extract_features,
    extract_title,
    mask_word,
    word_forms,
)

__all__ = [
    "BaselineProfile",
    "BaselineSample",
    "BodyEvidence",
    "Classification",
    "ClassificationResult",
    "FFUFClassification",
    "HttpFingerprint",
    "ResponseClassifier",
    "build_baseline",
    "build_fingerprint",
    "fingerprint_from_record",
    "merge_baselines",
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


# Sizes within these factors of the baseline range look alike: length, words,
# lines. Kept narrow so that a legitimate small endpoint is not doubted merely
# because its size happens to be near that of an error page.
_SIZE_MARGINS = ((0.85, 1.18), (0.75, 1.35), (0.75, 1.35))

# When the baseline shows almost zero length variance, every path returns the
# same content -> wildcard behaviour.
_WILDCARD_LENGTH_VARIANCE_RATIO = 0.10

# Equal sizes say little about very small pages such as ``{"ok":true}``.
_DISTINCTIVE_LENGTH = 128

# Fewer answered probes than this cannot confirm or reject anything by size.
MIN_RELIABLE_SAMPLES = 3

# Highest confidence without a usable baseline. Below the 0.60 at which
# findings are reported as probable.
_UNVERIFIED = 0.55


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
    # The word that was requested, so that pages repeating it can be compared.
    fuzz_value: str = ""
    features: BodyFeatures | None = None
    # Comparison made while the body was still available.
    comparison: BodyComparison | None = None
    # Why there is no body, when one was asked for.
    body_note: str | None = None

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
            "comparison": self.comparison.to_dict() if self.comparison else None,
            "body_note": self.body_note,
        }


@dataclass(frozen=True, slots=True)
class BodyEvidence:
    """What remains of a response body after it was compared and deleted."""

    status: int | None = None
    length: int | None = None
    sha256: str | None = None
    title: str | None = None
    comparison: BodyComparison | None = None
    note: str | None = None  # why there was nothing to compare

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "length": self.length,
            "sha256": self.sha256,
            "title": self.title,
            "comparison": self.comparison.to_dict() if self.comparison else None,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: Any) -> BodyEvidence:
        if not isinstance(data, dict):
            return cls(note="response body evidence is malformed")
        return cls(**{
            name: data.get(name) for name in ("status", "length", "sha256", "title", "note")
        }, comparison=BodyComparison.from_dict(data.get("comparison")))


def ffuf_counts(body: bytes) -> tuple[int, int]:
    """Words and lines the way ffuf counts them.

    ffuf splits on single spaces and on newlines, so repeated spaces add empty
    words and a trailing newline adds an empty line.
    """

    return body.count(b" ") + 1, body.count(b"\n") + 1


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
    fuzz_value: str = "",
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
            words = ffuf_counts(body)[0]
        if lines is None:
            lines = ffuf_counts(body)[1]
    elif length is None:
        length = 0

    title: str | None = None
    body_sha256: str | None = None
    features: BodyFeatures | None = None
    if body is not None and len(body) <= MAX_FEATURE_BYTES:
        features = extract_features(body)
        title, body_sha256 = features.title, features.sha256
    elif body is not None:
        title, body_sha256 = extract_title(body), hashlib.sha256(body).hexdigest()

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
        fuzz_value=fuzz_value,
        features=features,
    )


def fingerprint_from_record(
    record: dict[str, Any], url: str, bodies: Mapping[str, BodyEvidence] | None = None
) -> HttpFingerprint:
    """Fingerprint one ffuf result (JSON or CSV), for display and for import.

    Ordinary ffuf output has no body. An enriched record may carry one in
    ``body``; ffuf's own size columns still win over sizes derived from it.

    ``bodies`` is the evidence of the run by ``resultfile``, the field in which
    ffuf names the saved response of exactly this result. None means that no
    bodies were captured.
    """

    def first(*keys: str) -> Any:
        return next((record[key] for key in keys if record.get(key) not in (None, "")), None)

    def number(*keys: str) -> int | None:
        try:
            return int(first(*keys))
        except (TypeError, ValueError):
            return None

    raw_body = record.get("body")
    body = raw_body.encode("utf-8", "replace") if isinstance(raw_body, str) and raw_body else None
    if isinstance(raw_body, bytes):
        body = raw_body
    ffuf_input = record.get("input")
    # The other names are the columns of ffuf's CSV output.
    word = ffuf_input.get("FUZZ") if isinstance(ffuf_input, dict) else first("FUZZ", "input.FUZZ")
    content_type = first("content-type", "content_type")
    location = first("redirectlocation", "redirect_location")
    fingerprint = build_fingerprint(
        status_code=number("status", "status_code") or 0,
        url=url,
        body=body,
        redirect_location=str(location) if location else None,
        length=number("length", "content_length"),
        words=number("words", "content_words"),
        lines=number("lines", "content_lines"),
        headers={"Content-Type": str(content_type)} if content_type else {},
        fuzz_value=str(word or ""),
    )
    if bodies is None or body is not None:
        return fingerprint
    evidence = bodies.get(str(record.get("resultfile") or ""))
    if evidence is None:
        fingerprint.body_note = "response body missing"
    elif evidence.note:
        fingerprint.body_note = evidence.note
    elif (evidence.status, evidence.length) != (fingerprint.status_code, fingerprint.length):
        fingerprint.body_note = "response body ignored: it does not match the ffuf result"
    else:
        fingerprint.body_sha256, fingerprint.title = evidence.sha256, evidence.title
        fingerprint.comparison = evidence.comparison
    return fingerprint


@dataclass(frozen=True, slots=True)
class BaselineSample:
    """One response to a random, nonexistent path."""

    status: int
    length: int | None = None
    words: int | None = None
    lines: int | None = None
    body_sha256: str | None = None
    redirect: str | None = None  # target with the random word masked
    word: str = ""
    features: BodyFeatures | None = None  # in memory only, never serialised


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
    requested: int = 0  # probes sent; more than sample_count when some failed
    samples: list[BaselineSample] = field(default_factory=list)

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

    @property
    def weakness(self) -> str | None:
        """Why this baseline cannot support a confident label, if it cannot."""

        if self.sample_count == 0:
            return "no baseline: no nonexistent path could be probed"
        if self.sample_count < MIN_RELIABLE_SAMPLES:
            sent = max(self.requested, self.sample_count)
            return f"weak baseline: only {self.sample_count} of {sent} probes answered"
        if self.statuses and all(status == 429 or status >= 500 for status in self.statuses):
            return "weak baseline: the server was failing or rate limiting"
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "requested": self.requested,
            "median_length": self.median_length,
            "median_words": self.median_words,
            "median_lines": self.median_lines,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "statuses": sorted(self.statuses),
            "titles": sorted(self.titles),
            "body_hashes": sorted(self.body_hashes),
            "length_variance_ratio": self.length_variance_ratio,
            "samples": [
                {name: getattr(sample, name) for name in _SAMPLE_FIELDS} for sample in self.samples
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BaselineProfile:
        """Rebuild a serialised baseline. Unusable input gives an empty one."""

        try:
            samples = [
                BaselineSample(status=int(item["status"]), **{
                    name: item.get(name) for name in _SAMPLE_FIELDS if name not in ("status", "word")
                })
                for item in data.get("samples") or []
            ]
            return cls(
                sample_count=int(data.get("sample_count") or 0),
                requested=int(data.get("requested") or 0),
                median_length=data.get("median_length"),
                median_words=data.get("median_words"),
                median_lines=data.get("median_lines"),
                min_length=data.get("min_length"),
                max_length=data.get("max_length"),
                statuses={int(status) for status in data.get("statuses") or []},
                titles=set(data.get("titles") or []),
                body_hashes=set(data.get("body_hashes") or []),
                sample_urls=list(data.get("sample_urls") or []),
                samples=samples,
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            return cls()


_SAMPLE_FIELDS = ("status", "length", "words", "lines", "body_sha256", "redirect", "word")


def _median(values: Iterable[float | int]) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


class _StatusGroup:
    """The baseline responses that share one status code."""

    def __init__(self, baseline: BaselineProfile, status: int) -> None:
        samples = [sample for sample in baseline.samples if sample.status == status]
        self.count = len(samples)
        self.hashes = {sample.body_sha256 for sample in samples if sample.body_sha256}
        self.redirects = [sample.redirect for sample in samples if sample.redirect]
        self.template = build_template((sample.features, sample.word) for sample in samples)
        self.sizes: list[tuple[float | None, float | None, float | None]] = [
            (sample.length, sample.words, sample.lines) for sample in samples]
        if not baseline.samples:
            # A baseline given only as totals, for example by an older export.
            self.count = baseline.sample_count
            self.hashes = set(baseline.body_hashes)
            middle = (baseline.median_words, baseline.median_lines)
            self.sizes = [(baseline.min_length, *middle), (baseline.max_length, *middle)]

    @property
    def constant(self) -> bool:
        return len(set(self.sizes)) == 1 and None not in self.sizes[0]

    @property
    def noisy(self) -> bool:
        """Lengths vary so much that another length proves nothing."""

        lengths = [length for length, _, _ in self.sizes if length is not None]
        return not lengths or max(lengths) > 1.5 * max(1, min(lengths))

    def same_size(self, fingerprint: HttpFingerprint) -> bool:
        return self.constant and self.sizes[0] == (fingerprint.length, fingerprint.words, fingerprint.lines)

    def similar_size(self, fingerprint: HttpFingerprint) -> bool:
        """Whether every size is within the range seen, plus a margin."""

        measured = (fingerprint.length, fingerprint.words, fingerprint.lines)
        for index, (low, high) in enumerate(_SIZE_MARGINS):
            seen = [value for size in self.sizes if (value := size[index]) is not None]
            value = measured[index]
            if value is None or not seen:
                return False
            span = max(seen) - min(seen)
            if not min(seen) * low - span <= value <= max(seen) * high + span:
                return False
        return True

    def plausible_length(self, length: int | None) -> bool:
        """False when the length is far outside what nonexistent paths return."""

        seen = [size[0] for size in self.sizes if size[0] is not None]
        if length is None or not seen:
            return False
        span = max(seen) - min(seen)
        return min(seen) / 2 - span <= length <= max(seen) * 2 + span

    def same_redirect(self, location: str, word: str) -> str | None:
        """Why a redirect goes where nonexistent paths go, or None."""

        for pattern in self.redirects:
            if location in expand_word(pattern, word):
                return "redirects to the same target as nonexistent paths"
        # Session ids and the like: the query differs from probe to probe too.
        if len(set(self.redirects)) > 1:
            target = _redirect_shape(location)
            if any(target == _redirect_shape(e) for p in self.redirects for e in expand_word(p, word)):
                return "redirects to the same page as nonexistent paths, with a changing query"
        return None


def _redirect_shape(location: str) -> tuple[str, str, frozenset[str]]:
    try:
        parts = urlsplit(location)
        names = frozenset(name for name, _ in parse_qsl(parts.query, keep_blank_values=True))
        return parts.netloc, parts.path, names
    except ValueError:
        return "", location, frozenset()


class ResponseClassifier:
    """Classifies HTTP fingerprint observations using an optional baseline.

    A result is only compared with nonexistent paths that got the *same status*.
    It is rejected when the evidence shows it is the response any path gets:
    an identical body, the same redirect target, or a page whose title, markup
    and text all agree. Anything weaker is kept and called inconclusive.
    """

    def __init__(self, *, baseline: BaselineProfile | None = None) -> None:
        self.baseline = baseline
        self._groups: dict[int, _StatusGroup | None] = {}

    def _group(self, status: int) -> _StatusGroup | None:
        if status not in self._groups:
            known = self.baseline is not None and status in self.baseline.statuses
            self._groups[status] = _StatusGroup(self.baseline, status) if known and self.baseline else None
        return self._groups[status]

    def is_baseline_body(self, status: int, body_sha256: str) -> bool:
        """Whether a nonexistent path returned exactly this response."""

        group = self._group(status)
        return group is not None and body_sha256 in group.hashes

    def compare_body(self, status: int, features: BodyFeatures, word: str) -> BodyComparison | None:
        """Measure a body against nonexistent paths with the same status."""

        group = self._group(status)
        return group.template.compare(features, word) if group and group.template else None

    def classify(self, fingerprint: HttpFingerprint) -> ClassificationResult:
        """Classify one fingerprint against the configured baseline.

        Returns a :class:`ClassificationResult` with a label, confidence and
        human-readable reasons. No classification invents certainty: when the
        evidence is insufficient the label is ``inconclusive``.
        """

        label, confidence, reasons = self._decide(fingerprint)
        weakness = self.baseline.weakness if self.baseline else "no baseline for comparison"
        if weakness and label not in (Classification.HARD_404, Classification.INCONCLUSIVE):
            # Keep restricted endpoints restricted, but claim nothing more.
            if label == Classification.VALID_DISCOVERY:
                label = Classification.PROBABLE_DISCOVERY
            confidence = min(confidence, _UNVERIFIED)
        if weakness and label != Classification.HARD_404:
            reasons.append(weakness)
        if fingerprint.body_note and label != Classification.HARD_404:
            reasons.append(fingerprint.body_note)
        return ClassificationResult(label, confidence, reasons, fingerprint)

    def _decide(self, fp: HttpFingerprint) -> tuple[str, float, list[str]]:
        status = fp.status_code
        said = f"HTTP {status}"
        denied = status in (401, 403)

        if status == 404:
            return Classification.HARD_404, 0.98, ["HTTP 404 Not Found"]
        if self.baseline is None or self.baseline.sample_count == 0:
            if denied:
                return Classification.AUTH_RESTRICTED, _UNVERIFIED, [f"{said} requires authentication"]
            return Classification.INCONCLUSIVE, 0.45, [said]

        group = self._group(status)
        if group is None:
            seen = "/".join(map(str, sorted(self.baseline.statuses)))
            reasons = [f"{said}, while nonexistent paths return {seen}"]
            if denied:
                return Classification.AUTH_RESTRICTED, 0.90, reasons
            if fp.is_success:
                return Classification.VALID_DISCOVERY, 0.90, reasons
            if fp.is_redirect:
                return self._distinct_redirect(fp, reasons)
            return Classification.INCONCLUSIVE, 0.55, reasons

        if fp.is_redirect:
            if not fp.redirect_location or not group.redirects:
                return Classification.INCONCLUSIVE, 0.45, [f"{said} like nonexistent paths, target unknown"]
            same = group.same_redirect(fp.redirect_location, fp.fuzz_value)
            if same:
                return Classification.PROBABLE_WILDCARD, 0.85, [f"{said} {same}"]
            return self._distinct_redirect(fp, [f"{said} to another target than nonexistent paths"])

        return self._compare_content(fp, group, said)

    @staticmethod
    def _distinct_redirect(fp: HttpFingerprint, reasons: list[str]) -> tuple[str, float, list[str]]:
        path = _redirect_shape(fp.redirect_location or "")[1]
        if fp.fuzz_value and any(path.endswith(f"/{form}/") for form in word_forms(fp.fuzz_value)):
            return Classification.PROBABLE_DISCOVERY, 0.85, [*reasons, "redirects to itself as a directory"]
        return Classification.PROBABLE_DISCOVERY, 0.70, reasons

    def _compare_content(
        self, fp: HttpFingerprint, group: _StatusGroup, said: str
    ) -> tuple[str, float, list[str]]:
        denied = fp.status_code in (401, 403)
        variance = self.baseline.length_variance_ratio if self.baseline else None
        wildcard = denied or (
            fp.is_success and variance is not None and variance <= _WILDCARD_LENGTH_VARIANCE_RATIO)
        rejected = Classification.PROBABLE_WILDCARD if wildcard else Classification.PROBABLE_SOFT_404

        if fp.body_sha256 and fp.body_sha256 in group.hashes:
            return rejected, 0.92, [f"{said} with the same body as a nonexistent path"]

        comparison = fp.comparison
        if comparison is None and fp.features and group.template:
            comparison = group.template.compare(fp.features, fp.fuzz_value)
        if comparison is not None:
            why = comparison.matches(denied=fp.status_code >= 400)
            # Words are compared as a set, so the size has to agree as well.
            if why and group.plausible_length(fp.length):
                label = rejected if denied else Classification.PROBABLE_SOFT_404
                return label, 0.80, [f"{said}, {why}"]
            # Where sizes vary widely, a similar one is no reason for doubt.
            alike = comparison.same_title if group.noisy else group.similar_size(fp)
            if comparison.resembles or alike:
                return Classification.INCONCLUSIVE, 0.52, [
                    f"{said}, partly resembles nonexistent paths; not enough evidence to reject or confirm"]
            differs = [name for name, same in (
                ("title", comparison.same_title), ("markup", comparison.same_markup),
                ("text", comparison.missing <= comparison.missing_limit)) if not same]
            return self._distinct_content(fp, 0.80 if not comparison.same_title else 0.70, [
                f"{said} with different {' and '.join(differs)} than nonexistent paths"])

        # Sizes only. Equal sizes across several random paths of different
        # length are good evidence, unless the page is too small to be special.
        if group.count >= MIN_RELIABLE_SAMPLES and group.same_size(fp) and (
            fp.status_code >= 400 or (fp.length or 0) >= _DISTINCTIVE_LENGTH
        ):
            return rejected, 0.70, [f"{said} with exactly the length, words and lines of nonexistent paths"]
        if group.similar_size(fp):
            return Classification.INCONCLUSIVE, 0.50, [f"{said} with a size similar to nonexistent paths"]
        if group.noisy:
            return Classification.INCONCLUSIVE, 0.50, [
                f"{said}, but nonexistent paths vary too much in size to compare without a body"]
        return self._distinct_content(fp, 0.70, [f"{said} with a different size than nonexistent paths"])

    @staticmethod
    def _distinct_content(
        fp: HttpFingerprint, confidence: float, reasons: list[str]
    ) -> tuple[str, float, list[str]]:
        if fp.status_code in (401, 403):
            return Classification.AUTH_RESTRICTED, confidence, reasons
        if fp.is_success:
            return Classification.VALID_DISCOVERY, confidence, reasons
        return Classification.INCONCLUSIVE, 0.55, reasons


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


def build_baseline(fingerprints: Iterable[HttpFingerprint], *, requested: int = 0) -> BaselineProfile:
    """Build a :class:`BaselineProfile` from collected nonexistent-path responses.

    ``requested`` is the number of probes sent, including failed ones.
    """

    fingerprints = list(fingerprints)
    lengths = [f.length for f in fingerprints if f.length is not None]
    words = [f.words for f in fingerprints if f.words is not None]
    lines = [f.lines for f in fingerprints if f.lines is not None]

    return BaselineProfile(
        sample_count=len(fingerprints),
        requested=max(requested, len(fingerprints)),
        median_length=_median(lengths),
        median_words=_median(words),
        median_lines=_median(lines),
        min_length=min(lengths) if lengths else None,
        max_length=max(lengths) if lengths else None,
        statuses={f.status_code for f in fingerprints},
        titles={f.title for f in fingerprints if f.title},
        body_hashes={f.body_sha256 for f in fingerprints if f.body_sha256},
        sample_urls=[f.url for f in fingerprints],
        samples=[
            BaselineSample(
                status=f.status_code, length=f.length, words=f.words, lines=f.lines, body_sha256=f.body_sha256,
                redirect=mask_word(f.redirect_location, f.fuzz_value) if f.redirect_location else None,
                word=f.fuzz_value, features=f.features,
            )
            for f in fingerprints
        ],
    )


def merge_baselines(first: BaselineProfile, second: BaselineProfile) -> BaselineProfile:
    """One baseline from probes made at two times on the same origin."""

    samples = first.samples + second.samples
    lengths = [s.length for s in samples if s.length is not None]
    return BaselineProfile(
        sample_count=len(samples),
        requested=first.requested + second.requested,
        median_length=_median(lengths),
        median_words=_median(s.words for s in samples if s.words is not None),
        median_lines=_median(s.lines for s in samples if s.lines is not None),
        min_length=min(lengths, default=None),
        max_length=max(lengths, default=None),
        statuses=first.statuses | second.statuses,
        titles=first.titles | second.titles,
        body_hashes=first.body_hashes | second.body_hashes,
        sample_urls=first.sample_urls + second.sample_urls,
        samples=samples,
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
