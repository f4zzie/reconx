"""Exact version comparison for CVE matching.

Only formats whose order is known are compared: dotted numbers with an optional
pre-release tag (``9.0.0-M1``, ``9.0.0.M1``, ``3.0.0-beta1``, ``14rc1``), an
OpenSSH patch level (``8.9p1``) or an OpenSSL letter (``1.1.1k``). Anything else
is reported as unreadable, which never matches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_STAGES = {"alpha": -4, "beta": -3, "m": -2, "milestone": -2, "rc": -1}
_ANY_LATER = 10**9

_VERSION = r"\d+(?:\.\d+)*(?:[-._]?(?:alpha|beta|milestone|rc|m)[-._]?\d+|p\d+|z?[a-z](?![a-z0-9]))?"
_EXACT = re.compile(rf"(?:{_VERSION})\Z", re.IGNORECASE)
_LEADING = re.compile(rf"(?:\d+:)?v?({_VERSION})(.*)\Z", re.IGNORECASE | re.DOTALL)
_SPAN = re.compile(rf"({_VERSION})\s+-\s+({_VERSION})\Z", re.IGNORECASE)

# "9.6.0 or later" and the like name a set of versions, not one.
_OPEN_ENDED = re.compile(
    r"\b(?:or|and) (?:later|earlier|newer|older)\b|\bbefore\b|\bthrough\b|(?:^|\s)-\s", re.IGNORECASE
)

# Builds that receive security fixes without a new upstream version number.
_DISTRIBUTIONS: tuple[tuple[str, str], ...] = (
    (r"ubuntu|canonical", "Ubuntu"),
    (r"raspbian|raspberry pi os", "Raspbian"),
    (r"kali", "Kali"),
    (r"debian|\+deb\d+|[-+~]deb\d+u\d+|\+dfsg", "Debian"),
    (r"red ?hat|rhel|\.el\d+|\bel\d+\b|-fips\b", "Red Hat family"),
    (r"centos", "CentOS"),
    (r"rocky ?linux|\brocky\b", "Rocky Linux"),
    (r"alma ?linux", "AlmaLinux"),
    (r"oracle ?linux", "Oracle Linux"),
    (r"amazon ?linux|\.amzn\d+|\bamzn", "Amazon Linux"),
    (r"fedora|\.fc\d+", "Fedora"),
    (r"suse", "SUSE"),
    (r"alpine", "Alpine"),
    (r"freebsd", "FreeBSD"),
)


def find_distribution(*texts: str | None) -> str | None:
    """Name the distribution mentioned in scanner text, if any."""

    joined = "\n".join(text for text in texts if text)
    for pattern, name in _DISTRIBUTIONS:
        if re.search(pattern, joined, re.IGNORECASE):
            return name
    return None


@dataclass(frozen=True, slots=True, order=True)
class Version:
    """A version in its upstream order. ``9.6`` equals ``9.6.0``."""

    release: tuple[int, ...]
    stage: int = 0  # negative: pre-release, 0: release, 1: patch level or letter
    number: int = 0

    @classmethod
    def parse(cls, text: str) -> Version | None:
        """Parse one exact version, or return None if its order is unknown."""

        cleaned = text.strip().lower()
        if not _EXACT.match(cleaned):
            return None
        match = re.match(r"\d+(?:\.\d+)*", cleaned)
        assert match is not None
        release = tuple(int(part) for part in match.group().split("."))
        while len(release) > 1 and release[-1] == 0:
            release = release[:-1]
        tag = cleaned[match.end():].strip("-._")
        if not tag:
            return cls(release)
        word, digits = re.match(r"([a-z]+)[-._]?(\d*)", tag).groups()  # type: ignore[union-attr]
        if digits:
            return cls(release, 1 if word == "p" else _STAGES[word], int(digits))
        return cls(release, 1, 26 * (len(word) - 1) + ord(word[-1]) - ord("a") + 1)

    @property
    def is_plain(self) -> bool:
        return self.stage == 0


@dataclass(frozen=True, slots=True)
class VersionReading:
    """What a scanner's version text says, and how exactly it says it."""

    raw: str
    low: Version | None = None
    high: Version | None = None
    text: str | None = None  # the upstream part of ``raw``
    parts: int = 0  # how many numbers were given: 2 for "1.25"
    distribution: str | None = None
    problem: str | None = None

    @property
    def is_exact(self) -> bool:
        return self.low is not None and self.low == self.high


def read_version(raw: str | None) -> VersionReading:
    """Interpret scanner text such as ``8.9p1 Ubuntu 3ubuntu0.1`` or ``15.11 - 15.14``."""

    text = (raw or "").strip()
    if not text:
        return VersionReading(raw="", problem="no version was reported")

    span = _SPAN.match(text)
    if span:
        low, high = Version.parse(span[1]), Version.parse(span[2])
        if low and high and low <= high:
            return VersionReading(raw=text, low=low, high=high, text=text, parts=_parts(span[1]))
        return VersionReading(raw=text, problem=f"'{text}' is not a usable version range")

    match = _LEADING.match(text)
    if not match:
        return VersionReading(raw=text, problem=f"'{text}' is not a recognised version format")
    upstream, rest = match[1], match[2].strip()
    if _OPEN_ENDED.search(rest):
        return VersionReading(raw=text, problem=f"'{text}' does not name one exact version")
    distribution = find_distribution(rest)
    if distribution is None and re.fullmatch(r"-r\d+", rest):
        distribution = "Alpine"
    # A bare "-19" is a package revision from an unnamed packager.
    if distribution is None and re.fullmatch(r"-\d+", rest):
        distribution = "an unnamed packager"
    comment = re.fullmatch(r"\([^()]*\)", rest) is not None
    if rest and distribution is None and not comment:
        return VersionReading(raw=text, problem=f"'{text}' does not name one exact version")
    version = Version.parse(upstream)
    return VersionReading(
        raw=text, low=version, high=version, text=upstream, parts=_parts(upstream), distribution=distribution
    )


def _parts(text: str) -> int:
    return len(re.match(r"\d+(?:\.\d+)*", text.strip())[0].split("."))  # type: ignore[index]


@dataclass(frozen=True, slots=True)
class VersionRange:
    """One contiguous affected range with explicit boundaries."""

    start: Version | None
    end: Version | None
    start_inclusive: bool
    end_inclusive: bool
    label: str
    precision: int  # numbers in the most detailed boundary

    def contains(self, version: Version) -> bool:
        if self.start is not None and (version < self.start or (version == self.start and not self.start_inclusive)):
            return False
        return self.end is None or version < self.end or (version == self.end and self.end_inclusive)

    def verdict(self, reading: VersionReading) -> bool | None:
        """True if certainly inside, False if certainly outside, None if undecidable."""

        if reading.low is None or reading.high is None:
            return None
        high = reading.high
        # "1.25" may be any 1.25.x when the boundaries name a third number.
        if reading.parts < self.precision and high.is_plain:
            release = high.release + (0,) * (reading.parts - len(high.release))
            high = Version((*release, _ANY_LATER))
        if self.contains(reading.low) and self.contains(high):
            return True
        starts_after = self.end is not None and (
            reading.low > self.end or (reading.low == self.end and not self.end_inclusive)
        )
        ends_before = self.start is not None and (
            high < self.start or (high == self.start and not self.start_inclusive)
        )
        return False if starts_after or ends_before else None
