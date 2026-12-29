"""What a response body says about a page, without keeping the body.

A nonexistent-path *template* is learned from several random paths: the text all
of them share, the text that changes, their title and their markup. A candidate
is compared with that template. All parsing here is linear in the input size,
because the input is chosen by the scanned server.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, fields
from typing import Any
from urllib.parse import quote, quote_plus

# Stands for the word under test in titles and redirect targets.
WORD = "{FUZZ}"
# Bodies above this size are compared by size and hash only.
MAX_FEATURE_BYTES = 1024 * 1024
MAX_TITLE = 300
# A template needs this many samples before its variation means anything.
MIN_TEMPLATE_SAMPLES = 3

_TAG = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)([^<>]*)>")
_ANY_TAG = re.compile(r"<[^<>]*>")
_CLASS = re.compile(r"""\bclass\s*=\s*["']?([^"'>]{1,80})""", re.I)
_TOKEN = re.compile(r"\w+")
_TITLE_OPEN = re.compile(rb"<title(?:\s[^<>]*)?>", re.I)
_NOT_FOUND = re.compile(
    r"\b(?:404|not found|no such (?:page|file|path)|(?:page|file|path|url|resource)\b.{0,40}"
    r"(?:does not exist|doesn t exist|could not be found|cannot be found|can t be found))\b"
)


def extract_title(body: bytes) -> str | None:
    """The HTML title, whitespace-normalised and bounded."""

    opening = _TITLE_OPEN.search(body)
    if opening is None:
        return None
    text = body[opening.end():opening.end() + 4 * MAX_TITLE]
    title = text.partition(b"</")[0].decode("utf-8", "replace")
    return " ".join(title.split())[:MAX_TITLE] or None


def word_forms(word: str) -> list[str]:
    """How a server may write the requested word back to us."""

    word = word.strip("/")
    forms = [word, quote(word), quote(word, safe=""), quote_plus(word), word.lower()]
    return [form for form in dict.fromkeys(forms) if form]


def mask_word(text: str, word: str) -> str:
    """Replace the requested word. Only safe for words unlikely to occur by chance."""

    for form in sorted(word_forms(word), key=len, reverse=True):
        text = text.replace(form, WORD)
    return text


def expand_word(pattern: str, word: str) -> set[str]:
    """What a masked pattern looks like for another word."""

    return {pattern.replace(WORD, form) for form in word_forms(word)} if WORD in pattern else {pattern}


def _tokens(text: str) -> frozenset[str]:
    return frozenset(_TOKEN.findall(text.lower()))


@dataclass(frozen=True, slots=True)
class BodyFeatures:
    """Derived facts about one body. Holds words, never the page itself."""

    sha256: str
    title: str | None
    markup: frozenset[str]  # tag names with their class attribute
    tokens: frozenset[str]  # words of the visible text
    says_not_found: bool


def extract_features(body: bytes) -> BodyFeatures:
    text = body.decode("utf-8", "replace")
    markup = set()
    for name, attributes in _TAG.findall(text):
        css = _CLASS.search(attributes[:500])
        markup.add(f"{name.lower()}.{css.group(1).strip().lower()}" if css else name.lower())
    visible = _ANY_TAG.sub(" ", text).lower()
    return BodyFeatures(
        sha256=hashlib.sha256(body).hexdigest(),
        title=extract_title(body),
        markup=frozenset(markup),
        tokens=_tokens(visible),
        says_not_found=_NOT_FOUND.search(" ".join(_TOKEN.findall(visible))) is not None,
    )


@dataclass(frozen=True, slots=True)
class BodyComparison:
    """A candidate body measured against the nonexistent-path template.

    Only numbers and flags, so that it can be stored as evidence after the body
    itself is gone.
    """

    samples: int
    same_title: bool
    same_markup: bool
    missing: int  # shared template words the candidate lacks
    novel: int  # candidate words never seen for nonexistent paths
    missing_limit: int  # how much nonexistent paths differ among themselves
    novel_limit: int
    shared: int  # size of the shared text
    informative: bool  # shared text dominates the page
    not_found_text: bool  # candidate and every sample say "not found"

    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_dict(cls, data: Any) -> BodyComparison | None:
        if not isinstance(data, dict):
            return None
        values: dict[str, Any] = {}
        for f in fields(cls):
            value = data.get(f.name)
            if type(value) is not (int if f.type == "int" else bool):
                return None
            values[f.name] = value
        return cls(**values)

    def matches(self, *, denied: bool) -> str | None:
        """Why this is the nonexistent-path page, or None.

        Title and markup are required but never sufficient. The text has to
        agree as well: either all of a page that is mostly fixed text, or the
        fixed part of a page that itself says the path is missing or denied.
        """

        if self.samples < MIN_TEMPLATE_SAMPLES or not self.same_title or not self.same_markup:
            return None
        if self.missing > self.missing_limit or self.shared == 0:
            return None
        if self.informative and self.shared >= 3 and self.novel <= self.novel_limit:
            return "same title, markup and text as nonexistent paths"
        # New words mean nothing on a page that is mostly random anyway. A page
        # that says "not found" may also add a little, such as a request id; on
        # a denial page, a few extra words can be the reason that sets it apart.
        if self.not_found_text and (not self.informative or self.novel <= self.novel_limit + 5):
            return "same not-found page as nonexistent paths"
        if denied and not self.informative:
            return "same denial page as nonexistent paths"
        return None

    @property
    def resembles(self) -> bool:
        """Consistent with the template, but not enough to reject the result."""

        return self.same_title and self.same_markup and self.missing <= self.missing_limit


class BodyTemplate:
    """The page(s) one status code produces for nonexistent paths."""

    def __init__(self, samples: Sequence[tuple[BodyFeatures, str]]) -> None:
        own = [_tokens(" ".join(word_forms(word))) for _, word in samples]
        texts = [features.tokens - mine for (features, _), mine in zip(samples, own, strict=True)]
        markups = [features.markup for features, _ in samples]
        self.count = len(samples)
        self._titles = {mask_word(f.title, word) if f.title else None for f, word in samples}
        self._markup_core = frozenset.intersection(*markups)
        self._markup_all = frozenset.union(*markups)
        self._shared = frozenset.intersection(*texts)
        self._known = frozenset.union(*texts)
        self._not_found = all(features.says_not_found for features, _ in samples)

        # Judge every sample by the others to learn the normal variation.
        novel = missing = 0
        if self.count > 1:
            for i, text in enumerate(texts):
                others = texts[:i] + texts[i + 1:]
                novel = max(novel, len(text - frozenset.union(*others)))
                missing = max(missing, len(frozenset.intersection(*others) - text))
        self._novel_limit = math.ceil(1.5 * novel) + 2 if novel else 0
        self._missing_limit = missing
        average = sum(map(len, texts)) / self.count
        self._informative = average > 0 and len(self._shared) / average >= 0.5

    def compare(self, features: BodyFeatures, word: str) -> BodyComparison:
        mine = _tokens(" ".join(word_forms(word)))
        titles: set[str | None] = set()
        for title in self._titles:
            titles |= {None} if title is None else expand_word(title, word)
        return BodyComparison(
            samples=self.count,
            same_title=features.title in titles,
            same_markup=self._markup_core <= features.markup <= self._markup_all,
            missing=len(self._shared - features.tokens - mine),
            novel=len(features.tokens - self._known - mine),
            missing_limit=self._missing_limit,
            novel_limit=self._novel_limit,
            shared=len(self._shared),
            informative=self._informative,
            not_found_text=self._not_found and features.says_not_found,
        )


def build_template(samples: Iterable[tuple[BodyFeatures | None, str]]) -> BodyTemplate | None:
    usable = [(features, word) for features, word in samples if features is not None]
    return BodyTemplate(usable) if usable else None
