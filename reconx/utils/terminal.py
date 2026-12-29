"""Make tool output safe to show in the user's terminal."""

from __future__ import annotations

import re
from typing import Any

try:
    from rich.markup import escape
except ImportError:
    def escape(markup: str) -> str:  # type: ignore[misc]
        return markup

__all__ = ["clean", "escape", "show"]

_ESCAPES = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"  # CSI: colours, cursor movement
    r"|(?:\x1b[\]PX^_]|[\x9d\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"  # OSC and other strings
    r"|\x1b[ -/]*[0-~]?"
)
# Control characters except tab, and characters that reorder displayed text.
_CONTROLS = re.compile("[\x00-\x08\x0a-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text: str) -> str:
    """Remove escape sequences and control characters from one line."""

    return _CONTROLS.sub("", _ESCAPES.sub("", text))


def show(console: Any, markup: str, plain: str) -> None:
    """Print Rich markup, or ``plain`` if untrusted text made it invalid."""

    try:
        console.print(markup)
    except OSError:  # the terminal itself is gone
        raise
    except Exception:
        console.print(plain, markup=False)
