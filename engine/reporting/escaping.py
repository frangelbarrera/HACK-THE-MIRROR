"""Context-safe Markdown formatting helpers for untrusted report fields."""

from __future__ import annotations

import html
import re
from urllib.parse import quote, urlsplit

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_MARKDOWN_PUNCTUATION = re.compile(r"([\\\x60*_{}\[\]()#+:/.!|~@-])")
_BACKTICK_RUN = re.compile(r"\x60+")


def _plain_text(value: object) -> str:
    """Flatten untrusted values so they cannot create Markdown block structure."""
    return " ".join(_CONTROL.sub(" ", str(value)).split())


def escape_markdown_text(value: object) -> str:
    """Render untrusted content as inline plain text, never Markdown or raw HTML."""
    text = html.escape(_plain_text(value), quote=False)
    return _MARKDOWN_PUNCTUATION.sub(r"\\\1", text)


def markdown_code(value: object) -> str:
    """Render an untrusted value in an inline code span with a safe delimiter."""
    text = _plain_text(value)
    longest_run = max(
        (len(match.group(0)) for match in _BACKTICK_RUN.finditer(text)),
        default=0,
    )
    fence = "\x60" * (longest_run + 1)
    return f"{fence} {text} {fence}"


def markdown_link(url: object, label: object = "link") -> str | None:
    """Build a link only for an absolute HTTP(S) URL with inert Markdown syntax."""
    raw = str(url)
    if (
        not raw
        or raw != raw.strip()
        or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in raw)
    ):
        return None
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port  # Force validation of any supplied port.
    except ValueError:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or not hostname
        or (port is not None and not 1 <= port <= 65535)
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    # Parentheses and angle brackets are intentionally excluded from safe:
    # they are percent-encoded so they cannot escape the Markdown destination
    # or create raw HTML in the generated document.
    safe_url = quote(raw, safe=":/?#@!$&'*,;=+%._~-")
    return f"[{escape_markdown_text(label)}]({safe_url})"
