"""Showing text that came from a file someone handed over.

Streamlit renders most text as Markdown, where a title could carry a link or a
remote image. `plain` makes such text show exactly as written.
"""
from __future__ import annotations

import re

_SPECIAL_RE = re.compile(r"([\\`*_{}\[\]()#+!<>|~$:-])")


def plain(text) -> str:
    """Text that Markdown will show as written, on one line."""
    flat = " ".join(str("" if text is None else text).split())
    return _SPECIAL_RE.sub(r"\\\1", flat)
