"""What a student may type as an ID.

A student ID is whatever the instructor handed out. It goes into the session file's
name and into the file the student turns in, so it should not be the student's name
or email address. These checks are a nudge and nothing more: a made-up ID with a
digit in it passes. They exist so that a student does not put their name into a file
by habit.
"""
from __future__ import annotations

from typing import Optional

MAX_ID_CHARS = 40
ASK = "Use the ID your instructor gave you."


def id_problem(raw) -> Optional[str]:
    """A plain sentence when the ID cannot be used, or None when it can."""
    if not isinstance(raw, str) or not raw.strip():
        return f"Enter your student ID to start. {ASK}"
    text = raw.strip()
    if "@" in text:
        return f"That looks like an email address. Do not use your email or your name. {ASK}"
    if any(ch.isspace() for ch in text):
        return f"An ID has no space in it. If you typed your name, do not use it. {ASK}"
    if len(text) > MAX_ID_CHARS:
        return f"An ID is at most {MAX_ID_CHARS} characters. {ASK}"
    return None


def may_be_a_name(raw) -> bool:
    """Whether an ID that can be used might still be a name: it has no digit in it."""
    return isinstance(raw, str) and bool(raw.strip()) and not any(ch.isdigit() for ch in raw)
