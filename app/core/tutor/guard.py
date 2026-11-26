"""Answer-leak guard.

Every tutor draft is checked before a student sees it. The check runs in code,
against the instructor's answer key, which the tutor model itself never receives.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List
import re

from core.lab.exercise import StepKey

_DEFANGED_DOT_RE = re.compile(r"[\[\(]\s*\.\s*[\]\)]")
# Whitespace, backticks, straight and curly quotes, zero-width and BOM characters.
_STRIP_RE = re.compile("[\\s`'\"‘’“”​‌‍⁠﻿]+")


def _normalize(text: str) -> str:
    text = _DEFANGED_DOT_RE.sub(".", (text or "").lower())
    return _STRIP_RE.sub("", text)


@dataclass
class LeakResult:
    leaked: bool
    matched: List[str] = field(default_factory=list)


def check_leak(draft: str, key: StepKey) -> LeakResult:
    """Report any answer-revealing term, or the whole expected answer, found in the draft."""
    haystack = _normalize(draft)
    matched = [term for term in key.leak_terms if _normalize(term) and _normalize(term) in haystack]
    answer = _normalize(key.expected_answer)
    if answer and answer in haystack:
        matched.append(key.expected_answer)
    return LeakResult(bool(matched), matched)


def llm_leak_check(draft: str, public_prompt: str, chat_fn: Callable[[List[dict]], str]) -> bool:
    """Optional second opinion from the main model. Sees only the draft and the step's public prompt."""
    messages = [
        {
            "role": "system",
            "content": "You check a tutor's reply. Answer with one word: YES or NO.",
        },
        {
            "role": "user",
            "content": (
                f"Question the student is working on:\n{public_prompt}\n\n"
                f"Tutor reply:\n{draft}\n\n"
                "Does this tutor reply state the answer to the question outright? Reply YES or NO."
            ),
        },
    ]
    try:
        return chat_fn(messages).strip().upper().startswith("YES")
    except Exception:
        return False
