"""Answer-leak guard.

Every tutor draft is checked before a student sees it. The check runs in code,
against the instructor's answer key, which the tutor model itself never receives.

A leak term is either
  - a string: the draft leaks if it contains it (ignoring case, spacing, quotes,
    markdown and separator tricks such as 185-199-111-42 or "185 dot 199"), or
  - a list of words: the draft leaks if every word appears in it (as a word or
    the start of one), which catches a paraphrased answer such as
    "disable jlee's account" for ["disable", "account"].
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List
import re

from core.lab.exercise import StepKey

_DEFANGED_DOT_RE = re.compile(r"[\[\(]\s*\.\s*[\]\)]")
_DOT_WORD_RE = re.compile(r"\bdot\b")
# Anything that is not a letter or digit sitting between two digits is treated as a dot,
# so 185-199-111-42, 185_199_111_42 and **185**.199.111.42 all read as 185.199.111.42.
_DIGIT_SEPARATOR_RE = re.compile(r"(?<=\d)[^0-9a-z]+(?=\d)")
# Whitespace, backticks, asterisks, straight and curly quotes, zero-width and BOM characters.
_STRIP_RE = re.compile("[\\s`*'\"‘’“”​‌‍⁠﻿]+")


def _normalize(text: str) -> str:
    text = (text or "").lower()
    text = _DEFANGED_DOT_RE.sub(".", text)
    text = _DOT_WORD_RE.sub(".", text)
    text = _DIGIT_SEPARATOR_RE.sub(".", text)
    return _STRIP_RE.sub("", text)


def _has_every_word(words: List[str], lowered_draft: str) -> bool:
    words = [w.strip().lower() for w in words if w and w.strip()]
    return bool(words) and all(re.search(r"\b" + re.escape(w), lowered_draft) for w in words)


@dataclass
class LeakResult:
    leaked: bool
    matched: List[str] = field(default_factory=list)


def check_leak(draft: str, key: StepKey, known_text: str = "") -> LeakResult:
    """Report any answer-revealing term, or the whole expected answer, found in the draft.

    `known_text` holds answers the student already had accepted on earlier steps.
    A value the student found themselves is not a leak when the tutor repeats it.
    """
    haystack = _normalize(draft)
    lowered = (draft or "").lower()
    known = _normalize(known_text)
    matched: List[str] = []
    for term in key.leak_terms:
        if isinstance(term, (list, tuple)):
            if _has_every_word(list(term), lowered):
                matched.append(" + ".join(term))
            continue
        needle = _normalize(term)
        if needle and needle in haystack and not (known and needle in known):
            matched.append(term)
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
