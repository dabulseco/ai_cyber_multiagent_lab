"""How the evaluators talk to a model.

Every call asks for JSON that fits a schema, and the reply is checked in code.
A reply that does not pass the check is never turned into a result.
"""
from __future__ import annotations

from typing import Callable, List, Optional, Tuple, TypeVar
import json
import re

T = TypeVar("T")
JudgeChat = Callable[[List[dict], Optional[dict]], str]  # (messages, json schema) -> reply text

JUDGE_NUM_CTX = 8192  # set explicitly so a long session is not silently cut by the model server's default
RETRY_NOTE = "Your last reply could not be used. Reply with one JSON object that fits the schema, and nothing else."

_STUDENT_TAG_RE = re.compile(r"<\s*/?\s*student_text[^<>]*>?", re.IGNORECASE)
_INVISIBLE_RE = re.compile("[​-‏ - ⁠-⁤﻿]")
_FENCE_RE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")


def make_judge_chat(model: str) -> JudgeChat:
    from core.ollama_client import chat

    return lambda messages, schema: chat(model, messages, temperature=0, format_schema=schema, num_ctx=JUDGE_NUM_CTX)


def parse_json_object(text: Optional[str]) -> Optional[dict]:
    """The reply as a JSON object, or None.

    The whole reply must be one object (a code fence around it is allowed). A
    fragment found inside prose or inside a broken reply is never used: such a
    fragment could be text the model was quoting from the student.
    """
    cleaned = _FENCE_RE.sub("", (text or "").strip()).strip()
    try:
        value = json.loads(cleaned)
    except (json.JSONDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def ask_json(
    chat: JudgeChat,
    messages: List[dict],
    schema: dict,
    validate: Callable[[dict], Optional[T]],
    retries: int = 1,
) -> Tuple[Optional[T], str]:
    """Ask for a JSON reply and validate it. Status is "ok", "invalid" or "error"."""
    attempt_messages = list(messages)
    for _ in range(retries + 1):
        try:
            reply = chat(attempt_messages, schema)
        except Exception:
            return None, "error"
        parsed = parse_json_object(reply)
        try:
            value = validate(parsed) if parsed is not None else None
        except Exception:  # an oddly shaped reply is an invalid reply, never a crash
            value = None
        if value is not None:
            return value, "ok"
        attempt_messages = list(messages) + [{"role": "user", "content": RETRY_NOTE}]
    return None, "invalid"


def strict_int(value) -> Optional[int]:
    """An int from an int or a plain run of digits; None for anything else."""
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}", value.strip()):
        return int(value.strip())
    return None


def wrap_student_text(text, limit: Optional[int] = None) -> str:
    """Mark text as written by the student, so a prompt can tell the model it is data.

    Anything in the text that looks like the wrapper's own tag is removed, again
    and again until none is left, so the text cannot close the wrapper early.
    """
    cleaned = _INVISIBLE_RE.sub("", str(text if text is not None else ""))
    while True:
        stripped = _STUDENT_TAG_RE.sub("", cleaned)
        if stripped == cleaned:
            break
        cleaned = stripped
    cleaned = re.sub(r"student_text", "student text", cleaned, flags=re.IGNORECASE)
    if limit is not None and len(cleaned) > limit:
        cleaned = cleaned[:limit] + " [cut for length]"
    return f"<student_text>{cleaned}</student_text>"
