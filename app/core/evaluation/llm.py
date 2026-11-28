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

_STUDENT_TAG_RE = re.compile(r"</?\s*student_text\s*>", re.IGNORECASE)


def make_judge_chat(model: str) -> JudgeChat:
    from core.ollama_client import chat

    return lambda messages, schema: chat(model, messages, temperature=0, format_schema=schema)


def parse_json_object(text: Optional[str]) -> Optional[dict]:
    """The first JSON object in the text, or None."""
    text = text or ""
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            value = None
        if isinstance(value, dict):
            return value
        start = text.find("{", start + 1)
    return None


def ask_json(
    chat: JudgeChat,
    messages: List[dict],
    schema: dict,
    validate: Callable[[dict], Optional[T]],
    retries: int = 1,
) -> Tuple[Optional[T], str]:
    """Ask for a JSON reply and validate it. Status is "ok", "invalid" or "error"."""
    for _ in range(retries + 1):
        try:
            reply = chat(messages, schema)
        except Exception:
            return None, "error"
        parsed = parse_json_object(reply)
        value = validate(parsed) if parsed is not None else None
        if value is not None:
            return value, "ok"
    return None, "invalid"


def wrap_student_text(text: str) -> str:
    """Mark text as written by the student, so a prompt can tell the model it is data."""
    return f"<student_text>{_STUDENT_TAG_RE.sub('', text or '')}</student_text>"
