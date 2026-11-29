"""The tutor's control loop.

One turn: read the student's progress -> pick the assistance level -> look in the
instructor's knowledge base first -> draft a reply with the model -> check the
draft for answer leaks -> reply. The agent decides nothing about grading and
never changes the student's progress; the lab session does that.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List

from core.lab.exercise import Step, StepKey
from core.tutor.guard import check_leak, llm_leak_check
from core.tutor.ladder import LEVEL_NAMES, LadderConfig, StepProgress, allowed_level
from core.tutor.policy import build_messages
from core.tutor.retrieval import DEFAULT_MAX_DISTANCE, kb_first

FALLBACK_QUESTION = (
    "Look again at the output you already have. What in it differs from normal activity, "
    "and how would you test that idea with one more command?"
)
FALLBACK_ACTION_QUESTION = (
    "Think about every way in that is still open, and about what must keep working. "
    "What is the smallest change that closes one without breaking the other?"
)
UNAVAILABLE_MESSAGE = (
    "The tutor is unavailable right now. Keep working with the tool, and try asking again in a moment."
)
MAX_LEAKS = 2


@dataclass
class TutorContext:
    step: Step
    key: StepKey
    progress: StepProgress
    ladder: LadderConfig
    history: List[dict]
    recent_commands: List[str]
    known_to_student: str = ""  # answers already accepted on earlier steps


@dataclass
class TutorReply:
    text: str
    level: int
    level_name: str
    source: str  # "instructor_kb" | "model" | "reveal" | "fallback" | "error"
    kb_sources: List[str] = field(default_factory=list)
    leak_retries: int = 0


class TutorAgent:
    def __init__(
        self,
        chat_fn: Callable[[List[dict]], str],
        search_fn: Callable[[str], List[dict]],
        max_distance: float = DEFAULT_MAX_DISTANCE,
        use_llm_leak_check: bool = False,
    ):
        self._chat = chat_fn
        self._search = search_fn
        self._max_distance = max_distance
        self._use_llm_leak_check = use_llm_leak_check

    def _leaks(self, draft: str, ctx: TutorContext) -> bool:
        if check_leak(draft, ctx.key, ctx.known_to_student).leaked:
            return True
        return self._use_llm_leak_check and llm_leak_check(draft, ctx.step.prompt, self._chat)

    def respond(self, question: str, ctx: TutorContext) -> TutorReply:
        level = allowed_level(ctx.progress, ctx.ladder)
        fallback = FALLBACK_ACTION_QUESTION if ctx.step.response_type == "action" else FALLBACK_QUESTION

        # A full reveal is written by the instructor and shown by code. The model is not involved.
        if level == 5:
            return TutorReply(ctx.key.expected_answer, 5, LEVEL_NAMES[5], "reveal")

        kb = kb_first(question, self._search, self._max_distance)
        hits = kb.hits if kb.sufficient else []
        source = "instructor_kb" if kb.sufficient else "model"
        kb_sources = list(dict.fromkeys(h.get("source", "unknown") for h in hits))

        leak_retries = 0
        while True:
            messages = build_messages(
                question, ctx.step, level, ctx.ladder.hint_style, hits, ctx.history, ctx.recent_commands
            )
            try:
                draft = (self._chat(messages) or "").strip()
            except Exception:
                return TutorReply(UNAVAILABLE_MESSAGE, level, LEVEL_NAMES[level], "error", kb_sources, leak_retries)
            if not draft:
                return TutorReply(fallback, 0, LEVEL_NAMES[0], "fallback", kb_sources, leak_retries)
            if not self._leaks(draft, ctx):
                return TutorReply(draft, level, LEVEL_NAMES[level], source, kb_sources, leak_retries)
            leak_retries += 1
            if leak_retries >= MAX_LEAKS:
                return TutorReply(fallback, 0, LEVEL_NAMES[0], "fallback", kb_sources, leak_retries)
            level = max(0, level - 1)
