"""Scaffolding ladder: how much help the tutor may give right now.

Help is earned by effort (asking, attempting) and time on the step, and rises one
rung at a time. The thresholds are data, so an instructor preset can change them
without touching the tutor.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

LEVEL_NAMES = {
    0: "socratic_question",
    1: "point_to_evidence",
    2: "concept_hint",
    3: "worked_example",
    4: "narrowed_choices",
    5: "reveal",
}


@dataclass
class StepProgress:
    help_requests: int = 0
    failed_attempts: int = 0
    seconds_on_step: float = 0.0
    highest_level_given: int = 0


@dataclass(frozen=True)
class LadderConfig:
    name: str
    unlocks: Tuple[Tuple[int, int], ...]  # (effort, seconds) needed for levels 1..5
    hint_style: str  # "concise" | "elaborate"


PRESETS: Dict[str, LadderConfig] = {
    "college": LadderConfig("college", ((1, 60), (2, 180), (3, 300), (4, 480), (5, 600)), "concise"),
    "high_school": LadderConfig("high_school", ((1, 30), (2, 90), (3, 150), (4, 240), (5, 300)), "elaborate"),
}


def allowed_level(progress: StepProgress, config: LadderConfig) -> int:
    """Highest assistance level unlocked for this step (0 to 5)."""
    effort = progress.help_requests + progress.failed_attempts
    level = 0
    for rung, (need_effort, need_seconds) in enumerate(config.unlocks, start=1):
        if effort < need_effort or progress.seconds_on_step < need_seconds:
            break
        # The full answer is only revealed after a real attempt and every earlier rung.
        if rung == 5 and (progress.failed_attempts < 1 or progress.highest_level_given < 4):
            break
        level = rung
    return level
