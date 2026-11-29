"""A step-by-step account of one session for the instructor: what was posed, what
the student answered and ran, and every exchange with the tutor."""
from __future__ import annotations

from typing import Dict, List, Optional

from core.evaluation.evidence import step_evidence
from core.lab.exercise import Exercise
from core.tutor.ladder import LEVEL_NAMES


def _tags(review: Optional[dict]) -> Dict[int, dict]:
    turns = (review or {}).get("turns")
    if not isinstance(turns, list):
        return {}
    return {t["seq"]: t for t in turns if isinstance(t, dict) and type(t.get("seq")) is int}


def build(events: List[dict], exercise: Exercise, review: Optional[dict] = None) -> List[dict]:
    evidence = step_evidence(events, exercise)
    tags = _tags(review)
    steps = {
        s.id: {
            "step_id": s.id, "phase": s.phase, "prompt": s.prompt, "objective": s.objective,
            "criterion_id": s.criterion_id, "reached": evidence[s.id].reached, "seconds": evidence[s.id].seconds,
            "expected_answer": evidence[s.id].expected_answer, "attempts": [], "commands": evidence[s.id].commands,
            "tutor": [], "state_evidence": evidence[s.id].state_evidence, "firewall_rules": evidence[s.id].firewall_rules,
            "state_tables": evidence[s.id].state_tables,
        }
        for s in exercise.steps
    }
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("step_id"), str) or event["step_id"] not in steps:
            continue
        step = steps[event["step_id"]]
        if event.get("type") == "submission":
            answer = event.get("answer")
            step["attempts"].append({
                "answer": "" if answer is None else str(answer), "accepted": bool(event.get("accepted")),
                "message": str(event.get("message") or ""),
            })
        elif event.get("type") == "tutor_turn":
            level = event.get("level") if type(event.get("level")) is int else 0
            tag = tags.get(event.get("seq") if type(event.get("seq")) is int else -1, {})
            step["tutor"].append({
                "question": str(event.get("question") or ""), "reply": str(event.get("reply") or ""),
                "level_name": LEVEL_NAMES.get(level, str(level)), "source": str(event.get("source") or ""),
                "bloom": tag.get("bloom"), "dok": tag.get("dok"),
            })
    return [steps[s.id] for s in exercise.steps]
