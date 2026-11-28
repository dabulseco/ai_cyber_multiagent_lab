"""The review file: everything the judge model produced for one turn-in file.

It is saved beside the turn-in file and never inside it, so the student's session
keeps the hash it was exported with. `official_score` is left empty here on
purpose: only an instructor fills it in.
"""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional
import json
import re

from core.evaluation.audit import audit_tutor_turns
from core.evaluation.classify import classify_session, counts
from core.evaluation.judge import judge_session
from core.evaluation.llm import JudgeChat
from core.lab.exercise import Exercise
from core.lab.session_log import BundleContents, safe_student_id
from core.model_choice import same_model

REVIEW_VERSION = 1
MSG_UNVERIFIED = "this turn-in file does not verify"


def _start(bundle: BundleContents) -> dict:
    return next((e for e in bundle.events if isinstance(e, dict) and e.get("type") == "session_start"), {})


def review_failed(review: dict) -> bool:
    """True when the judge was asked at least once and never gave a usable answer.

    Such a review holds nothing worth keeping, and must not replace an earlier good one.
    """
    statuses = [c["status"] for c in review["criteria"] if c["status"] != "no_evidence"]
    statuses += [t["status"] for t in review["turns"]] + [a["status"] for a in review["tutor_audit"]]
    return bool(statuses) and all(status != "ok" for status in statuses)


def exercise_for(bundle: BundleContents, exercises: List[Exercise]) -> Optional[Exercise]:
    """The installed exercise this session was worked on, or None."""
    wanted = _start(bundle).get("exercise_id")
    return next((ex for ex in exercises if ex.id == wanted), None)


def build_review(
    bundle: BundleContents,
    exercise: Exercise,
    chat: JudgeChat,
    judge_model: str,
    taxonomy: dict,
    now: Callable[[], datetime] = datetime.now,
    on_progress: Optional[Callable[[str], None]] = None,
) -> dict:
    if not bundle.verified:
        raise ValueError(MSG_UNVERIFIED)
    start = _start(bundle)
    if start.get("exercise_id") != exercise.id:
        raise ValueError(f"this session is for exercise '{start.get('exercise_id')}', not '{exercise.id}'")

    criteria = []
    for judgement in judge_session(bundle.events, exercise, chat, on_progress):
        item = asdict(judgement)
        item["judge_score"] = item.pop("score")
        item["official_score"] = None  # entered by the instructor, never by the judge
        criteria.append(item)
    tags = classify_session(bundle.events, exercise, taxonomy, chat, on_progress)
    bloom_counts, dok_counts = counts(tags, taxonomy)
    audits = audit_tutor_turns(bundle.events, exercise, chat, on_progress)
    main_model = str(start.get("main_model") or "")
    return {
        "version": REVIEW_VERSION,
        "generated": now().isoformat(timespec="seconds"),
        "advisory": True,
        "session_id": start.get("session_id") or bundle.manifest.get("session_id"),
        "student_id": start.get("student_id") or bundle.manifest.get("student_id"),
        "exercise_id": exercise.id,
        "exercise_title": exercise.title,
        "mode": exercise.mode,
        "finished": any(isinstance(e, dict) and e.get("type") == "session_end" for e in bundle.events),
        "session_sha256": bundle.sha256,
        "main_model": main_model,
        "judge_model": judge_model,
        "same_model": same_model(main_model, judge_model),
        "criteria": criteria,
        "turns": [asdict(tag) for tag in tags],
        "tutor_audit": [asdict(audit) for audit in audits],
        "bloom_counts": bloom_counts,
        "dok_counts": dok_counts,
    }


def write_review(review: dict, out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    session = re.sub(r"[^0-9a-f]", "", str(review.get("session_id") or "").lower())[:8] or "session"
    path = out_dir / f"{safe_student_id(str(review.get('student_id') or ''))}_{session}_review.json"
    path.write_text(json.dumps(review, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
