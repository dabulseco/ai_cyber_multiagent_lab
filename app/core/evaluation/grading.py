"""The grade file: the instructor's official rubric scores for one session.

Scores are entered by a person. Nothing here reads a judge model's score, and
nothing computes an official score. Every change is added to a history, so an
earlier score is never lost. A grade file belongs to exactly one student and
session, and is never used for, or written into by, any other.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple
import hashlib
import json
import os
import uuid

from core.evaluation.review import _session_prefix
from core.lab.exercise import Exercise

GRADE_VERSION = 1
MAX_MARKER_CHARS = 80
MAX_NOTE_CHARS = 1000


def _identity(student_id, session_id) -> str:
    """A short fingerprint of the exact student and session ids, so look-alike ids never share a file."""
    raw = f"{'' if student_id is None else student_id}\x00{'' if session_id is None else session_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def grade_path(grade_dir: Path, student_id, session_id) -> Path:
    return Path(grade_dir) / f"{_session_prefix(student_id, session_id)}{_identity(student_id, session_id)}_grade.json"


def read_grade(grade_dir: Path, student_id, session_id) -> Tuple[Optional[dict], str]:
    """The grade for a session and how the read went.

    Status: "ok"; "missing"; "unavailable" (the file exists but could not be opened
    just now); "unreadable" (it was opened and is not a grade file); "other_session"
    (it is a grade file, but for a different student or session).
    """
    path = grade_path(grade_dir, student_id, session_id)
    if not path.exists():
        return None, "missing"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None, "unavailable"
    except UnicodeDecodeError:
        return None, "unreadable"
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None, "unreadable"
    if not isinstance(data, dict) or not isinstance(data.get("history"), list):
        return None, "unreadable"
    if data.get("identity") != _identity(student_id, session_id):
        return None, "other_session"
    return data, "ok"


def load_grade(grade_dir: Path, student_id, session_id) -> Optional[dict]:
    """The grade file for a session, or None when there is none that can be used."""
    return read_grade(grade_dir, student_id, session_id)[0]


def _is_score(value) -> bool:
    return value is None or type(value) is int


def current_scores(grade: Optional[dict], session_sha256: Optional[str] = None) -> Dict[str, dict]:
    """The latest entry for each criterion. Entries that are not well formed are ignored.

    With `session_sha256`, only scores entered for that exact version of the
    turn-in file are returned.
    """
    grade = grade if isinstance(grade, dict) else {}
    allowed_all = grade.get("allowed_scores") if isinstance(grade.get("allowed_scores"), dict) else {}
    history = grade.get("history") if isinstance(grade.get("history"), list) else []
    latest: Dict[str, dict] = {}
    for entry in history:
        if not isinstance(entry, dict) or not isinstance(entry.get("criterion_id"), str) or not _is_score(entry.get("score")):
            continue
        allowed = allowed_all.get(entry["criterion_id"])
        if entry["score"] is not None and isinstance(allowed, list) and entry["score"] not in allowed:
            continue
        latest[entry["criterion_id"]] = {
            "score": entry["score"], "note": str(entry.get("note") or ""), "ts": str(entry.get("ts") or ""),
            "marker": str(entry.get("marker") or ""), "session_sha256": str(entry.get("session_sha256") or ""),
        }
    if session_sha256 is not None:
        latest = {cid: e for cid, e in latest.items() if e["session_sha256"] == session_sha256}
    return latest


def _levels(exercise: Exercise) -> Dict[str, list]:
    return {c["id"]: sorted(int(level["score"]) for level in c.get("levels", [])) for c in exercise.rubric.get("criteria", [])}


def _set_aside(path: Path) -> None:
    """Keep an unreadable grade file under a name that is not already taken."""
    target, number = path.with_name(path.name + ".unreadable"), 1
    while target.exists():
        number += 1
        target = path.with_name(f"{path.name}.unreadable.{number}")
    os.replace(path, target)


def record_scores(
    grade_dir: Path,
    review_meta: dict,
    exercise: Exercise,
    entries: Dict[str, dict],
    marker: str,
    now: Callable[[], datetime] = datetime.now,
) -> Path:
    """Add the instructor's scores to the session's grade file. Only what changed is added."""
    if exercise.mode == "practice":
        raise ValueError("a practice session is not scored")
    levels = _levels(exercise)
    for criterion_id, entry in entries.items():
        if criterion_id not in levels:
            raise ValueError(f"'{criterion_id}' is not a criterion of this rubric")
        score = entry.get("score")
        if score is not None and (type(score) is not int or score not in levels[criterion_id]):
            raise ValueError(f"'{criterion_id}': {score!r} is not a score this rubric defines")

    student_id, session_id = review_meta.get("student_id"), review_meta.get("session_id")
    path = grade_path(grade_dir, student_id, session_id)
    grade, status = read_grade(grade_dir, student_id, session_id)
    if status == "unavailable":
        raise OSError("the grade file could not be opened just now; nothing was changed. Try again.")
    if status == "other_session":
        raise ValueError("the grade file with this name belongs to another session; nothing was changed")
    if status == "unreadable":
        _set_aside(path)  # keep it for a person to look at, and start again
    if grade is None:
        grade = {"version": GRADE_VERSION, "history": []}
    grade.update({
        "identity": _identity(student_id, session_id), "student_id": student_id, "session_id": session_id,
        "exercise_id": exercise.id, "allowed_scores": levels,
    })

    sha = str(review_meta.get("session_sha256") or "")
    existing = current_scores(grade)
    stamp = now().isoformat(timespec="seconds")
    marker = (marker or "").strip()[:MAX_MARKER_CHARS]
    for criterion_id, entry in entries.items():
        score, note = entry.get("score"), str(entry.get("note") or "").strip()[:MAX_NOTE_CHARS]
        before = existing.get(criterion_id)
        if before is None and score is None and not note:
            continue  # nothing entered for this criterion
        if before and (before["score"], before["note"], before["session_sha256"]) == (score, note, sha):
            continue
        grade["history"].append({
            "ts": stamp, "marker": marker, "criterion_id": criterion_id, "score": score, "note": note, "session_sha256": sha,
        })

    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        temp.write_text(json.dumps(grade, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    return path


def official_total(grade: Optional[dict], exercise: Exercise, session_sha256: Optional[str] = None) -> Optional[dict]:
    """Weighted total of the official scores, or None until every criterion has one.

    With `session_sha256`, scores entered for an earlier version of the file do not count.
    """
    scores = current_scores(grade, session_sha256)
    points = max_points = 0
    for criterion in exercise.rubric.get("criteria", []):
        entry = scores.get(criterion["id"])
        levels = [int(level["score"]) for level in criterion.get("levels", [])]
        if entry is None or entry["score"] is None or entry["score"] not in levels:
            return None
        weight = criterion.get("weight", 1)
        points += entry["score"] * weight
        max_points += max(levels) * weight
    if not max_points:
        return None
    return {"points": points, "max_points": max_points, "percent": round(100 * points / max_points)}


def grade_matches(grade: Optional[dict], session_sha256: str) -> bool:
    """False when a current score was entered against a different version of the turn-in file."""
    return all(entry["session_sha256"] == session_sha256 for entry in current_scores(grade).values())
