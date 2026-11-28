"""Load a folder of turn-in files, with their reviews and grades, as one cohort."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import csv
import io
import json

from core.evaluation.grading import current_scores, grade_matches, official_total, read_grade
from core.evaluation.review import _session_prefix
from core.lab.exercise import Exercise
from core.lab.session_log import read_bundle

HELP_SOURCES_IGNORED = ("error", "fallback")


@dataclass
class SessionRow:
    file: str
    student_id: str
    session_id: str
    exercise_id: str
    exercise_title: str
    mode: str
    finished: bool
    verified: bool
    sha256: str
    started: str
    minutes: Optional[int]
    steps_done: int
    steps_total: int
    help_requests: int
    reveals: int
    reviews: List[dict] = field(default_factory=list)   # oldest first
    grade: Optional[dict] = None
    duplicate_of: Optional[str] = None


def _minutes(first: str, last: str) -> Optional[int]:
    try:
        return max(0, round((datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds() / 60))
    except (TypeError, ValueError):
        return None


MAX_ID_SHOWN = 60


def _short(value) -> str:
    text = str(value)
    return text if len(text) <= MAX_ID_SHOWN else text[:MAX_ID_SHOWN] + "..."


def _load_reviews(review_dir: Path, student_id: str, session_id: str) -> Tuple[List[dict], List[str]]:
    """Reviews saved for this session (oldest first), and the names of review files that could not be read."""
    reviews: List[dict] = []
    unreadable: List[str] = []
    review_dir = Path(review_dir)
    prefix = f"{_session_prefix(student_id, session_id)}"
    paths = sorted(review_dir.glob(f"{prefix}*_review.json")) if review_dir.is_dir() else []
    for path in paths:
        try:
            review = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            unreadable.append(path.name)
            continue
        if not isinstance(review, dict) or not isinstance(review.get("criteria"), list):
            unreadable.append(path.name)
            continue
        if str(review.get("session_id")) != session_id or str(review.get("student_id")) != student_id:
            continue  # a look-alike name: this review is for another student or session
        # Keep only criteria that are well formed, so nothing downstream has to check again.
        review["criteria"] = [c for c in review["criteria"] if isinstance(c, dict) and isinstance(c.get("criterion_id"), str)]
        review["_file"] = path.name
        reviews.append(review)
    reviews.sort(key=lambda r: (str(r.get("generated") or ""), r["_file"]))
    return reviews, unreadable


def load_cohort(inbox_dir: Path, review_dir: Path, grade_dir: Path, exercises: List[Exercise]) -> Tuple[List[SessionRow], List[str]]:
    """Every readable session in the inbox (newest first), and a plain note for each file that was skipped."""
    inbox_dir = Path(inbox_dir)
    by_id = {ex.id: ex for ex in exercises}
    rows: List[SessionRow] = []
    problems: List[str] = []
    seen: Dict[str, str] = {}
    files = sorted(inbox_dir.glob("*.zip"), key=lambda p: p.name) if inbox_dir.is_dir() else []
    for path in files:
        try:
            bundle = read_bundle(path)
            events = [e for e in bundle.events if isinstance(e, dict)]
            start = next((e for e in events if e.get("type") == "session_start"), None)
            if start is None:
                problems.append(f"{path.name}: this file holds no session.")
                continue
            exercise = by_id.get(start.get("exercise_id"))
            if exercise is None:
                problems.append(f"{path.name}: exercise '{_short(start.get('exercise_id'))}' is not installed on this computer.")
                continue
            student_id, session_id = str(start.get("student_id") or ""), str(start.get("session_id") or "")
            accepted = {e.get("step_id") for e in events if e.get("type") == "submission" and e.get("accepted")}
            turns = [e for e in events if e.get("type") == "tutor_turn"]
            row = SessionRow(
                file=path.name, student_id=student_id, session_id=session_id, exercise_id=exercise.id,
                exercise_title=exercise.title, mode=exercise.mode,
                finished=any(e.get("type") == "session_end" for e in events),
                verified=bundle.verified, sha256=bundle.sha256, started=str(start.get("ts") or ""),
                minutes=_minutes(start.get("ts"), events[-1].get("ts")),
                steps_done=sum(1 for s in exercise.steps if s.id in accepted), steps_total=len(exercise.steps),
                help_requests=sum(1 for t in turns if t.get("source") not in HELP_SOURCES_IGNORED),
                reveals=sum(1 for t in turns if t.get("source") == "reveal"),
            )
            if not bundle.verified:
                problems.append(f"{path.name}: does not pass its integrity check. It is listed, but look at it with care.")
            if bundle.sha256 in seen:
                row.duplicate_of = seen[bundle.sha256]
            else:
                seen[bundle.sha256] = path.name
                row.reviews, bad_reviews = _load_reviews(review_dir, student_id, session_id)
                for name in bad_reviews:
                    problems.append(f"{name}: this review file could not be read and is left out.")
                if exercise.mode != "practice":
                    row.grade, status = read_grade(grade_dir, student_id, session_id)
                    if status in ("unreadable", "unavailable", "other_session"):
                        problems.append(
                            f"{path.name}: the grade file for this session could not be read, so its official scores are not shown. "
                            "Nothing has been deleted."
                        )
            rows.append(row)
        except ValueError:
            problems.append(f"{path.name}: not a turn-in file.")
        except Exception as exc:  # one bad file must not hide the rest of the class
            problems.append(f"{path.name}: could not be read ({type(exc).__name__}).")
    rows.sort(key=lambda r: (r.started, r.file), reverse=True)
    return rows, problems


def latest_review(row: SessionRow) -> Optional[dict]:
    current = [r for r in row.reviews if r.get("session_sha256") == row.sha256]
    return current[-1] if current else None


def bloom_dok_totals(rows: List[SessionRow]) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Bloom and DOK counts over the cohort, from the latest review of each session."""
    bloom: Dict[str, int] = {}
    dok: Dict[str, int] = {}
    for row in rows:
        review = latest_review(row) if row.duplicate_of is None else None
        if not review:
            continue
        for totals, key in ((bloom, "bloom_counts"), (dok, "dok_counts")):
            counts = review.get(key)
            if isinstance(counts, dict):
                for name, value in counts.items():
                    totals[str(name)] = totals.get(str(name), 0) + (value if type(value) is int else 0)
    return bloom, dok


def _cell(value) -> str:
    """Text for a spreadsheet cell. A cell that starts with =, +, -, @, a tab or a return could be run as a formula, so it is quoted."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def grades_csv(rows: List[SessionRow], exercises: List[Exercise]) -> str:
    """Official scores for every graded session, as CSV.

    Judge scores are deliberately left out: this is the instructor's own record,
    and it must not show a judge's score for work the instructor has not scored yet.
    """
    by_id = {ex.id: ex for ex in exercises}
    graded = [r for r in rows if r.duplicate_of is None and r.mode != "practice" and r.exercise_id in by_id]
    criteria: List[str] = []
    for row in graded:
        for criterion in by_id[row.exercise_id].rubric.get("criteria", []):
            if criterion["id"] not in criteria:
                criteria.append(criterion["id"])
    header = ["student_id", "exercise_id", "file", "finished"] + [f"official_{c}" for c in criteria]
    header += ["official_percent", "scores_need_recheck"]
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    for row in graded:
        # Scores entered for an earlier version of the file are not exported as this file's scores.
        scores = current_scores(row.grade, row.sha256)
        total = official_total(row.grade, by_id[row.exercise_id], row.sha256)
        line = [_cell(row.student_id), _cell(row.exercise_id), _cell(row.file), "yes" if row.finished else "no"]
        line += ["" if scores.get(c, {}).get("score") is None else scores[c]["score"] for c in criteria]
        line.append(total["percent"] if total else "")
        line.append("no" if grade_matches(row.grade, row.sha256) else "yes")
        writer.writerow(line)
    return out.getvalue()
