"""Load a folder of turn-in files, with their reviews and grades, as one cohort."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import csv
import io
import json

from core.evaluation.grading import current_scores, load_grade, official_total
from core.evaluation.review import review_history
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


def _load_reviews(review_dir: Path, student_id: str, session_id: str) -> List[dict]:
    reviews = []
    for path in review_history(review_dir, student_id, session_id):
        try:
            review = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(review, dict) and isinstance(review.get("criteria"), list) and str(review.get("session_id")) == session_id:
            review["_file"] = path.name
            reviews.append(review)
    return reviews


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
                problems.append(f"{path.name}: exercise '{start.get('exercise_id')}' is not installed on this computer.")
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
                row.reviews = _load_reviews(review_dir, student_id, session_id)
                row.grade = load_grade(grade_dir, student_id, session_id) if exercise.mode != "practice" else None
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
    """Text for a spreadsheet cell. A leading =, +, - or @ would be run as a formula, so it is quoted."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def grades_csv(rows: List[SessionRow], exercises: List[Exercise]) -> str:
    """Official scores (and each judge model's latest scores) for every graded session, as CSV."""
    by_id = {ex.id: ex for ex in exercises}
    graded = [r for r in rows if r.duplicate_of is None and r.mode != "practice" and r.exercise_id in by_id]
    criteria: List[str] = []
    for row in graded:
        for criterion in by_id[row.exercise_id].rubric.get("criteria", []):
            if criterion["id"] not in criteria:
                criteria.append(criterion["id"])
    models = sorted({str(rv.get("judge_model") or "") for r in graded for rv in r.reviews if rv.get("session_sha256") == r.sha256})
    header = ["student_id", "exercise_id", "file", "finished"] + [f"official_{c}" for c in criteria] + ["official_percent"]
    header += [f"judge_{m}_{c}" for m in models for c in criteria]
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    for row in graded:
        scores = current_scores(row.grade)
        total = official_total(row.grade, by_id[row.exercise_id])
        line = [_cell(row.student_id), row.exercise_id, _cell(row.file), "yes" if row.finished else "no"]
        line += ["" if scores.get(c, {}).get("score") is None else scores[c]["score"] for c in criteria]
        line.append(total["percent"] if total else "")
        for model in models:
            judged = {}
            for review in row.reviews:  # oldest first, so the latest review by this model wins
                if str(review.get("judge_model") or "") == model and review.get("session_sha256") == row.sha256:
                    judged = {c.get("criterion_id"): c.get("judge_score") for c in review.get("criteria", []) if isinstance(c, dict)}
            line += ["" if judged.get(c) is None else judged[c] for c in criteria]
        writer.writerow(line)
    return out.getvalue()
