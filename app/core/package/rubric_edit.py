"""Editing an exercise's rubric safely.

Only the rubric, and which criterion each step counts toward, are changed.
Steps, prompts and the answer key are never touched. The file that is replaced
is kept in a history folder, and the new file must load before it replaces the old.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional
import json
import os
import re
import shutil
import uuid

from core.lab.exercise import Exercise, load_exercise

HISTORY_DIR = "_history"
_ID_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")


def validate_rubric(rubric, step_criteria: Dict[str, Optional[str]], exercise: Exercise) -> List[str]:
    """Plain-language problems with a rubric. An empty list means it can be saved."""
    problems: List[str] = []
    criteria = rubric.get("criteria") if isinstance(rubric, dict) else None
    if not isinstance(criteria, list):
        return ["The rubric must hold a list of criteria."]
    if exercise.mode != "practice" and not criteria:
        problems.append("A graded exercise needs at least one criterion.")
    ids: List[str] = []
    for number, criterion in enumerate(criteria, start=1):
        if not isinstance(criterion, dict):
            problems.append(f"Criterion {number} is not filled in.")
            continue
        cid = criterion.get("id")
        name = cid if isinstance(cid, str) and cid else f"number {number}"
        if not isinstance(cid, str) or not _ID_RE.fullmatch(cid):
            problems.append(f"Criterion {name}: the id must start with a lower-case letter and use only lower-case letters, digits and _.")
        elif cid in ids:
            problems.append(f"Criterion {name}: this id is used twice.")
        ids.append(cid if isinstance(cid, str) else "")
        if not isinstance(criterion.get("description"), str) or not criterion["description"].strip():
            problems.append(f"Criterion {name}: the description is empty.")
        weight = criterion.get("weight", 1)
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or not (0 < weight < 1000):
            problems.append(f"Criterion {name}: the weight must be a number above zero.")
        levels = criterion.get("levels")
        if not isinstance(levels, list) or len(levels) < 2:
            problems.append(f"Criterion {name}: at least two score levels are needed.")
            continue
        scores = [level.get("score") if isinstance(level, dict) else None for level in levels]
        if any(type(score) is not int for score in scores) or sorted(scores) != list(range(len(scores))):
            problems.append(f"Criterion {name}: the scores must be whole numbers counting up from 0 with none repeated or skipped.")
        for level in levels:
            if not isinstance(level, dict) or not isinstance(level.get("descriptor"), str) or not level["descriptor"].strip():
                score = level.get("score") if isinstance(level, dict) else "?"
                problems.append(f"Criterion {name}: the description for score {score} is empty.")

    step_ids = [s.id for s in exercise.steps]
    if not isinstance(step_criteria, dict) or set(step_criteria) != set(step_ids):
        problems.append("Every step of the exercise must be listed once, with the criterion it counts toward or none.")
        return problems
    for step_id in step_ids:
        target = step_criteria[step_id]
        if target is not None and target not in ids:
            problems.append(f"Step {step_id}: it counts toward criterion '{target}', which is not in the rubric.")
    used = {target for target in step_criteria.values() if target is not None}
    for cid in ids:
        if cid and cid not in used:
            problems.append(f"Criterion {cid}: no step counts toward it, so there would be nothing to score.")
    return problems


def _weight(value):
    """A whole-number weight is stored as a whole number, so totals and package fingerprints do not shift."""
    return int(value) if float(value).is_integer() else value


def _history_copy(exercise_path: Path, now: Callable[[], datetime]) -> Path:
    history = exercise_path.parent / HISTORY_DIR
    history.mkdir(parents=True, exist_ok=True)
    stem = f"{exercise_path.stem}.{now().strftime('%Y%m%d-%H%M%S')}"
    target, number = history / f"{stem}.json", 1
    while target.exists():
        number += 1
        target = history / f"{stem}.{number}.json"
    shutil.copy2(exercise_path, target)
    return target


def replace_exercise_file(exercise_path: Path, data: dict, now: Callable[[], datetime] = datetime.now) -> Path:
    """Write new exercise content, but only if it loads. The old file is kept in the history folder."""
    exercise_path = Path(exercise_path)
    temp_dir = exercise_path.parent / f".check_{uuid.uuid4().hex[:8]}"
    temp_dir.mkdir()
    try:
        candidate = temp_dir / exercise_path.name
        candidate.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        load_exercise(candidate)  # raises ValueError when the result would not load
        kept = _history_copy(exercise_path, now)
        os.replace(candidate, exercise_path)
        return kept
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def save_rubric(
    exercise_path: Path,
    rubric: dict,
    step_criteria: Dict[str, Optional[str]],
    now: Callable[[], datetime] = datetime.now,
) -> Path:
    """Save an edited rubric into the exercise file. Returns the path of the kept copy of the old file."""
    exercise_path = Path(exercise_path)
    problems = validate_rubric(rubric, step_criteria, load_exercise(exercise_path))
    if problems:
        raise ValueError(" ".join(problems))
    data = json.loads(exercise_path.read_text(encoding="utf-8"))
    data["rubric"] = {"criteria": [
        {
            "id": c["id"], "description": c["description"].strip(), "weight": _weight(c.get("weight", 1)),
            "levels": [{"score": level["score"], "descriptor": level["descriptor"].strip()}
                       for level in sorted(c["levels"], key=lambda level: level["score"])],
        }
        for c in rubric["criteria"]
    ]}
    for step in data["steps"]:
        step["criterion_id"] = step_criteria[step["id"]]
    return replace_exercise_file(exercise_path, data, now)
