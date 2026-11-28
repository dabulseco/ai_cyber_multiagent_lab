"""Class settings: the choices an instructor makes once for a class.

They live in one file, data/lab_settings.json, and travel inside a content
package. With no file, the lab behaves as it did before settings existed.
The audience setting changes only hint timing and hint wording: every student
gets the same simulators and the same checks.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json
import os
import uuid

from core.lab.exercise import Exercise
from core.tutor.ladder import PRESETS, LadderConfig

SETTINGS_FILE = "lab_settings.json"
SETTINGS_VERSION = 1
TRACKS = ("both", "cyber", "it")
AUDIENCES = ("student_chooses", "college", "high_school")
HINT_STYLES = ("concise", "elaborate")
LADDER_LEVELS = 5
MAX_TITLE_CHARS = 80


@dataclass
class LabSettings:
    title: str = ""
    track: str = "both"
    audience: str = "student_chooses"
    ladders: Dict[str, LadderConfig] = field(default_factory=lambda: dict(PRESETS))
    allow_cloud_models: bool = True
    require_practice: bool = False
    exercise_ids: Optional[List[str]] = None  # None: every installed exercise
    package_hash: Optional[str] = None


def to_dict(settings: LabSettings) -> dict:
    return {
        "version": SETTINGS_VERSION,
        "title": settings.title,
        "track": settings.track,
        "audience": settings.audience,
        "ladders": {
            name: {"unlocks": [list(pair) for pair in ladder.unlocks], "hint_style": ladder.hint_style}
            for name, ladder in settings.ladders.items()
        },
        "allow_cloud_models": settings.allow_cloud_models,
        "require_practice": settings.require_practice,
        "exercise_ids": settings.exercise_ids,
        "package_hash": settings.package_hash,
    }


def _whole(value) -> bool:
    return type(value) is int and value >= 0


def _ladder(name: str, raw) -> LadderConfig:
    if not isinstance(raw, dict):
        raise ValueError(f"ladders.{name}: must be an object")
    unlocks = raw.get("unlocks")
    if not isinstance(unlocks, list) or len(unlocks) != LADDER_LEVELS:
        raise ValueError(f"ladders.{name}: needs exactly {LADDER_LEVELS} hint levels")
    pairs = []
    for level, pair in enumerate(unlocks, start=1):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not _whole(pair[0]) or not _whole(pair[1]):
            raise ValueError(f"ladders.{name}: hint level {level} needs two whole numbers that are not negative")
        if pairs and (pair[0] < pairs[-1][0] or pair[1] < pairs[-1][1]):
            raise ValueError(f"ladders.{name}: hint level {level} must not unlock sooner than level {level - 1}")
        pairs.append((pair[0], pair[1]))
    style = raw.get("hint_style")
    if style not in HINT_STYLES:
        raise ValueError(f"ladders.{name}: hint_style must be one of {', '.join(HINT_STYLES)}")
    return LadderConfig(name, tuple(pairs), style)


def from_dict(data) -> LabSettings:
    """Build settings from stored data. Raises ValueError naming the field that is wrong."""
    if not isinstance(data, dict):
        raise ValueError("settings: must be an object")
    title = data.get("title", "")
    if not isinstance(title, str):
        raise ValueError("title: must be text")
    track = data.get("track", "both")
    if track not in TRACKS:
        raise ValueError(f"track: must be one of {', '.join(TRACKS)}")
    audience = data.get("audience", "student_chooses")
    if audience not in AUDIENCES:
        raise ValueError(f"audience: must be one of {', '.join(AUDIENCES)}")
    raw_ladders = data.get("ladders", {})
    if not isinstance(raw_ladders, dict) or any(name not in PRESETS for name in raw_ladders):
        raise ValueError(f"ladders: must hold only {', '.join(PRESETS)}")
    ladders = dict(PRESETS)
    for name, raw in raw_ladders.items():
        ladders[name] = _ladder(name, raw)
    for name in ("allow_cloud_models", "require_practice"):
        if not isinstance(data.get(name, False), bool):
            raise ValueError(f"{name}: must be true or false")
    exercise_ids = data.get("exercise_ids")
    if exercise_ids is not None and (
        not isinstance(exercise_ids, list) or not all(isinstance(x, str) and x for x in exercise_ids)
    ):
        raise ValueError("exercise_ids: must be a list of exercise ids, or empty for all")
    package_hash = data.get("package_hash")
    if package_hash is not None and not isinstance(package_hash, str):
        raise ValueError("package_hash: must be text")
    return LabSettings(
        title=title.strip()[:MAX_TITLE_CHARS], track=track, audience=audience, ladders=ladders,
        allow_cloud_models=data.get("allow_cloud_models", True), require_practice=data.get("require_practice", False),
        exercise_ids=list(exercise_ids) if exercise_ids is not None else None, package_hash=package_hash,
    )


def load_settings(data_dir: Path) -> Tuple[LabSettings, Optional[str]]:
    """The class settings, and a plain warning when the file exists but cannot be used."""
    path = Path(data_dir) / SETTINGS_FILE
    if not path.exists():
        return LabSettings(), None
    try:
        return from_dict(json.loads(path.read_text(encoding="utf-8"))), None
    except (OSError, ValueError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError) else "the file is damaged"
        # The instructor's choices cannot be read, so the cautious choice is made: nothing leaves this device.
        return LabSettings(allow_cloud_models=False), (
            f"The class settings file could not be used ({reason}). The standard settings are in use, and models that "
            "run off this device are turned off until it is fixed. Tell your instructor."
        )


def save_settings(data_dir: Path, settings: LabSettings) -> Path:
    data = to_dict(settings)
    from_dict(data)  # refuse to write anything that could not be read back
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / SETTINGS_FILE
    temp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        temp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()
    return path


def visible_exercises(exercises: List[Exercise], settings: LabSettings) -> List[Exercise]:
    """The exercises this class is offered: the chosen ones on the chosen track, plus the practice they depend on."""
    chosen = [
        ex for ex in exercises
        if (settings.exercise_ids is None or ex.id in settings.exercise_ids)
        and (settings.track == "both" or ex.track == settings.track)
    ]
    needed = {ex.prerequisite for ex in chosen if ex.prerequisite}
    ids = {ex.id for ex in chosen}
    return [ex for ex in exercises if ex.id in ids or ex.id in needed]


def ladder_for(settings: LabSettings, audience: str) -> LadderConfig:
    return settings.ladders.get(audience) or PRESETS.get(audience) or PRESETS["college"]
