"""Append-only per-session log and the turn-in bundle a student submits.

Every event is written and flushed as its own JSON line, so an interrupted
session keeps everything recorded up to the interruption.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Set
import io
import hashlib
import json
import re
import uuid
import zipfile

EVENT_TYPES = {
    "session_start",
    "prompt_posed",
    "tool_command",
    "tutor_turn",
    "submission",
    "judge_review",
    "session_end",
}

_UNSAFE_ID_RE = re.compile(r"[^A-Za-z0-9_-]")


def safe_student_id(raw: str) -> str:
    """Make a student-typed ID safe to use in a file name."""
    cleaned = _UNSAFE_ID_RE.sub("_", (raw or "").strip())[:40]
    return cleaned or "student"


class SessionLog:
    def __init__(self, path: Path, session_id: str, clock: Callable[[], datetime]):
        self.path = path
        self.session_id = session_id
        self._clock = clock
        self._seq = 0

    @classmethod
    def create(
        cls, log_dir: Path, student_id: str, clock: Callable[[], datetime] = datetime.now
    ) -> "SessionLog":
        log_dir = Path(log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        session_id = uuid.uuid4().hex
        path = log_dir / f"{safe_student_id(student_id)}_{session_id[:8]}.jsonl"
        path.touch()
        return cls(path, session_id, clock)

    def append(self, event_type: str, **fields: Any) -> Dict[str, Any]:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unknown session event type: {event_type!r}")
        self._seq += 1
        record = {
            "seq": self._seq,
            "ts": self._clock().isoformat(timespec="seconds"),
            "session_id": self.session_id,
            "type": event_type,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            f.flush()
        return record


def find_sessions(log_dir: Path, student_id: str) -> List[Path]:
    """Session files already on this computer for a student ID, newest first."""
    log_dir = Path(log_dir)
    if not (student_id or "").strip() or not log_dir.is_dir():
        return []
    # Students retype their ID each time, so "Stu-1" and "stu-1" are the same student.
    pattern = re.compile(re.escape(safe_student_id(student_id)) + r"_[0-9a-f]{8}\.jsonl", re.IGNORECASE)
    matches = [p for p in log_dir.glob("*.jsonl") if pattern.fullmatch(p.name)]
    return sorted(matches, key=lambda p: p.stat().st_mtime, reverse=True)


def read_session(path: Path) -> List[Dict[str, Any]]:
    """Read a session file, skipping any line that is not valid JSON."""
    return _parse_events(Path(path).read_text(encoding="utf-8"))


def _parse_events(text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            events.append(record)
    return events


def completed_exercise_ids(log_dir: Path, student_id: str) -> Set[str]:
    """Exercises this student has finished on this computer (a session file with a session_end event)."""
    done: Set[str] = set()
    for path in find_sessions(log_dir, student_id):
        try:
            events = read_session(path)
        except (OSError, UnicodeDecodeError):
            continue
        if not any(e.get("type") == "session_end" for e in events):
            continue
        start = next((e for e in events if e.get("type") == "session_start"), {})
        if start.get("exercise_id"):
            done.add(str(start["exercise_id"]))
    return done


def export_bundle(session_path: Path, out_dir: Path) -> Path:
    """Write the turn-in zip: the session file plus a manifest holding its hash."""
    session_path = Path(session_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = session_path.read_bytes()
    events = read_session(session_path)
    start = next((e for e in events if e.get("type") == "session_start"), {})
    manifest = {
        "session_id": events[0].get("session_id") if events else None,
        "student_id": start.get("student_id") or session_path.stem,
        "event_count": len(events),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    bundle = out_dir / f"{session_path.stem}_turnin.zip"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("session.jsonl", raw)
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    return bundle


def verify_bundle(bundle_path: Path) -> bool:
    """True when the session file inside the bundle still matches its manifest hash."""
    try:
        with zipfile.ZipFile(bundle_path) as zf:
            raw = zf.read("session.jsonl")
            manifest = json.loads(zf.read("manifest.json"))
    except (KeyError, OSError, zipfile.BadZipFile, json.JSONDecodeError):
        return False
    return isinstance(manifest, dict) and manifest.get("sha256") == hashlib.sha256(raw).hexdigest()


@dataclass
class BundleContents:
    events: List[Dict[str, Any]]
    manifest: Dict[str, Any]
    verified: bool  # the session inside still matches the hash written at export
    sha256: str     # hash of the session as it is now


def read_bundle(bundle_path: Path) -> BundleContents:
    """Open a turn-in zip without unpacking it to disk."""
    try:
        with zipfile.ZipFile(io.BytesIO(Path(bundle_path).read_bytes())) as zf:
            raw = zf.read("session.jsonl")
            manifest = json.loads(zf.read("manifest.json"))
        text = raw.decode("utf-8")
    except (KeyError, OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("not a turn-in file") from exc
    if not isinstance(manifest, dict):
        raise ValueError("not a turn-in file")
    digest = hashlib.sha256(raw).hexdigest()
    return BundleContents(_parse_events(text), manifest, manifest.get("sha256") == digest, digest)
