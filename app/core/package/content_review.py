"""Content review: what a student can be shown, what in it an instructor should look at, and the instructor's sign-off.

An instructor who gives the lab to a younger class has to know what is in it. This
module lists every text of an exercise that can reach a student's screen (the
exercise's own wording, and everything in its world, which the consoles print),
points at words and patterns worth a look, and estimates how hard the prose is to
read. It uses no model and it makes no judgement: a flag says "look here", and only
the instructor decides. The instructor then signs the exercise off. The sign-off is
tied to a hash of the text, so it stops counting when the text changes.

Sign-offs stay on the instructor's computer. They are not put in a package.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import hashlib
import json
import os
import re
import uuid

from core.textsafe import plain

TERMS_FILE = "content_review_terms.json"
REVIEW_FILE = "content_review.json"
SHIPPED_TERMS = Path(__file__).resolve().parents[3] / "data" / TERMS_FILE
MAX_TEXTS = 20000
MAX_TEXT_CHARS = 200000
MAX_FILE_BYTES = 20_000_000
MAX_FLAGS = 500
MAX_EXCERPT = 160
MAX_REVIEWER = 40
MAX_NOTE = 300
MAX_TERMS = 2000
PROSE = ("title", "briefing", "prompt", "objective", "teaching text")
STEP_PARTS = (("objective", "objective"), ("prompt", "prompt"), ("teach", "teaching text"), ("example_command", "example command"))
KEY_PARTS = (("expected_answer", "model answer"), ("feedback", "feedback"))
RESERVED = re.compile(r"(^|\.)(example|test|invalid|localhost|local|lan|internal)$|(^|\.)example\.(com|org|net)$", re.IGNORECASE)
# The name before the @ is bounded and must start where no name character comes before it, so that a long unbroken run of
# letters (a key, a hash, base64) is not searched again from every one of its characters.
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})")
WEB = re.compile(r"(?:https?://|\bwww\.)([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})", re.IGNORECASE)
PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w.-]*\d)")
WORD = re.compile(r"[A-Za-z][A-Za-z'-]*")
SENTENCE_END = re.compile(r"[.!?]+")
VOWELS = re.compile(r"[aeiouy]+")


@dataclass
class Report:
    flags: List[dict] = field(default_factory=list)  # category, found, where, excerpt
    reading_grade: Optional[float] = None  # a school grade (Flesch-Kincaid); None when there is no prose to measure
    word_count: int = 0
    truncated: bool = False  # more flags were found than are listed
    partial: bool = False  # the exercise holds more text than the review reads
    partial_note: str = ""


# ---- what a student can be shown -------------------------------------------------------------------

LIMIT = "review limit"  # where: the entry that says the review did not read everything


def _clip(value) -> str:
    return value[:MAX_TEXT_CHARS] if isinstance(value, str) else ""


def _too_long(value) -> bool:
    return isinstance(value, str) and len(value) > MAX_TEXT_CHARS


def _read(path: Path):
    """A JSON file's contents, or None when it cannot be read."""
    try:
        path = Path(path)
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError, TypeError):
        return None


def _strings(value, most: int) -> List[Tuple[str, str]]:
    """Every string inside a JSON value with its place, without recursion, up to a limit."""
    found: List[Tuple[str, str]] = []
    stack = [("", value)]
    while stack and len(found) < most:
        place, item = stack.pop()
        if isinstance(item, str):
            if item.strip():
                found.append((place, _clip(item)))
        elif isinstance(item, dict):
            stack.extend((f"{place}.{key}" if place else str(key), child) for key, child in reversed(list(item.items())))
        elif isinstance(item, list):
            stack.extend((f"{place}[{index}]", child) for index, child in reversed(list(enumerate(item))))
    return found


def student_texts(exercise_path: Path, world_dir: Path) -> List[Tuple[str, str]]:
    """(where, text) for every text of an exercise that can reach a student's screen. Never raises.

    The rubric and the terms that decide whether an answer is accepted are the instructor's and are left out.
    A model answer is included: a practice shows it, and a graded lab can show it as the last hint.
    """
    texts: List[Tuple[str, str]] = []
    exercise = _read(exercise_path)
    if not isinstance(exercise, dict):
        texts.append(("exercise file", "The exercise file could not be read."))
        exercise = {}
    for name in ("title", "briefing"):
        if isinstance(exercise.get(name), str) and exercise[name].strip():
            texts.append((name, _clip(exercise[name])))
    steps = exercise.get("steps") if isinstance(exercise.get("steps"), list) else []
    keys = exercise.get("answer_key") if isinstance(exercise.get("answer_key"), dict) else {}
    for step in steps[:500]:
        if not isinstance(step, dict):
            continue
        sid = step.get("id") if isinstance(step.get("id"), str) else "?"
        for name, label in STEP_PARTS:
            if isinstance(step.get(name), str) and step[name].strip():
                texts.append((f"step {sid}: {label}", _clip(step[name])))
        key = keys.get(sid) if isinstance(keys.get(sid), dict) else {}
        for name, label in KEY_PARTS:
            if isinstance(key.get(name), str) and key[name].strip():
                texts.append((f"step {sid}: {label}", _clip(key[name])))
    world_dir = Path(world_dir)
    world = _read(world_dir / "world.json")
    if not isinstance(world, dict):
        texts.append(("world file", "The world file could not be read."))
        world = {}
    cut: List[str] = []  # what was not read in full
    room = max(0, MAX_TEXTS - len(texts) - 2)
    found = _strings(world, room + 1)
    if len(found) > room:
        cut.append(f"world.json holds more than {room} pieces of text")
        found = found[:room]
    if any(len(text) >= MAX_TEXT_CHARS for _, text in found) or any(len(text) >= MAX_TEXT_CHARS for _, text in texts):
        cut.append(f"a piece of text is longer than {MAX_TEXT_CHARS} characters")
    texts += [(f"world: {place}", text) for place, text in found]
    events = world.get("events_file")
    if isinstance(events, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", events):
        try:
            with (world_dir / events).open(encoding="utf-8", errors="replace") as f:
                text = f.read(MAX_TEXT_CHARS)
                if f.read(1):
                    cut.append(f"{events} is longer than {MAX_TEXT_CHARS} characters")
            if text.strip():
                texts.append((f"world: {events}", text))
        except OSError:
            texts.append((f"world: {events}", "The events file could not be read."))
    if cut:
        texts.append((LIMIT, "Only part of this exercise was read: " + "; ".join(cut) + ". The rest was not scanned and is not "
                             "listed here. Read those files yourself before you sign."))
    return texts[:MAX_TEXTS + 1]


def fingerprint(exercise_path: Path, world_dir: Path) -> str:
    """What a sign-off is tied to: the exercise's student-visible wording in full, and every byte of every file in its world.

    Unlike the listing above it has no limits, so text the review did not read still ends a sign-off when it changes.
    A change to the rubric or to the terms that accept an answer does not.
    """
    digest = hashlib.sha256()
    exercise = _read(exercise_path)
    exercise = exercise if isinstance(exercise, dict) else {"unreadable": True}
    steps = exercise.get("steps") if isinstance(exercise.get("steps"), list) else []
    keys = exercise.get("answer_key") if isinstance(exercise.get("answer_key"), dict) else {}
    seen = {
        "unreadable": exercise.get("unreadable", False), "title": exercise.get("title"), "briefing": exercise.get("briefing"),
        "steps": [{name: step.get(name) for name, _ in (("id", ""),) + STEP_PARTS} for step in steps if isinstance(step, dict)],
        "answers": {sid: {name: key.get(name) for name, _ in KEY_PARTS} for sid, key in sorted(keys.items(), key=lambda item: str(item[0]))
                    if isinstance(key, dict)},
    }
    digest.update(json.dumps(seen, sort_keys=True, default=str, ensure_ascii=True).encode("utf-8"))
    try:
        files = sorted(p for p in Path(world_dir).rglob("*") if p.is_file())
    except OSError:
        files = []
    for path in files:
        digest.update(b"\x00" + path.relative_to(world_dir).as_posix().encode("utf-8") + b"\x00")
        try:
            with path.open("rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    digest.update(block)
        except OSError:
            digest.update(b"unreadable")
    return digest.hexdigest()


def content_hash(texts: List[Tuple[str, str]]) -> str:
    return hashlib.sha256(json.dumps([[where, text] for where, text in texts], ensure_ascii=True).encode("utf-8")).hexdigest()


# ---- what to look at -------------------------------------------------------------------------------

def _valid_terms(data) -> Optional[Dict[str, List[str]]]:
    if not isinstance(data, dict) or not data or len(data) > 50:
        return None
    for category, words in data.items():
        if (not isinstance(category, str) or not isinstance(words, list) or not words or len(words) > MAX_TERMS
                or not all(isinstance(word, str) and word.strip() and len(word) <= 60 for word in words)):
            return None
    return {category: [word.strip() for word in words] for category, words in data.items()}


def load_terms(data_dir: Path) -> Dict[str, List[str]]:
    """The instructor's word list from the data folder, or the shipped one when theirs is missing or cannot be used."""
    own = _valid_terms(_read(Path(data_dir) / TERMS_FILE))
    return own if own is not None else (_valid_terms(_read(SHIPPED_TERMS)) or {})


def _excerpt(text: str, start: int, end: int) -> str:
    room = max(0, (MAX_EXCERPT - (end - start)) // 2)
    piece = text[max(0, start - room):end + room]
    return " ".join(plain(piece).split())[:MAX_EXCERPT]


def _syllables(word: str) -> int:
    word = word.lower().strip("'-")
    count = len(VOWELS.findall(word))
    if word.endswith("e") and not word.endswith(("le", "ee")) and count > 1:
        count -= 1
    return max(1, count)


def _reading(prose: List[str]) -> Tuple[Optional[float], int]:
    words = [w for text in prose for w in WORD.findall(text)]
    if not words:
        return None, 0
    sentences = sum(max(1, len([part for part in SENTENCE_END.split(text) if WORD.search(part)])) for text in prose if WORD.search(text))
    grade = 0.39 * len(words) / max(1, sentences) + 11.8 * sum(map(_syllables, words)) / len(words) - 15.59
    return round(max(0.0, grade), 1), len(words)


def review(texts: List[Tuple[str, str]], terms: Dict[str, List[str]]) -> Report:
    """Point at what an instructor should look at. Flags are listed by category, then in the order the texts come."""
    patterns: List[Tuple[str, re.Pattern, bool]] = []
    for category in sorted(terms):
        words = sorted({w for w in terms[category] if isinstance(w, str) and w.strip()}, key=lambda w: (-len(w), w))[:MAX_TERMS]
        if words:
            joined = "|".join(r"\s+".join(re.escape(part) for part in word.split()) for word in words)
            patterns.append((category, re.compile(rf"(?<![A-Za-z0-9'-])(?:{joined})(?![A-Za-z0-9'-])", re.IGNORECASE), False))
    patterns += [("email address", EMAIL, True), ("phone number", PHONE, False), ("web address", WEB, True)]
    report = Report()
    for category, pattern, has_host in sorted(patterns, key=lambda item: item[0]):
        for where, text in texts:
            for match in pattern.finditer(text):
                if has_host and RESERVED.search(match.group(1).rstrip(".")):
                    continue
                if category == "web address" and text[max(0, match.start() - 1):match.start()] == "@":
                    continue
                if len(report.flags) >= MAX_FLAGS:
                    report.truncated = True
                    break
                report.flags.append({"category": category, "found": plain(match.group(0))[:80], "where": where,
                                     "excerpt": _excerpt(text, match.start(), match.end())})
            if report.truncated:
                break
        if report.truncated:
            break
    limit = next((text for where, text in texts if where == LIMIT), "")
    report.partial, report.partial_note = bool(limit), limit
    prose = [text for where, text in texts if not where.startswith("world") and where.rsplit(": ", 1)[-1] in PROSE]
    report.reading_grade, report.word_count = _reading(prose)
    return report


# ---- the instructor's sign-off ---------------------------------------------------------------------

def _reviews(data_dir: Path) -> Dict[str, dict]:
    data = _read(Path(data_dir) / REVIEW_FILE)
    reviews = data.get("reviews") if isinstance(data, dict) else None
    if not isinstance(reviews, dict):
        return {}
    return {key: value for key, value in reviews.items() if isinstance(key, str) and isinstance(value, dict)}


def review_status(data_dir: Path, exercise_id: str, text_hash: str) -> str:
    """reviewed, changed since review, or not reviewed."""
    entry = _reviews(data_dir).get(exercise_id)
    if entry is None or not isinstance(entry.get("hash"), str):
        return "not reviewed"
    return "reviewed" if entry["hash"] == text_hash else "changed since review"


def reviewed_by(data_dir: Path, exercise_id: str) -> Optional[dict]:
    return _reviews(data_dir).get(exercise_id)


def sign_off(data_dir: Path, exercise_id: str, text_hash: str, reviewer, note, today: str) -> None:
    """Record that an instructor has read this exercise as it now stands. Raises ValueError with a plain reason."""
    if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer.strip()) > MAX_REVIEWER or not reviewer.strip().isprintable():
        raise ValueError(f"Enter your initials (at most {MAX_REVIEWER} characters) to sign the review.")
    note = note if isinstance(note, str) else ""
    if len(note) > MAX_NOTE:
        raise ValueError(f"The note is at most {MAX_NOTE} characters.")
    reviews = _reviews(data_dir)
    reviews[exercise_id] = {"hash": text_hash, "reviewer": reviewer.strip(), "note": " ".join(plain(note).split()), "date": today}
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / REVIEW_FILE
    temp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        temp.write_text(json.dumps({"version": 1, "reviews": reviews}, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()


def texts_of(project_root: Path, exercise) -> List[Tuple[str, str]]:
    root = Path(project_root)
    return student_texts(root / "data" / "exercises" / f"{exercise.id}.json", root / "data" / "worlds" / exercise.world)


def fingerprint_of(project_root: Path, exercise) -> str:
    root = Path(project_root)
    return fingerprint(root / "data" / "exercises" / f"{exercise.id}.json", root / "data" / "worlds" / exercise.world)


def unreviewed(data_dir: Path, exercises, project_root: Path) -> List[str]:
    """The titles of the exercises that have no sign-off matching their text as it now stands."""
    return [ex.title for ex in exercises
            if review_status(data_dir, ex.id, fingerprint_of(project_root, ex)) != "reviewed"]
