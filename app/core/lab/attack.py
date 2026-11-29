"""A simulated ATT&CK mapping board.

The world file holds a catalogue of tactics (what an attacker is trying to
achieve) and techniques (how), and a list of observations from an incident. A
student maps each observation to the technique it shows, or marks it as not
attacker behaviour. The board accepts any technique in the catalogue and never
says whether a mapping fits: deciding that is the exercise. The catalogue lives
in the world file, so a new ATT&CK release needs new data and no new code.
Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import re

from core.lab.network import ToolResult, _text, clip
from core.lab.vuln import ID_RE, _table

MAX_TACTICS = 30
MAX_TECHNIQUES = 400
MAX_OBSERVATIONS = 60
MAX_EVENTS = 100
MAX_FOLLOWUPS = 20
MAX_COMMAND_CHARS = 400
LIST_TEXT_CHARS = 100
TACTIC_ID_RE = re.compile(r"TA\d{4}")
TACTIC_SHORT_RE = re.compile(r"[a-z][a-z-]{1,40}")
TECHNIQUE_ID_RE = re.compile(r"T\d{4}(\.\d{3})?")
NONE = "none"
CHECKS = ("observations_mapped", "tactics_mapped", "observations_not_attack", "observations_not_dismissed")

HELP_TEXT = (
    "ATT&CK mapping board commands:\n"
    "  show observations           what was seen during the incident, in time order\n"
    "  show observation <id>       one observation in full, and where you have put it\n"
    "  show tactics                the goals an attacker works through, in the order of the matrix\n"
    "  show techniques [<tactic>]  the techniques in this catalogue, or only those under one tactic\n"
    "  show technique <id>         one technique: what it is and which tactics it serves\n"
    "  search <words>              techniques whose ID, name or description holds every word\n"
    "  map <observation> <technique> [<tactic>]\n"
    "                              put an observation on the board. A technique that serves several\n"
    "                              tactics needs the one this observation shows.\n"
    "  map <observation> none      mark an observation as not attacker behaviour\n"
    "  unmap <observation>         take an observation off the board\n"
    "  show board                  your map so far, tactic by tactic\n"
    "  show events                 what has happened since\n"
    "  help\n"
    "A tactic is why; a technique is how. Tactic and technique IDs and names are from MITRE ATT&CK(R).\n"
    "The board holds a subset of the matrix, and the descriptions are this lab's own words."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: the board is locked. You can read it now."
ACTED_ON = "Error: the team has acted on the map you made. It can no longer be changed. See 'show events'."
USAGE_MAP = "Usage: map <observation> <technique> [<tactic>]   or   map <observation> none"


class _Mistake(Exception):
    """A student mistake: the message is what the board prints."""


def _squash(text) -> str:
    """Lower case, letters and digits only, with either spelling of defence."""
    return re.sub(r"[^a-z0-9]", "", text.lower()).replace("defence", "defense") if isinstance(text, str) else ""


@dataclass
class Tactic:
    id: str
    short: str
    name: str
    about: str = ""


@dataclass
class Technique:
    id: str
    name: str
    tactics: List[str]  # tactic short names
    about: str = ""

    @property
    def label(self) -> str:
        return f"{self.id} {self.name}"


@dataclass
class Observation:
    id: str
    time: str
    source: str
    text: str
    technique: str = ""  # "" until placed; "none" when marked as not attacker behaviour
    tactic: str = ""  # tactic short name


class AttackBoard:
    def __init__(self, version: str, tactics: List[Tactic], techniques: List[Technique], observations: List[Observation]):
        self.version = version
        self.tactics = tactics
        self.techniques = techniques
        self.observations = observations
        self.events: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "AttackBoard":
        if not isinstance(spec, dict):
            raise ValueError("the attack section must be a set of named parts")
        self = cls(_text(spec.get("version"), 120), [], [], [])
        for raw in cls._entries(spec, "tactics", MAX_TACTICS):
            tid, short = raw.get("id"), raw.get("short")
            if not isinstance(tid, str) or not TACTIC_ID_RE.fullmatch(tid) or not isinstance(short, str) or not TACTIC_SHORT_RE.fullmatch(short):
                raise ValueError("every attack tactic needs an id such as TA0001 and a short name such as initial-access")
            name = _text(raw.get("name"), 60)
            if not _squash(name) or any(_squash(key) in (_squash(t.id), _squash(t.short), _squash(t.name))
                                        for t in self.tactics for key in (tid, short, name)):
                raise ValueError(f"the attack tactic '{tid}' needs a name, and no id or name may be used twice")
            self.tactics.append(Tactic(tid, short, name, _text(raw.get("about"), 300)))
        shorts = {t.short for t in self.tactics}
        for raw in cls._entries(spec, "techniques", MAX_TECHNIQUES):
            tid = raw.get("id")
            if not isinstance(tid, str) or not TECHNIQUE_ID_RE.fullmatch(tid):
                raise ValueError("every attack technique needs an id such as T1078 or T1078.004")
            if self.technique(tid) is not None:
                raise ValueError(f"the attack technique id '{tid}' is used more than once")
            under = raw.get("tactics")
            if (not isinstance(under, list) or not under or not all(isinstance(t, str) for t in under)
                    or len(set(under)) != len(under) or any(t not in shorts for t in under)):
                raise ValueError(f"attack technique '{tid}' must list at least one tactic, by short name, from the tactics above")
            order = [t.short for t in self.tactics]
            self.techniques.append(Technique(tid, _text(raw.get("name"), 80) or tid, sorted(under, key=order.index), _text(raw.get("about"), 400)))
        self.techniques.sort(key=lambda t: t.id)
        for raw in cls._entries(spec, "observations", MAX_OBSERVATIONS):
            oid = raw.get("id")
            if not isinstance(oid, str) or not ID_RE.fullmatch(oid) or oid.lower() == NONE:
                raise ValueError("every attack observation needs an id made of letters, digits and dashes")
            if self.observation(oid) is not None:
                raise ValueError(f"the attack observation id '{oid.upper()}' is used more than once")
            if not _text(raw.get("text"), 600).strip():
                raise ValueError(f"attack observation '{oid.upper()}' needs text saying what was seen")
            self.observations.append(Observation(oid.upper(), _text(raw.get("time"), 30), _text(raw.get("source"), 40), _text(raw.get("text"), 600)))
        raw_events = spec.get("events", [])
        if not isinstance(raw_events, list) or len(raw_events) > MAX_EVENTS or not all(isinstance(e, dict) for e in raw_events):
            raise ValueError(f"the attack events must be a list of at most {MAX_EVENTS}")
        self.events = [_event(e) for e in raw_events]
        self._followups = load_followups(spec.get("followups", []), self, "attack")
        return self

    @staticmethod
    def _entries(spec: dict, name: str, most: int) -> List[dict]:
        entries = spec.get(name)
        if not isinstance(entries, list) or not entries or not all(isinstance(e, dict) for e in entries):
            raise ValueError(f"the attack section needs a list of {name}")
        if len(entries) > most:
            raise ValueError(f"the attack section has too many {name} (at most {most})")
        return entries

    # ---- lookups ----------------------------------------------------------------------

    def tactic(self, text) -> Optional[Tactic]:
        key = _squash(text)
        if not key:
            return None
        return next((t for t in self.tactics if key in (_squash(t.id), _squash(t.short), _squash(t.name))), None)

    def technique(self, tid) -> Optional[Technique]:
        if not isinstance(tid, str):
            return None
        return next((t for t in self.techniques if t.id == tid.upper()), None)

    def observation(self, oid) -> Optional[Observation]:
        if not isinstance(oid, str):
            return None
        return next((o for o in self.observations if o.id == oid.upper()), None)

    def _tactic_names(self, technique: Technique) -> str:
        return ", ".join(self.tactic(short).name for short in technique.tactics)

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in ("observations_not_attack", "observations_not_dismissed"):
            return all(self.observation(entry) is not None for entry in value)
        known = self.technique if name == "observations_mapped" else self.tactic
        return all(
            isinstance(entry, list) and len(entry) == 2 and self.observation(entry[0]) is not None
            and isinstance(entry[1], list) and bool(entry[1]) and all(known(item) is not None for item in entry[1])
            for entry in value
        )

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a mapping check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "observations_not_attack":
            return all(self.observation(entry).technique == NONE for entry in value)
        if name == "observations_not_dismissed":
            return not any(self.observation(entry).technique == NONE for entry in value)
        if name == "observations_mapped":
            return all(self.observation(oid).technique in {self.technique(t).id for t in wanted} for oid, wanted in value)
        return all(self.observation(oid).tactic in {self.tactic(t).short for t in wanted} for oid, wanted in value)

    def reveal_followups(self) -> int:
        """Add what happened next, given the map the student made. Happens once."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        return reveal(self, self._followups)

    def snapshot(self) -> List[dict]:
        rows = []
        for o in self.observations:
            if o.technique == NONE:
                rows.append({"observation": o.id, "technique": NONE, "name": "not attacker behaviour", "tactic": ""})
            elif o.technique:
                rows.append({"observation": o.id, "technique": o.technique, "name": self.technique(o.technique).name,
                             "tactic": self.tactic(o.tactic).name})
        return rows


# ---- follow-ups shared with the timeline builder ---------------------------------------------

def _event(raw: dict) -> dict:
    return {"time": _text(raw.get("time"), 30), "text": _text(raw.get("text"), 500)}


def load_followups(raw_followups, section, label: str) -> List[dict]:
    """Follow-ups whose conditions are the section's own checks: {"met": {check: value}} or {"not_met": {...}}."""
    if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
        raise ValueError(f"the {label} follow-up list must hold at most {MAX_FOLLOWUPS} entries")
    loaded = []
    for raw in raw_followups:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6 or not isinstance(raw.get("event"), dict):
            raise ValueError(f"a {label} follow-up needs one to six conditions and an event")
        parsed = []
        for condition in conditions:
            if not isinstance(condition, dict) or len(condition) != 1:
                raise ValueError(f"a {label} follow-up condition must be met or not_met with one check")
            kind, check = next(iter(condition.items()))
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError(f"a {label} follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not section.valid_check(name, value):
                raise ValueError(f"a {label} follow-up uses the check '{str(name)[:40]}' in a way this section cannot read")
            parsed.append((kind == "met", name, value))
        event = _event(raw["event"])
        if not event["text"].strip():
            raise ValueError(f"a {label} follow-up event needs text")
        loaded.append({"when": parsed, "event": event})
    return loaded


def reveal(section, followups: List[dict]) -> int:
    added = 0
    for item in followups:
        if all((section.check(name, value) is True) == wanted for wanted, name, value in item["when"]):
            section.events.append(item["event"])
            added += 1
    section.events.sort(key=lambda e: e["time"])
    return added


def show_events(section, empty: str) -> ToolResult:
    if not section.events:
        return ToolResult(True, empty)
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in section.events)), count=len(section.events))


# ---- the console ---------------------------------------------------------------------------

def _observation(board: AttackBoard, text: str) -> Observation:
    found = board.observation(text)
    if found is None:
        raise _Mistake(f"Error: no observation with id {_text(text, 20)}. Use an ID from 'show observations'.")
    return found


def _technique(board: AttackBoard, text: str) -> Technique:
    found = board.technique(text)
    if found is None:
        raise _Mistake(f"Error: no technique with id {_text(text, 20)} in this catalogue. Use 'show techniques' or 'search'.")
    return found


def _placed(board: AttackBoard, o: Observation) -> str:
    if o.technique == NONE:
        return "not attacker behaviour"
    if not o.technique:
        return "not mapped"
    return f"{board.technique(o.technique).label} ({board.tactic(o.tactic).name})"


def _short(text: str) -> str:
    return text if len(text) <= LIST_TEXT_CHARS else text[: LIST_TEXT_CHARS - 3].rstrip() + "..."


def _show_observations(board: AttackBoard) -> ToolResult:
    rows = [(o.id, o.time or "-", o.source or "-", "none" if o.technique == NONE else o.technique or "-", _short(o.text))
            for o in board.observations]
    return ToolResult(True, clip(_table(("ID", "TIME", "SOURCE", "MAPPED", "WHAT WAS SEEN"), rows)), count=len(rows))


def _show_observation(board: AttackBoard, o: Observation) -> ToolResult:
    lines = [f"Observation {o.id}", f"  Time:    {o.time or '-'}", f"  Source:  {o.source or '-'}", f"  Seen:    {o.text}",
             f"  Mapped:  {_placed(board, o)}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _show_tactics(board: AttackBoard) -> ToolResult:
    rows = [(t.id, t.name, str(sum(1 for q in board.techniques if t.short in q.tactics)), t.about) for t in board.tactics]
    text = _table(("ID", "TACTIC", "TECHNIQUES", "WHAT THE ATTACKER IS TRYING TO DO"), rows)
    return ToolResult(True, clip(text + (f"\n{board.version}" if board.version else "")), count=len(rows))


def _technique_rows(board: AttackBoard, found: List[Technique]) -> str:
    return _table(("ID", "TECHNIQUE", "TACTICS"), [(t.id, t.name, board._tactic_names(t)) for t in found])


def _show_techniques(board: AttackBoard, tactic: Optional[Tactic]) -> ToolResult:
    found = [t for t in board.techniques if tactic is None or tactic.short in t.tactics]
    if not found:
        return ToolResult(True, f"This catalogue has no techniques under {tactic.name}.")
    return ToolResult(True, clip(_technique_rows(board, found)), count=len(found))


def _show_technique(board: AttackBoard, t: Technique) -> ToolResult:
    lines = [f"Technique {t.label}", f"  Tactics:  {board._tactic_names(t)}", f"  About:    {t.about or '(no description)'}"]
    base = t.id.split(".")[0]
    if "." in t.id:
        parent = board.technique(base)
        if parent is not None:
            lines.append(f"  Part of:  {parent.label}")
    else:
        subs = [q.label for q in board.techniques if q.id.startswith(base + ".")]
        if subs:
            lines.append("  Narrower forms (sub-techniques):")
            lines.extend(f"    {label}" for label in subs)
    return ToolResult(True, "\n".join(lines), count=1)


def _search(board: AttackBoard, words: List[str]) -> ToolResult:
    found = [t for t in board.techniques if all(w in f"{t.id} {t.name} {t.about}".lower() for w in words)]
    if not found:
        return ToolResult(True, f"No technique in this catalogue holds '{_text(' '.join(words), 60)}'. Try another word for the same idea.")
    return ToolResult(True, clip(_technique_rows(board, found)), count=len(found))


def _show_board(board: AttackBoard) -> ToolResult:
    lines: List[str] = []
    for tactic in board.tactics:
        here = [o for o in board.observations if o.technique not in ("", NONE) and o.tactic == tactic.short]
        if not here:
            continue
        lines.append(f"{tactic.name} ({tactic.id})")
        for o in here:
            lines.append(f"  {o.id}  {o.time or '-'}  {board.technique(o.technique).label}")
            lines.append(f"      {_short(o.text)}")
    benign = [o.id for o in board.observations if o.technique == NONE]
    waiting = [o.id for o in board.observations if not o.technique]
    lines.append(f"Not attacker behaviour: {', '.join(benign) or '(none marked)'}")
    lines.append(f"Not mapped yet: {', '.join(waiting) or '(nothing)'}")
    done = len(board.observations) - len(waiting)
    lines.append(f"{done} of {len(board.observations)} observations are placed.")
    return ToolResult(True, clip("\n".join(lines)), count=done)


def _map(board: AttackBoard, parts: List[str]) -> ToolResult:
    o = _observation(board, parts[1])
    if parts[2].lower() == NONE:
        if len(parts) != 3:
            raise _Mistake(f"Error: {USAGE_MAP}")
        o.technique, o.tactic = NONE, ""
        return ToolResult(True, f"{o.id} marked as not attacker behaviour.", count=1, delta={"mapped": f"{o.id}=none"})
    technique = _technique(board, parts[2])
    names = board._tactic_names(technique)
    if len(parts) > 3:
        given = " ".join(parts[3:])
        tactic = board.tactic(given)
        if tactic is None:
            raise _Mistake(f"Error: {technique.id} is not listed under a tactic called '{_text(given, 40)}'. It is listed under: {names}.")
        if tactic.short not in technique.tactics:
            raise _Mistake(f"Error: {technique.id} is not listed under {tactic.name}. It is listed under: {names}.")
    elif len(technique.tactics) > 1:
        raise _Mistake(f"Error: {technique.id} is listed under more than one tactic: {names}. Say which goal this observation shows: "
                       f"map {o.id} {technique.id} <tactic>")
    else:
        tactic = board.tactic(technique.tactics[0])
    o.technique, o.tactic = technique.id, tactic.short
    return ToolResult(True, f"{o.id} mapped to {technique.label} ({tactic.name}).", count=1,
                      delta={"mapped": f"{o.id}={technique.id}/{tactic.short}"})


def run_attack(text: str, board: AttackBoard, changes_allowed: bool = True) -> ToolResult:
    """Run one mapping board command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words == ["show", "observations"]:
            return _show_observations(board)
        if words == ["show", "tactics"]:
            return _show_tactics(board)
        if words == ["show", "board"]:
            return _show_board(board)
        if words == ["show", "events"]:
            return show_events(board, "Nothing has been recorded since the incident.")
        head = tuple(words[:2])
        if head == ("show", "observation"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show observation <id>")
            return _show_observation(board, _observation(board, parts[2]))
        if head == ("show", "techniques"):
            tactic = None
            if len(words) > 2:
                tactic = board.tactic(" ".join(parts[2:]))
                if tactic is None:
                    raise _Mistake(f"Error: no tactic called '{_text(' '.join(parts[2:]), 40)}'. Use a name or ID from 'show tactics'.")
            return _show_techniques(board, tactic)
        if head == ("show", "technique"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show technique <id>")
            return _show_technique(board, _technique(board, parts[2]))
        if words[:1] == ["search"]:
            if len(words) < 2:
                raise _Mistake("Error: Usage: search <words>")
            return _search(board, words[1:])
        if words[:1] in (["map"], ["unmap"]):
            wanted = len(words) >= 3 if words[0] == "map" else len(words) == 2
            if not wanted:
                raise _Mistake(f"Error: {USAGE_MAP if words[0] == 'map' else 'Usage: unmap <observation>'}")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if board.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if words[0] == "map":
                return _map(board, parts)
            o = _observation(board, parts[1])
            if not o.technique:
                raise _Mistake(f"Error: {o.id} is not mapped.")
            o.technique, o.tactic = "", ""
            return ToolResult(True, f"{o.id} taken off the board.", count=1, delta={"unmapped": o.id})
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
