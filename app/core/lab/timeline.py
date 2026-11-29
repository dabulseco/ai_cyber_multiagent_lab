"""A simulated forensic timeline builder.

The world file holds several sources of records (a VPN log, a server's security
log, a door badge system) and what is known about each source's clock. Sources
do not agree about the time: some write local time and some have a clock that
runs fast or slow. A student tells the builder how to read each source's clock,
picks the records that belong to the incident, and gets them back in one order.
The builder orders by whatever settings it is given and never says whether they
fit: working that out is the exercise. Everything here is deterministic, and
student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import re

from core.lab.attack import load_followups, reveal, show_events
from core.lab.network import NAME_RE, ToolResult, _text, clip
from core.lab.vuln import ID_RE, _table

MAX_SOURCES = 20
MAX_RECORDS = 5000
MAX_EVENTS = 100
MAX_COMMAND_CHARS = 400
MAX_IDS_PER_COMMAND = 20
MAX_SKEW_MINUTES = 1440
LIST_LIMIT = 40
SNAPSHOT_TEXT_CHARS = 120
MAX_SNAPSHOT_ENTRIES = 300
YEARS = (1970, 2100)  # far enough from the ends of the calendar that no clock setting can push a time off it
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
ZONE_RE = re.compile(r"(?:utc|gmt|z)?(?:([+-])(\d{1,2})(?::(\d{2}))?)?")
AMOUNT_RE = re.compile(r"(\d{1,4})(?::(\d{2}))?(?:m|min|mins|minute|minutes)?")
CHECKS = ("clocks_corrected", "timeline_includes", "timeline_excludes", "timeline_order")
NOT_SET = "not set"

HELP_TEXT = (
    "Timeline builder commands:\n"
    "  show sources                every source of records: how many it holds and the clock settings you gave it\n"
    "  show source <name>          what a source records and what is known about its clock\n"
    "  list <source> [<words>]     a source's records, with the times exactly as that source wrote them\n"
    "  search <words>              records in any source that hold every word\n"
    "  show record <id>            one record: its time as logged, and in UTC under your settings\n"
    "  set zone <source> <UTC|UTC+H[:MM]|UTC-H[:MM]>\n"
    "                              the time zone a source writes its times in\n"
    "  set clock <source> fast <minutes[:seconds]>     the source's clock runs ahead of true time\n"
    "  set clock <source> slow <minutes[:seconds]>     the source's clock runs behind true time\n"
    "  set clock <source> exact\n"
    "  add <id> [<id> ...]         put records on the timeline\n"
    "  remove <id> [<id> ...]      take records off the timeline\n"
    "  show timeline               your records in one order, in UTC, with the gap from the one before\n"
    "  show events                 what has happened since\n"
    "  help\n"
    "Records from different sources can only be put in order once every clock is read the same way.\n"
    "The builder turns each time into UTC using the zone and clock you set. A source with no zone set is read as UTC."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: the timeline is locked. You can read it now."
ACTED_ON = "Error: the timeline you built has been handed over. It can no longer be changed. See 'show events'."
USAGE_ZONE = "Usage: set zone <source> <UTC|UTC+H[:MM]|UTC-H[:MM]>   for example: set zone door UTC-6"
USAGE_CLOCK = "Usage: set clock <source> <fast|slow> <minutes[:seconds]>   or   set clock <source> exact"


class _Mistake(Exception):
    """A student mistake: the message is what the builder prints."""


@dataclass
class Source:
    name: str
    about: str
    clock: str
    zone_minutes: Optional[int] = None  # the offset from UTC the source writes in; None until the student sets it
    skew_seconds: Optional[int] = None  # how far ahead of true time the clock runs (negative: behind); None until set

    @property
    def correction(self) -> timedelta:
        """What to add to a time this source wrote to get UTC."""
        return timedelta(minutes=-(self.zone_minutes or 0), seconds=-(self.skew_seconds or 0))

    @property
    def zone_label(self) -> str:
        return NOT_SET if self.zone_minutes is None else _zone_label(self.zone_minutes)

    @property
    def clock_label(self) -> str:
        return NOT_SET if self.skew_seconds is None else _clock_label(self.skew_seconds)

    @property
    def settings(self) -> str:
        zone = "zone not set (read as UTC)" if self.zone_minutes is None else self.zone_label
        return zone if self.skew_seconds is None else f"{zone}, {self.clock_label}"


@dataclass
class Record:
    id: str
    source: str
    logged: datetime
    text: str
    position: int  # where the record stood in the world file


def _zone_label(minutes: int) -> str:
    if minutes == 0:
        return "UTC"
    return f"UTC{'+' if minutes > 0 else '-'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def _clock_label(seconds: int) -> str:
    if seconds == 0:
        return "exact"
    return f"{'fast' if seconds > 0 else 'slow'} {abs(seconds) // 60}:{abs(seconds) % 60:02d}"


def _gap(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"+{seconds}s"
    if seconds < 3600:
        return f"+{seconds // 60}m {seconds % 60:02d}s"
    if seconds < 86400:
        return f"+{seconds // 3600}h {seconds % 3600 // 60:02d}m"
    return f"+{seconds // 86400}d {seconds % 86400 // 3600:02d}h"


def _stamp(moment: datetime) -> str:
    return moment.strftime(TIME_FORMAT)


class Timeline:
    def __init__(self, sources: List[Source], records: List[Record]):
        self.sources = sources
        self.records = records
        self.entries: List[str] = []  # ids of the records on the timeline, in the order they were added
        self.events: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []
        self._by_id: Dict[str, Record] = {r.id: r for r in records}

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "Timeline":
        if not isinstance(spec, dict):
            raise ValueError("the timeline section must be a set of named parts")
        raw_sources = spec.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources or not all(isinstance(s, dict) for s in raw_sources):
            raise ValueError("the timeline section needs at least one source")
        if len(raw_sources) > MAX_SOURCES:
            raise ValueError(f"the timeline section has too many sources (at most {MAX_SOURCES})")
        sources: List[Source] = []
        for raw in raw_sources:
            name = raw.get("name")
            if not isinstance(name, str) or not NAME_RE.fullmatch(name):
                raise ValueError("every timeline source needs a name made of letters, digits, dots and dashes")
            if any(s.name.lower() == name.lower() for s in sources):
                raise ValueError(f"the timeline source name '{name}' is used more than once")
            sources.append(Source(name, _text(raw.get("about"), 400), _text(raw.get("clock"), 400)))
        raw_records = spec.get("records")
        if not isinstance(raw_records, list) or not raw_records or not all(isinstance(r, dict) for r in raw_records):
            raise ValueError("the timeline section needs at least one record")
        if len(raw_records) > MAX_RECORDS:
            raise ValueError(f"the timeline section has too many records (at most {MAX_RECORDS})")
        names = {s.name.lower(): s.name for s in sources}
        records: List[Record] = []
        seen = set()
        for position, raw in enumerate(raw_records):
            rid = raw.get("id")
            if not isinstance(rid, str) or not ID_RE.fullmatch(rid):
                raise ValueError("every timeline record needs an id made of letters, digits and dashes")
            rid = rid.upper()
            if rid in seen:
                raise ValueError(f"the timeline record id '{rid}' is used more than once")
            seen.add(rid)
            source = names.get(raw["source"].lower()) if isinstance(raw.get("source"), str) else None
            if source is None:
                raise ValueError(f"timeline record '{rid}' names a source that is not in the section")
            try:
                logged = datetime.strptime(raw.get("time"), TIME_FORMAT)
                if not YEARS[0] <= logged.year <= YEARS[1] or _stamp(logged) != raw["time"]:
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError(f"timeline record '{rid}': the time must look like 2026-04-19 23:41:02, "
                                 f"in a year from {YEARS[0]} to {YEARS[1]}") from None
            records.append(Record(rid, source, logged, _text(raw.get("text"), 400), position))
        self = cls(sources, records)
        raw_events = spec.get("events", [])
        if not isinstance(raw_events, list) or len(raw_events) > MAX_EVENTS or not all(isinstance(e, dict) for e in raw_events):
            raise ValueError(f"the timeline events must be a list of at most {MAX_EVENTS}")
        self.events = [{"time": _text(e.get("time"), 30), "text": _text(e.get("text"), 500)} for e in raw_events]
        self._followups = load_followups(spec.get("followups", []), self, "timeline")
        return self

    # ---- lookups ----------------------------------------------------------------------

    def source(self, name) -> Optional[Source]:
        if not isinstance(name, str):
            return None
        return next((s for s in self.sources if s.name.lower() == name.lower()), None)

    def record(self, rid) -> Optional[Record]:
        return self._by_id.get(rid.upper()) if isinstance(rid, str) else None

    def utc(self, record: Record) -> datetime:
        return record.logged + self.source(record.source).correction

    def of_source(self, source: Source) -> List[Record]:
        return sorted((r for r in self.records if r.source == source.name), key=lambda r: (r.logged, r.position))

    def ordered(self) -> List[Record]:
        """The records on the timeline, by time under the student's clock settings."""
        rank = {s.name: i for i, s in enumerate(self.sources)}
        return sorted((self._by_id[rid] for rid in self.entries), key=lambda r: (self.utc(r), rank[r.source], r.position))

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name == "clocks_corrected":
            return all(isinstance(entry, list) and len(entry) == 2 and self.source(entry[0]) is not None
                       and type(entry[1]) in (int, float) and abs(entry[1]) <= 3000 for entry in value)
        return all(self.record(entry) is not None for entry in value) and (name != "timeline_order" or len(value) >= 2)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a timeline check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "clocks_corrected":  # minutes to add to the source's own clock to get UTC
            return all(self.source(src).correction == timedelta(minutes=minutes) for src, minutes in value)
        ids = [self.record(entry).id for entry in value]
        if name == "timeline_includes":
            return all(rid in self.entries for rid in ids)
        if name == "timeline_excludes":
            return not any(rid in self.entries for rid in ids)
        if not all(rid in self.entries for rid in ids):
            return False
        times = [self.utc(self._by_id[rid]) for rid in ids]
        return all(a <= b for a, b in zip(times, times[1:]))

    def reveal_followups(self) -> int:
        """Add what happened next, given the timeline the student built. Happens once."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        return reveal(self, self._followups)

    def snapshot(self) -> dict:
        return {
            "entries": [{"utc": _stamp(self.utc(r)), "source": r.source, "record": r.id, "logged": _stamp(r.logged),
                         "text": r.text[:SNAPSHOT_TEXT_CHARS]} for r in self.ordered()[:MAX_SNAPSHOT_ENTRIES]],
            "clocks": [{"source": s.name, "zone": s.zone_label, "clock": s.clock_label} for s in self.sources],
        }


# ---- the console ---------------------------------------------------------------------------

def _source(timeline: Timeline, name: str) -> Source:
    found = timeline.source(name)
    if found is None:
        raise _Mistake(f"Error: no source named '{_text(name, 40)}'. Use a name from 'show sources'.")
    return found


def _record(timeline: Timeline, rid: str) -> Record:
    found = timeline.record(rid)
    if found is None:
        raise _Mistake(f"Error: no record with id {_text(rid, 20)}. Use an ID from 'list <source>' or 'search'.")
    return found


def _show_sources(timeline: Timeline) -> ToolResult:
    rows = []
    for s in timeline.sources:
        held = timeline.of_source(s)
        rows.append((s.name, str(len(held)), _stamp(held[0].logged) if held else "-", _stamp(held[-1].logged) if held else "-",
                     s.zone_label, s.clock_label))
    text = _table(("SOURCE", "RECORDS", "FIRST (AS LOGGED)", "LAST (AS LOGGED)", "ZONE YOU SET", "CLOCK YOU SET"), rows)
    return ToolResult(True, clip(text), count=len(rows))


def _show_source(timeline: Timeline, s: Source) -> ToolResult:
    lines = [f"Source {s.name}", f"  Records:        {len(timeline.of_source(s))}", f"  What it holds:  {s.about or '-'}",
             f"  Its clock:      {s.clock or 'Nothing is recorded about this clock.'}",
             f"  Zone you set:   {s.zone_label}", f"  Clock you set:  {s.clock_label}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _listing(found: List[Record], with_source: bool) -> ToolResult:
    shown = found[:LIST_LIMIT]
    if with_source:
        text = _table(("ID", "SOURCE", "TIME AS LOGGED", "RECORD"), [(r.id, r.source, _stamp(r.logged), r.text) for r in shown])
    else:
        text = _table(("ID", "TIME AS LOGGED", "RECORD"), [(r.id, _stamp(r.logged), r.text) for r in shown])
    if len(found) > len(shown):
        text += f"\n{len(found)} records match. The first {len(shown)} are shown. Add words to narrow the list."
    return ToolResult(True, clip(text), count=len(found))


def _matching(records: List[Record], words: List[str]) -> List[Record]:
    return [r for r in records if all(w in f"{r.id} {r.text}".lower() for w in words)]


def _show_record(timeline: Timeline, r: Record) -> ToolResult:
    source = timeline.source(r.source)
    lines = [f"Record {r.id}", f"  Source:       {r.source}", f"  As logged:    {_stamp(r.logged)}",
             f"  In UTC:       {_stamp(timeline.utc(r))}   (using your settings for {r.source}: {source.settings})",
             f"  Record:       {r.text}", f"  In timeline: {'yes' if r.id in timeline.entries else 'no'}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _show_timeline(timeline: Timeline) -> ToolResult:
    found = timeline.ordered()
    if not found:
        return ToolResult(True, "The timeline is empty. Put records on it with 'add <id>'.")
    rows, before = [], None
    for r in found:
        now = timeline.utc(r)
        rows.append((_stamp(now), "-" if before is None else _gap(now - before), r.source, r.id, r.text))
        before = now
    lines = [_table(("UTC TIME", "GAP", "SOURCE", "ID", "RECORD"), rows),
             f"{len(found)} records. Clock settings used:"]
    used = {r.source for r in found}
    lines.extend(f"  {s.name}: {s.settings}" for s in timeline.sources if s.name in used)
    return ToolResult(True, clip("\n".join(lines)), count=len(found))


def _parse_zone(text: str) -> Optional[int]:
    for dash in "\u2212\u2013\u2014":  # a minus sign or dash typed by a phone or a word processor
        text = text.replace(dash, "-")
    match = ZONE_RE.fullmatch(text.lower())
    if not text or match is None:
        return None
    sign, hours, minutes = match.groups()
    if sign is None:
        return 0
    total = int(hours) * 60 + int(minutes or 0)
    if int(minutes or 0) >= 60 or total > (14 * 60 if sign == "+" else 12 * 60):
        return None
    return total if sign == "+" else -total


def _parse_clock(words: List[str]) -> Optional[int]:
    if words == ["exact"]:
        return 0
    if len(words) not in (2, 3) or words[0] not in ("fast", "slow"):
        return None
    match = AMOUNT_RE.fullmatch("".join(words[1:]))
    if match is None or int(match.group(1)) > MAX_SKEW_MINUTES or int(match.group(2) or 0) >= 60:
        return None
    seconds = int(match.group(1)) * 60 + int(match.group(2) or 0)
    return seconds if words[0] == "fast" else -seconds


def _change(timeline: Timeline, parts: List[str], words: List[str]) -> ToolResult:
    if words[0] == "set":
        usage = USAGE_ZONE if words[1] == "zone" else USAGE_CLOCK
        if len(words) < 4:
            raise _Mistake(f"Error: {usage}")
        source = _source(timeline, parts[2])
        if words[1] == "zone":
            minutes = _parse_zone("".join(parts[3:]))
            if minutes is None:
                raise _Mistake(f"Error: {usage}")
            source.zone_minutes = minutes
            return ToolResult(True, f"{source.name}: times are now read as {source.zone_label}. Settings: {source.settings}.", count=1,
                              delta={"zone": f"{source.name}={source.zone_label}"})
        seconds = _parse_clock(words[3:])
        if seconds is None:
            raise _Mistake(f"Error: {usage}")
        source.skew_seconds = seconds
        return ToolResult(True, f"{source.name}: clock is now read as {source.clock_label}. Settings: {source.settings}.", count=1,
                          delta={"clock": f"{source.name}={source.clock_label}"})
    if len(words) > MAX_IDS_PER_COMMAND + 1:
        raise _Mistake(f"Error: name at most {MAX_IDS_PER_COMMAND} records in one command.")
    ids = [_record(timeline, text).id for text in parts[1:]]
    if len(set(ids)) != len(ids):
        raise _Mistake("Error: a record is named twice in that command.")
    if words[0] == "add":
        for rid in ids:
            if rid in timeline.entries:
                raise _Mistake(f"Error: {rid} is already on the timeline. Nothing was added.")
        timeline.entries.extend(ids)
        return ToolResult(True, f"Added {', '.join(ids)}. The timeline holds {len(timeline.entries)} records.", count=len(ids),
                          delta={"added": ",".join(ids)})
    for rid in ids:
        if rid not in timeline.entries:
            raise _Mistake(f"Error: {rid} is not on the timeline. Nothing was removed.")
    timeline.entries = [rid for rid in timeline.entries if rid not in ids]
    return ToolResult(True, f"Removed {', '.join(ids)}. The timeline holds {len(timeline.entries)} records.", count=len(ids),
                      delta={"removed": ",".join(ids)})


def run_timeline(text: str, timeline: Timeline, changes_allowed: bool = True) -> ToolResult:
    """Run one timeline builder command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words == ["show", "sources"]:
            return _show_sources(timeline)
        if words == ["show", "timeline"]:
            return _show_timeline(timeline)
        if words == ["show", "events"]:
            return show_events(timeline, "Nothing has been recorded since the incident.")
        head = tuple(words[:2])
        if head == ("show", "source"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show source <name>")
            return _show_source(timeline, _source(timeline, parts[2]))
        if head == ("show", "record"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show record <id>")
            return _show_record(timeline, _record(timeline, parts[2]))
        if words[:1] == ["list"]:
            if len(words) < 2:
                raise _Mistake("Error: Usage: list <source> [<words>]")
            found = _matching(timeline.of_source(_source(timeline, parts[1])), words[2:])
            if not found:
                return ToolResult(True, "No record in that source holds those words.")
            return _listing(found, with_source=False)
        if words[:1] == ["search"]:
            if len(words) < 2:
                raise _Mistake("Error: Usage: search <words>")
            found = [r for s in timeline.sources for r in _matching(timeline.of_source(s), words[1:])]
            if not found:
                return ToolResult(True, f"No record holds '{_text(' '.join(words[1:]), 60)}'.")
            return _listing(found, with_source=True)
        changing = head in (("set", "zone"), ("set", "clock")) or words[:1] in (["add"], ["remove"])
        if changing:
            if words[0] in ("add", "remove") and len(words) < 2:
                raise _Mistake(f"Error: Usage: {words[0]} <id> [<id> ...]")
            if words[0] == "set" and len(words) < 3:
                raise _Mistake(f"Error: {USAGE_ZONE if words[1] == 'zone' else USAGE_CLOCK}")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if timeline.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _change(timeline, parts, words)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
