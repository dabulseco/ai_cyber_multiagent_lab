"""A simulated security alert queue.

The world file lists the detection rules, the alerts they raised and what follows from the
analyst's decisions. A student reads the queue, decides what to do with each alert (close it with a
reason, watch it for a fact, escalate it), links the alerts that belong together and writes notes.
The queue shows what the rules raised and never says which alert is real. Severity is the rule's
opinion. Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple
import re

from core.lab.network import ToolResult, _text, clip

MAX_RULES = 40
MAX_ALERTS = 200
MAX_FOLLOWUPS = 20
MAX_FIELDS = 20
MAX_NOTES = 30  # per alert
MAX_TEXT = 400
MAX_COMMAND_CHARS = 900
MIN_REASONED = 20
SNAPSHOT_CHARS = 800
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,29}")
SEVERITIES = ("info", "low", "medium", "high", "critical")
DECISIONS = ("new", "closed", "watching", "escalated")
VIEWS = ("new", "closed", "watching", "escalated", "all")
LIST_CHECKS = ("alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")
CHECKS = ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")

HELP_TEXT = (
    "Alert queue commands:\n"
    "  show queue [new|closed|watching|escalated|all]   alerts still to settle (new and watching) by default\n"
    "  show alert <id>                    one alert: the rule, the time, the entity, the fields the rule matched\n"
    "  show rules    show rule <name>     what each detection rule counts, over what period, and its threshold\n"
    "  show cases    show case <id>       the alerts you have linked together\n"
    "  search <words>                     alerts that hold every word\n"
    "  show events                        what followed from your decisions, once the follow-ups are in\n"
    "  close <id> <reason>                you think it is not a threat: say why\n"
    "  watch <id> <fact>                  you cannot tell yet: say what fact would settle it\n"
    "  escalate <id>                      hand it to the incident process (act <id> does the same)\n"
    "  reopen <id>                        take back a decision\n"
    "  link <id> <id> [...]               put alerts in one case\n"
    "  unlink <id>                        take an alert out of its case\n"
    "  note <id> <text>                   a note for yourself\n"
    "  help\n"
    "Severity is set by the rule that raised the alert, not by what happened. The decision is yours."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: the alert queue is read-only now."
ACTED_ON = ("Error: the follow-ups from your decisions and cases are already in. "
            "You can still read everything and add notes.")


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Rule:
    name: str
    about: str
    counts: str
    window: str
    threshold: str


@dataclass
class Alert:
    id: str
    time: str
    rule: str
    severity: str
    entity: str
    summary: str
    fields: Dict[str, str] = field(default_factory=dict)
    decision: str = "new"
    reason: str = ""  # the close reason, or the fact that would settle a watched alert
    case: str = ""
    notes: List[str] = field(default_factory=list)


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"alerts: {label} must look like 2026-12-01T09:00:00Z") from None
    return value


def _needed(raw: dict, name: str, limit: int, label: str) -> str:
    value = raw.get(name)
    text = _text(value, limit).strip() if isinstance(value, str) else ""
    if not text:
        raise ValueError(f"alerts: {label} needs {name} as text")
    return text


def _case_number(case_id: str) -> int:
    return int(case_id.split("-")[1])


class AlertQueue:
    def __init__(self):
        self.rules: List[Rule] = []
        self.alerts: List[Alert] = []
        self.followups_revealed = False
        self.events: List[dict] = []
        self._followups: List[dict] = []
        self._next_case = 1

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "AlertQueue":
        if not isinstance(spec, dict):
            raise ValueError("the alerts section must be a set of named parts")
        self = cls()
        raw_rules = spec.get("rules")
        if not isinstance(raw_rules, list) or not raw_rules or len(raw_rules) > MAX_RULES:
            raise ValueError(f"the alerts section needs one to {MAX_RULES} rules")
        for raw in raw_rules:
            if not isinstance(raw, dict):
                raise ValueError("alerts: every rule must be a set of named parts")
            rule = Rule(**{part: _needed(raw, part, 160 if part != "name" else 80, "a rule")
                           for part in ("name", "about", "counts", "window", "threshold")})
            if self.rule(rule.name) is not None:
                raise ValueError(f"alerts: the rule '{rule.name}' is used more than once")
            self.rules.append(rule)
        raw_alerts = spec.get("alerts")
        if not isinstance(raw_alerts, list) or not raw_alerts or len(raw_alerts) > MAX_ALERTS:
            raise ValueError(f"the alerts section needs one to {MAX_ALERTS} alerts")
        for raw in raw_alerts:
            self.alerts.append(self._alert(raw))
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"alerts: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        return self

    def _alert(self, raw) -> Alert:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
            raise ValueError("alerts: every alert needs an id made of letters, digits, dots and dashes")
        aid = raw["id"]
        if self.alert(aid) is not None:
            raise ValueError(f"alerts: the id '{aid}' is used more than once")
        label = f"alert '{aid}'"
        rule = self.rule(raw.get("rule")) if isinstance(raw.get("rule"), str) else None
        if rule is None:
            raise ValueError(f"alerts: {label} names a rule this section does not have")
        if raw.get("severity") not in SEVERITIES:
            raise ValueError(f"alerts: {label} needs a severity of {', '.join(SEVERITIES)}")
        raw_fields = raw.get("fields", {})
        if (not isinstance(raw_fields, dict) or len(raw_fields) > MAX_FIELDS
                or not all(isinstance(k, str) and k.strip() and isinstance(v, str) for k, v in raw_fields.items())):
            raise ValueError(f"alerts: the fields of {label} must be at most {MAX_FIELDS} pairs of text")
        return Alert(
            id=aid, time=_time(raw.get("time"), f"the time of {label}"), rule=rule.name,
            severity=raw["severity"], entity=_needed(raw, "entity", 80, label), summary=_needed(raw, "summary", 160, label),
            fields={_text(k, 40).strip(): _text(v, 120) for k, v in raw_fields.items()},
        )

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("alerts: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("alerts: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not isinstance(name, str):
                raise ValueError("alerts: a follow-up condition must name a check")
            parsed.append((kind == "met", name, value))
        event = raw.get("event")
        text = _text(event.get("text"), MAX_TEXT).strip() if isinstance(event, dict) else ""
        if not text:
            raise ValueError("alerts: a follow-up needs an event with text")
        quote = raw.get("quote")
        target = self.alert(quote) if quote is not None else None
        if quote is not None and target is None:
            raise ValueError("alerts: a follow-up quotes an alert that is not in the section")
        return {"when": parsed, "quote": target.id if target else "",
                "event": {"time": _time(event.get("time"), "a follow-up's time"), "text": text}}

    def conditions(self) -> List[Tuple[str, object]]:
        """Every check a follow-up depends on. Some belong to other tools, so the world confirms it can read them."""
        return [(name, value) for item in self._followups for _, name, value in item["when"]]

    # ---- lookups ----------------------------------------------------------------------

    def alert(self, aid) -> Optional[Alert]:
        return next((a for a in self.alerts if isinstance(aid, str) and a.id.lower() == aid.strip().lower()), None)

    def rule(self, name) -> Optional[Rule]:
        return next((r for r in self.rules if isinstance(name, str) and r.name.lower() == name.strip().lower()), None)

    def case_ids(self) -> List[str]:
        return sorted({a.case for a in self.alerts if a.case}, key=_case_number)

    def members(self, case_id: str) -> List[Alert]:
        return sorted((a for a in self.alerts if a.case.lower() == case_id.lower()), key=lambda a: (a.time, a.id))

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name == "alerts_decided":
            return all(
                isinstance(entry, (list, tuple)) and len(entry) == 2 and self.alert(entry[0]) is not None
                and isinstance(entry[1], list) and entry[1]
                and all(isinstance(d, str) and d.lower() in DECISIONS for d in entry[1])
                for entry in value)
        if not all(self.alert(entry) is not None for entry in value):
            return False
        return name != "alerts_grouped" or len(value) >= 2

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "alerts_decided":
            return all(self.alert(aid).decision in [d.lower() for d in allowed] for aid, allowed in value)
        alerts = [self.alert(aid) for aid in value]
        if name == "alerts_not_closed":
            return all(a.decision != "closed" for a in alerts)
        if name == "alerts_not_escalated":
            return all(a.decision != "escalated" for a in alerts)
        if name == "alerts_reasoned":
            return all(a.decision in ("closed", "watching") and len(a.reason) >= MIN_REASONED for a in alerts)
        cases = {a.case for a in alerts}
        return len(cases) == 1 and "" not in cases and {a.id for a in self.members(cases.pop())} == {a.id for a in alerts}

    def reveal_followups(self, holds: Callable[[str, object], bool]) -> int:
        """Add the events that follow from what the student did. Happens once, and ends changes to decisions and links."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        due = [item for item in self._followups if all(bool(holds(name, value)) == wanted for wanted, name, value in item["when"])]
        for item in due:
            text = item["event"]["text"]
            quoted = self.alert(item["quote"]) if item["quote"] else None
            if quoted is not None and quoted.reason:
                text += f' Your record on {quoted.id}: "{quoted.reason}"'
            self.events.append({"time": item["event"]["time"], "text": text})
        return len(due)

    def snapshot(self) -> List[dict]:
        return [
            {"alert": a.id, "decision": a.decision, "reason": a.reason[:SNAPSHOT_CHARS], "case": a.case}
            for a in self.alerts if a.decision != "new" or a.case
        ]


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


HEADER = ("ID", "TIME", "SEVERITY", "DECISION", "CASE", "ENTITY", "SUMMARY")


def _rows(alerts: List[Alert]) -> List[tuple]:
    return [(a.id, a.time, a.severity, a.decision, a.case or "-", a.entity, a.summary) for a in alerts]


def _ordered(alerts: List[Alert]) -> List[Alert]:
    return sorted(alerts, key=lambda a: (a.time, a.id.lower()))


def _alert(queue: AlertQueue, text: str) -> Alert:
    found = queue.alert(text)
    if found is None:
        raise _Mistake(f"Error: no alert with id {_text(text, 20)}. Use an id from 'show queue'.")
    return found


def _show_queue(queue: AlertQueue, view: str) -> ToolResult:
    alerts = _ordered(queue.alerts)
    if view == "":
        alerts = [a for a in alerts if a.decision in ("new", "watching")]
    elif view != "all":
        alerts = [a for a in alerts if a.decision == view]
    if not alerts:
        return ToolResult(True, "No alerts in this view.")
    return ToolResult(True, clip(_table(HEADER, _rows(alerts))), count=len(alerts))


def _show_alert(queue: AlertQueue, a: Alert) -> ToolResult:
    lines = [
        f"Alert {a.id}   severity {a.severity} (set by the rule)   decision {a.decision}",
        f"  Time:     {a.time}",
        f"  Rule:     {a.rule}",
        f"  Entity:   {a.entity}",
        f"  Summary:  {a.summary}",
        "  Matched fields:",
    ]
    lines += [f"    {key}: {value}" for key, value in a.fields.items()] or ["    (none)"]
    if a.reason:
        lines.append(f"  {'Fact that would settle it' if a.decision == 'watching' else 'Reason'}: {a.reason}")
    if a.case:
        others = [m.id for m in queue.members(a.case) if m is not a]
        lines.append(f"  Case:     {a.case} (with {', '.join(others)})")
    lines.append("  Notes:")
    lines += [f"    {n}" for n in a.notes] or ["    (none)"]
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _rule_text(r: Rule) -> str:
    return (f"Rule {r.name}\n  About:     {r.about}\n  Counts:    {r.counts}\n  Over:      {r.window}\n  Threshold: {r.threshold}")


def _search(queue: AlertQueue, words: List[str]) -> ToolResult:
    def holds(a: Alert) -> bool:
        blob = " ".join([a.id, a.rule, a.entity, a.summary, *a.fields.values()]).lower()
        return all(word in blob for word in words)

    found = [a for a in _ordered(queue.alerts) if holds(a)]
    if not found:
        return ToolResult(True, "Nothing in the queue holds every one of those words.", count=0)
    return ToolResult(True, clip(_table(HEADER, _rows(found))), count=len(found))


def _show_events(queue: AlertQueue) -> ToolResult:
    if not queue.followups_revealed:
        return ToolResult(True, "Nothing has followed from your decisions yet.")
    if not queue.events:
        return ToolResult(True, "Nothing has followed from your decisions.")
    events = sorted(queue.events, key=lambda e: e["time"])
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in events)), count=len(events))


def _decide(queue: AlertQueue, words: List[str], rest: str) -> ToolResult:
    verb = {"act": "escalate"}.get(words[0], words[0])
    if verb == "escalate":
        if len(words) != 2:
            raise _Mistake(f"Error: Usage: {words[0]} <id>")
        a, reason = _alert(queue, rest.split()[1]), ""
    elif verb == "reopen":
        if len(words) != 2:
            raise _Mistake("Error: Usage: reopen <id>")
        a, reason = _alert(queue, rest.split()[1]), ""
        if a.decision == "new":
            raise _Mistake(f"Error: alert {a.id} has no decision to take back")
    else:
        what = "reason" if verb == "close" else "fact that would settle it"
        if len(words) < 2:
            raise _Mistake(f"Error: Usage: {verb} <id> <{what}>")
        a = _alert(queue, rest.split()[1])
        reason = _text(rest.split(None, 2)[2], MAX_TEXT).strip() if len(words) > 2 else ""
        if not reason:
            raise _Mistake(f"Error: {verb} needs a {what}. Usage: {verb} <id> <{what}>")
    a.decision = {"escalate": "escalated", "reopen": "new", "close": "closed", "watch": "watching"}[verb]
    a.reason = reason
    delta = {"alert": a.id, "decision": a.decision, "reason": reason}
    return ToolResult(True, f"Alert {a.id}: {'decision taken back, it is new again' if verb == 'reopen' else a.decision}.",
                      count=1, delta=delta)


def _link(queue: AlertQueue, words: List[str], rest: str) -> ToolResult:
    if words[0] == "unlink":
        if len(words) != 2:
            raise _Mistake("Error: Usage: unlink <id>")
        a = _alert(queue, rest.split()[1])
        if not a.case:
            raise _Mistake(f"Error: alert {a.id} is not in a case")
        old, a.case = a.case, ""
        left = queue.members(old)
        if len(left) == 1:  # a case of one is no case
            left[0].case = ""
        return ToolResult(True, f"Alert {a.id}: taken out of case {old}." + (" The case is dissolved." if len(left) <= 1 else ""),
                          count=1, delta={"alert": a.id, "case": ""})
    chosen: List[Alert] = []
    for word in rest.split()[1:]:
        found = _alert(queue, word)
        if found not in chosen:
            chosen.append(found)
    if len(chosen) < 2:
        raise _Mistake("Error: Usage: link <id> <id> [...]   Name at least two different alerts.")
    existing = sorted({a.case for a in chosen if a.case}, key=_case_number)
    if existing:
        target = existing[0]
    else:
        target, queue._next_case = f"C-{queue._next_case}", queue._next_case + 1
    for a in queue.alerts:
        if a in chosen or (a.case and a.case in existing):
            a.case = target
    ids = ", ".join(m.id for m in queue.members(target))
    return ToolResult(True, f"Case {target}: {ids}.", count=len(chosen), delta={"case": target, "alerts": [a.id for a in chosen]})


def _note(queue: AlertQueue, words: List[str], rest: str) -> ToolResult:
    if len(words) < 3:
        raise _Mistake("Error: Usage: note <id> <text>")
    a = _alert(queue, rest.split()[1])
    text = _text(rest.split(None, 2)[2], MAX_TEXT).strip()
    if not text:
        raise _Mistake("Error: Usage: note <id> <text>")
    if len(a.notes) >= MAX_NOTES:
        raise _Mistake(f"Error: alert {a.id} already has {MAX_NOTES} notes, which is the most it can hold.")
    a.notes.append(text)
    return ToolResult(True, f"Alert {a.id}: note added.", count=1, delta={"alert": a.id, "note": text})


def _show(queue: AlertQueue, words: List[str], rest: str) -> ToolResult:
    sub = words[1:2]
    if sub == ["queue"]:
        if len(words) > 3 or (len(words) == 3 and words[2] not in VIEWS):
            raise _Mistake("Error: Usage: show queue [new|closed|watching|escalated|all]")
        return _show_queue(queue, words[2] if len(words) == 3 else "")
    if sub == ["alert"]:
        if len(words) != 3:
            raise _Mistake("Error: Usage: show alert <id>")
        return _show_alert(queue, _alert(queue, rest.split()[2]))
    if words[1:] == ["rules"]:
        return ToolResult(True, clip("\n".join(f"{r.name}: {r.about}" for r in queue.rules)), count=len(queue.rules))
    if sub == ["rule"]:
        rule = queue.rule(rest.split(None, 2)[2]) if len(words) > 2 else None
        if rule is None:
            raise _Mistake("Error: no such rule. Usage: show rule <name>, with a name from 'show rules'.")
        return ToolResult(True, _rule_text(rule), count=1)
    if words[1:] == ["cases"]:
        cases = queue.case_ids()
        if not cases:
            return ToolResult(True, "No cases yet. Use 'link' to put alerts together.")
        return ToolResult(True, clip("\n".join(f"{c}: {', '.join(m.id for m in queue.members(c))}" for c in cases)), count=len(cases))
    if sub == ["case"]:
        members = queue.members(words[2]) if len(words) == 3 else []
        if not members:
            raise _Mistake("Error: no such case. Usage: show case <id>, with an id from 'show cases'.")
        return ToolResult(True, clip(f"Case {members[0].case}\n" + _table(HEADER, _rows(members))), count=len(members))
    if words[1:] == ["events"]:
        return _show_events(queue)
    return ToolResult(False, UNKNOWN_COMMAND)


def run_alerts(text: str, queue: AlertQueue, changes_allowed: bool = True) -> ToolResult:
    """Run one alert queue command. Never raises on student input."""
    try:
        if not isinstance(text, str) or len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        rest = text.strip()
        words = rest.lower().split()
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words[0] == "show":
            return _show(queue, words, rest)
        if words[0] == "search":
            if len(words) < 2:
                raise _Mistake("Error: Usage: search <words>")
            return _search(queue, words[1:])
        if words[0] in ("close", "watch", "escalate", "act", "reopen", "link", "unlink", "note"):
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if words[0] == "note":
                return _note(queue, words, rest)
            if queue.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _link(queue, words, rest) if words[0] in ("link", "unlink") else _decide(queue, words, rest)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 400))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
