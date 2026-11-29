"""A simulated help-desk ticket queue.

The world file lists the tickets, the support groups, the categories and the
organisation's own knowledge articles. A student reads the queue, sets priority
and category, assigns tickets to a group, links tickets that are one problem,
writes work notes, replies to the requester and resolves. The queue shows what
was reported and never says how a ticket should be handled. Everything here is
deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple
import re

from core.lab.network import ToolResult, _text, clip

MAX_TICKETS = 300
MAX_ARTICLES = 60
MAX_GROUPS = 40
MAX_CATEGORIES = 40
MAX_FOLLOWUPS = 30
MAX_COMMENTS = 50  # per ticket, in a world file
MAX_ENTRIES = 30  # notes and replies a student may add to one ticket
MAX_TEXT = 800
MAX_COMMAND_CHARS = 900
MIN_RESOLUTION = 10
MIN_NOTED = 40
SNAPSHOT_CHARS = 800
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,19}")
LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 &/._-]{0,39}")
PRIORITIES = ("p1", "p2", "p3", "p4")
STATUSES = ("new", "open", "pending", "resolved")
CHANNELS = ("phone", "email", "portal", "walk-up", "chat", "")
VALUE_CHECKS = ("tickets_priority", "tickets_category", "tickets_assigned")
LIST_CHECKS = ("tickets_resolved", "tickets_not_resolved", "tickets_noted", "tickets_replied", "tickets_not_replied")
CHECKS = VALUE_CHECKS + ("tickets_grouped",) + LIST_CHECKS

HELP_TEXT = (
    "Ticket queue commands:\n"
    "  show queue [mine|unassigned|all]   open tickets, oldest first; 'all' adds resolved ones\n"
    "  show ticket <id>                   one ticket in full: what was reported, the conversation, the work notes\n"
    "  search <words>                     tickets and knowledge articles that hold every word\n"
    "  show kb                            the organisation's knowledge articles\n"
    "  show article <id>                  one article in full\n"
    "  show groups    show categories     the support groups, and the categories a ticket can have\n"
    "  set priority <id> <p1|p2|p3|p4>    p1 is the most urgent\n"
    "  set category <id> <category>\n"
    "  assign <id> <group>                hand the ticket to a support group\n"
    "  link <id> <parent id>              mark a ticket as part of the same problem as another\n"
    "  unlink <id>\n"
    "  note <id> <text>                   a work note: what you found and what you did. The requester does not see it\n"
    "  reply <id> <text>                  a message to the requester\n"
    "  resolve <id> <text>                close the ticket, with what fixed it\n"
    "  reopen <id>\n"
    "  help\n"
    "The queue shows what people reported. How each ticket should be handled is your decision."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: the ticket queue is read-only now."
ACTED_ON = ("Error: the teams have already acted on how this queue was prioritised, categorised, assigned and linked. "
            "You can still add notes, reply, resolve and reopen.")


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Ticket:
    id: str
    opened: str
    requester: str
    subject: str
    description: str = ""
    contact: str = ""
    department: str = ""
    site: str = ""
    channel: str = ""
    priority: str = ""
    category: str = ""
    status: str = "new"
    group: str = ""
    assignee: str = ""
    linked_to: str = ""
    comments: List[dict] = field(default_factory=list)  # {"time", "from", "text", "new"}
    notes: List[dict] = field(default_factory=list)  # {"time", "by", "text"}
    my_notes: List[str] = field(default_factory=list)  # what the student wrote, for the instructor
    my_replies: List[str] = field(default_factory=list)
    changed: bool = False


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"tickets: {label} must look like 2026-11-16 08:40:00") from None
    return value


def _labels(spec: dict, name: str, most: int) -> List[str]:
    raw = spec.get(name)
    if (not isinstance(raw, list) or not raw or len(raw) > most
            or not all(isinstance(item, str) and LABEL_RE.fullmatch(item) and item == item.strip() for item in raw)
            or len({item.lower() for item in raw}) != len(raw)):
        raise ValueError(f"tickets: {name} must be a list of one to {most} short names, each used once")
    return list(raw)


def _one_of(value, options: List[str]) -> Optional[str]:
    """The option as it is written in the world file, whatever case it was typed in."""
    return next((o for o in options if isinstance(value, str) and o.lower() == value.strip().lower()), None)


def _entries(value, label: str, who: str) -> List[dict]:
    if not isinstance(value, list) or len(value) > MAX_COMMENTS or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"tickets: {label} must be a list of at most {MAX_COMMENTS} entries")
    out = []
    for item in value:
        text, author = _text(item.get("text"), MAX_TEXT), _text(item.get(who), 60)
        if not text.strip() or not author.strip():
            raise ValueError(f"tickets: every entry in {label} needs text and a name")
        out.append({"time": _time(item.get("time"), f"a time in {label}"), who: author, "text": text})
    return out


class TicketQueue:
    def __init__(self, now: str, me: str, my_group: str, groups: List[str], categories: List[str]):
        self.now = now
        self.me = me
        self.my_group = my_group
        self.groups = groups
        self.categories = categories
        self.articles: List[dict] = []
        self.tickets: List[Ticket] = []
        self.followups_revealed = False
        self._followups: List[dict] = []

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "TicketQueue":
        if not isinstance(spec, dict):
            raise ValueError("the tickets section must be a set of named parts")
        groups = _labels(spec, "groups", MAX_GROUPS)
        categories = _labels(spec, "categories", MAX_CATEGORIES)
        my_group = _one_of(spec.get("my_group"), groups)
        if my_group is None:
            raise ValueError("tickets: my_group must be one of the groups")
        self = cls(_time(spec.get("now"), "now"), _text(spec.get("me"), 40).strip() or "you", my_group, groups, categories)
        raw_kb = spec.get("kb", [])
        if not isinstance(raw_kb, list) or len(raw_kb) > MAX_ARTICLES:
            raise ValueError(f"tickets: kb must be a list of at most {MAX_ARTICLES} articles")
        for raw in raw_kb:
            if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
                raise ValueError("tickets: every article needs an id made of letters, digits and dashes")
            title, text = _text(raw.get("title"), 100).strip(), _text(raw.get("text"), 3000).strip()
            if not title or not text or self.article(raw["id"]) is not None:
                raise ValueError(f"tickets: article '{raw['id']}' needs a title and text, and an id used once")
            self.articles.append({"id": raw["id"].upper(), "title": title, "text": text})
        raw_tickets = spec.get("tickets")
        if not isinstance(raw_tickets, list) or not raw_tickets or len(raw_tickets) > MAX_TICKETS:
            raise ValueError(f"the tickets section needs one to {MAX_TICKETS} tickets")
        for raw in raw_tickets:
            self.tickets.append(self._ticket(raw))
        for t in self.tickets:
            parent = self.ticket(t.linked_to) if t.linked_to else None
            if t.linked_to and (parent is None or parent is t or parent.linked_to):
                raise ValueError(f"tickets: ticket '{t.id}' is linked to a ticket that is not in the section, or to a linked ticket")
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"tickets: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        return self

    def _ticket(self, raw) -> Ticket:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
            raise ValueError("tickets: every ticket needs an id made of letters, digits and dashes")
        tid = raw["id"].upper()
        if self.ticket(tid) is not None:
            raise ValueError(f"tickets: the id '{tid}' is used more than once")
        subject, requester = _text(raw.get("subject"), 120).strip(), _text(raw.get("requester"), 60).strip()
        if not subject or not requester:
            raise ValueError(f"tickets: ticket '{tid}' needs a subject and a requester")
        priority, status, channel = raw.get("priority", ""), raw.get("status", "new"), raw.get("channel", "")
        category = _one_of(raw.get("category"), self.categories) if raw.get("category") else ""
        group = _one_of(raw.get("group"), self.groups) if raw.get("group") else ""
        if priority not in PRIORITIES + ("",) or status not in STATUSES or channel not in CHANNELS or category is None or group is None:
            raise ValueError(f"tickets: ticket '{tid}' has a priority, status, channel, category or group this section does not have")
        linked = raw.get("linked_to") or ""
        if not isinstance(linked, str) or (linked and not ID_RE.fullmatch(linked)):
            raise ValueError(f"tickets: ticket '{tid}': linked_to must be a ticket id")
        return Ticket(
            id=tid, opened=_time(raw.get("opened"), f"ticket '{tid}': opened"), requester=requester, subject=subject,
            description=_text(raw.get("description"), 2000), contact=_text(raw.get("contact"), 80),
            department=_text(raw.get("department"), 60), site=_text(raw.get("site"), 60), channel=channel, priority=priority,
            category=category, status=status, group=group, assignee=_text(raw.get("assignee"), 40).strip(), linked_to=linked.upper(),
            comments=_entries(raw.get("comments", []), f"the comments of ticket '{tid}'", "from"),
            notes=_entries(raw.get("notes", []), f"the notes of ticket '{tid}'", "by"),
        )

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("tickets: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("tickets: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not isinstance(name, str):
                raise ValueError("tickets: a follow-up condition must name a check")
            parsed.append((kind == "met", name, value))
        target = self.ticket(raw.get("ticket"))
        text, author = _text(raw.get("text"), MAX_TEXT), _text(raw.get("from"), 60).strip()
        if target is None or not text.strip() or not author:
            raise ValueError("tickets: a follow-up needs a ticket in the section, a name and text")
        return {"when": parsed, "ticket": target.id, "reopen": raw.get("reopen") is True,
                "comment": {"time": _time(raw.get("time"), "a follow-up's time"), "from": author, "text": text, "new": True}}

    def conditions(self) -> List[Tuple[str, object]]:
        """Every check a follow-up depends on. Some belong to other tools, so the world confirms it can read them."""
        return [(name, value) for item in self._followups for _, name, value in item["when"]]

    # ---- lookups ----------------------------------------------------------------------

    def ticket(self, tid) -> Optional[Ticket]:
        return next((t for t in self.tickets if isinstance(tid, str) and t.id == tid.upper()), None)

    def article(self, aid) -> Optional[dict]:
        return next((a for a in self.articles if isinstance(aid, str) and a["id"] == aid.upper()), None)

    def _root(self, t: Ticket) -> Ticket:
        return self.ticket(t.linked_to) or t if t.linked_to else t

    def children(self, t: Ticket) -> List[Ticket]:
        return [c for c in self.tickets if c.linked_to == t.id]

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in LIST_CHECKS:
            return all(self.ticket(entry) is not None for entry in value)
        if name == "tickets_grouped":
            return all(isinstance(entry, (list, tuple)) and len(entry) >= 2 and all(self.ticket(t) is not None for t in entry)
                       for entry in value)
        options = {"tickets_priority": list(PRIORITIES), "tickets_category": self.categories, "tickets_assigned": self.groups}[name]
        return all(
            isinstance(entry, (list, tuple)) and len(entry) == 2 and self.ticket(entry[0]) is not None
            and isinstance(entry[1], list) and entry[1] and all(_one_of(v, options) is not None for v in entry[1])
            for entry in value)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "tickets_grouped":  # the listed tickets, and no others, are linked around one parent
            def exact(entry) -> bool:
                roots = {self._root(self.ticket(t)).id for t in entry}
                together = {t.id for t in self.tickets if self._root(t).id in roots}
                return len(roots) == 1 and together == {self.ticket(t).id for t in entry}
            return all(exact(entry) for entry in value)
        if name in VALUE_CHECKS:
            read = {"tickets_priority": lambda t: t.priority, "tickets_category": lambda t: t.category,
                    "tickets_assigned": lambda t: t.group}[name]
            # A linked ticket follows its parent: the parent is where priority, category and group are set.
            return all(read(self._root(self.ticket(tid))).lower() in [v.strip().lower() for v in allowed] for tid, allowed in value)
        test = {"tickets_resolved": lambda t: t.status == "resolved", "tickets_not_resolved": lambda t: t.status != "resolved",
                "tickets_noted": lambda t: sum(len(n) for n in t.my_notes) >= MIN_NOTED,
                "tickets_replied": lambda t: bool(t.my_replies), "tickets_not_replied": lambda t: not t.my_replies}[name]
        return all(test(self.ticket(tid)) for tid in value)

    def reveal_followups(self, holds: Callable[[str, object], bool]) -> int:
        """Add the replies that follow from what the student did. Happens once, and ends triage changes."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        due = [item for item in self._followups if all(bool(holds(name, value)) == wanted for wanted, name, value in item["when"])]
        for item in due:
            target = self.ticket(item["ticket"])
            target.comments.append(dict(item["comment"]))
            if item["reopen"] and target.status == "resolved":
                target.status = "open"
        return len(due)

    def snapshot(self) -> List[dict]:
        return [
            {"ticket": t.id, "priority": t.priority, "category": t.category, "group": t.group, "status": t.status,
             "linked_to": t.linked_to, "notes": " | ".join(t.my_notes)[:SNAPSHOT_CHARS], "replies": " | ".join(t.my_replies)[:SNAPSHOT_CHARS]}
            for t in self.tickets if t.changed
        ]


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _ticket(queue: TicketQueue, text: str) -> Ticket:
    found = queue.ticket(text)
    if found is None:
        raise _Mistake(f"Error: no ticket with id {text[:20]}. Use an id from 'show queue'.")
    return found


def _rows(tickets: List[Ticket]) -> List[tuple]:
    return [(t.id, t.opened, t.priority or "-", t.status, t.group or "-", t.assignee or "-", t.category or "-", t.requester, t.subject)
            for t in tickets]


HEADER = ("ID", "OPENED", "PRI", "STATUS", "GROUP", "ASSIGNEE", "CATEGORY", "REQUESTER", "SUBJECT")


def _show_queue(queue: TicketQueue, view: str) -> ToolResult:
    tickets = sorted(queue.tickets, key=lambda t: (t.opened, t.id))
    if view != "all":
        tickets = [t for t in tickets if t.status != "resolved"]
    if view == "mine":
        tickets = [t for t in tickets if t.assignee.lower() == queue.me.lower()]
    if view == "unassigned":
        tickets = [t for t in tickets if not t.assignee]
    if not tickets:
        return ToolResult(True, "No tickets in this view.")
    text = _table(HEADER, _rows(tickets))
    fresh = [t.id for t in tickets if any(c.get("new") for c in t.comments)]
    if fresh:
        text += f"\nTickets with new replies: {', '.join(fresh)}"
    return ToolResult(True, clip(text), count=len(tickets))


def _show_ticket(queue: TicketQueue, t: Ticket) -> ToolResult:
    who = t.requester + (f" ({', '.join(part for part in (t.department, t.site) if part)})" if t.department or t.site else "")
    lines = [
        f"Ticket {t.id}   [{t.status}]   priority {t.priority or '(not set)'}   category {t.category or '(not set)'}",
        f"  Opened:     {t.opened}" + (f" by {t.channel}" if t.channel else ""),
        f"  Requester:  {who}" + (f"   {t.contact}" if t.contact else ""),
        f"  Group:      {t.group or '(none)'}   Assignee: {t.assignee or '(nobody)'}",
    ]
    children = queue.children(t)
    if t.linked_to:
        lines.append(f"  Linked to:  {t.linked_to} (treated as the same problem)")
    if children:
        lines.append(f"  Linked here: {', '.join(c.id for c in children)}")
    lines += [f"  Subject:    {t.subject}", "  Description:", f"    {t.description or '(none)'}", "  Conversation:"]
    lines += [f"    {c['time']}  {c['from']}{' (new)' if c.get('new') else ''}: {c['text']}" for c in t.comments] or ["    (nothing yet)"]
    lines.append("  Work notes (the requester does not see these):")
    lines += [f"    {n['time']}  {n['by']}: {n['text']}" for n in t.notes] or ["    (none)"]
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _search(queue: TicketQueue, words: List[str]) -> ToolResult:
    def holds(*texts: str) -> bool:
        blob = " ".join(texts).lower()
        return all(word in blob for word in words)

    tickets = [t for t in sorted(queue.tickets, key=lambda t: (t.opened, t.id))
               if holds(t.id, t.subject, t.description, t.requester, t.site, t.department, *(c["text"] for c in t.comments))]
    articles = [a for a in queue.articles if holds(a["id"], a["title"], a["text"])]
    if not tickets and not articles:
        return ToolResult(True, "Nothing in the queue or the knowledge articles holds every one of those words.")
    parts = []
    if tickets:
        parts.append(_table(HEADER, _rows(tickets)))
    if articles:
        parts.append("Knowledge articles:\n" + "\n".join(f"  {a['id']}  {a['title']}" for a in articles))
    return ToolResult(True, clip("\n".join(parts)), count=len(tickets) + len(articles))


def _write(queue: TicketQueue, t: Ticket, text: str, usage: str, least: int = 1) -> str:
    text = _text(text, MAX_TEXT).strip()
    if len(text) < least:
        raise _Mistake(f"Error: Usage: {usage}" + (f"   The text must be at least {least} characters." if least > 1 else ""))
    if least == 1 and len(t.my_notes) + len(t.my_replies) >= MAX_ENTRIES:  # a full ticket can still be resolved
        raise _Mistake(f"Error: ticket {t.id} already has {MAX_ENTRIES} notes and replies from you, which is the most it can hold.")
    return text


def _triage(queue: TicketQueue, words: List[str], rest: str) -> ToolResult:
    """Priority, category, assignment and links: the decisions other teams act on."""
    verb = words[0]
    if verb == "set":
        if len(words) < 4 or words[1] not in ("priority", "category"):
            raise _Mistake("Error: Usage: set priority <id> <p1|p2|p3|p4>   or   set category <id> <category>")
        t = _ticket(queue, words[2])
        typed = rest.split(None, 3)[3]
        if words[1] == "priority":
            if typed.lower() not in PRIORITIES:
                raise _Mistake("Error: the priority must be p1, p2, p3 or p4. p1 is the most urgent.")
            t.priority, t.changed = typed.lower(), True
            return ToolResult(True, f"Ticket {t.id}: priority set to {t.priority}.", count=1, delta={"ticket": t.id, "priority": t.priority})
        category = _one_of(typed, queue.categories)
        if category is None:
            raise _Mistake(f"Error: no category named '{typed[:40]}'. See 'show categories'.")
        t.category, t.changed = category, True
        return ToolResult(True, f"Ticket {t.id}: category set to {category}.", count=1, delta={"ticket": t.id, "category": category})
    if verb == "assign":
        if len(words) < 3:
            raise _Mistake("Error: Usage: assign <id> <group>")
        t = _ticket(queue, words[1])
        group = _one_of(rest.split(None, 2)[2], queue.groups)
        if group is None:
            raise _Mistake(f"Error: no group named '{rest.split(None, 2)[2][:40]}'. See 'show groups'.")
        t.group, t.changed = group, True
        t.assignee = t.assignee if group == queue.my_group else ""
        t.status = "open" if t.status == "new" else t.status
        return ToolResult(True, f"Ticket {t.id}: assigned to {group}.", count=1, delta={"ticket": t.id, "group": group})
    if verb == "link":
        if len(words) != 3:
            raise _Mistake("Error: Usage: link <id> <parent id>")
        t, parent = _ticket(queue, words[1]), _ticket(queue, words[2])
        if t is parent:
            raise _Mistake("Error: a ticket cannot be linked to itself")
        if parent.linked_to:
            raise _Mistake(f"Error: {parent.id} is itself linked to {parent.linked_to}. Link to {parent.linked_to} instead.")
        if queue.children(t):
            raise _Mistake(f"Error: other tickets are linked to {t.id}, so it cannot be linked under another ticket. Unlink them first.")
        t.linked_to, t.changed = parent.id, True
        return ToolResult(True, f"Ticket {t.id}: linked to {parent.id}.", count=1, delta={"ticket": t.id, "linked_to": parent.id})
    if len(words) != 2:
        raise _Mistake("Error: Usage: unlink <id>")
    t = _ticket(queue, words[1])
    if not t.linked_to:
        raise _Mistake(f"Error: ticket {t.id} is not linked to another ticket")
    t.linked_to, t.changed = "", True
    return ToolResult(True, f"Ticket {t.id}: no longer linked.", count=1, delta={"ticket": t.id, "linked_to": ""})


def _record(queue: TicketQueue, words: List[str], rest: str) -> ToolResult:
    """Notes, replies, resolving and reopening: the technician's own record of the work."""
    verb = words[0]
    if len(words) < 2:
        raise _Mistake(f"Error: Usage: {verb} <id>" + ("" if verb == "reopen" else " <text>"))
    t = _ticket(queue, words[1])
    typed = rest.split(None, 2)[2] if len(words) > 2 else ""
    if verb == "reopen":
        if len(words) != 2:
            raise _Mistake("Error: Usage: reopen <id>")
        if t.status != "resolved":
            raise _Mistake(f"Error: ticket {t.id} is not resolved")
        t.status, t.changed = "open", True
        return ToolResult(True, f"Ticket {t.id}: reopened.", count=1, delta={"ticket": t.id, "status": "open"})
    if verb == "note":
        text = _write(queue, t, typed, "note <id> <text>")
        t.notes.append({"time": queue.now, "by": queue.me, "text": text})
        t.my_notes.append(text)
        t.changed = True
        return ToolResult(True, f"Ticket {t.id}: work note added.", count=1, delta={"ticket": t.id, "note": text})
    if verb == "reply":
        text = _write(queue, t, typed, "reply <id> <text>")
        t.comments.append({"time": queue.now, "from": f"{queue.me} (reply)", "text": text})
        t.my_replies.append(text)
        t.changed = True
        return ToolResult(True, f"Ticket {t.id}: reply sent to {t.requester}.", count=1, delta={"ticket": t.id, "reply": text})
    if t.status == "resolved":
        raise _Mistake(f"Error: ticket {t.id} is already resolved")
    text = _write(queue, t, typed, "resolve <id> <what fixed it>", MIN_RESOLUTION)
    t.notes.append({"time": queue.now, "by": queue.me, "text": f"Resolution: {text}"})
    t.my_notes.append(text)
    t.status, t.changed = "resolved", True
    return ToolResult(True, f"Ticket {t.id}: resolved.", count=1, delta={"ticket": t.id, "status": "resolved", "resolution": text})


def run_tickets(text: str, queue: TicketQueue, changes_allowed: bool = True) -> ToolResult:
    """Run one ticket queue command. Never raises on student input."""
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
            if words[1:2] == ["queue"] and len(words) in (2, 3) and (len(words) == 2 or words[2] in ("mine", "unassigned", "all")):
                return _show_queue(queue, words[2] if len(words) == 3 else "open")
            if words[1:2] == ["queue"]:
                raise _Mistake("Error: Usage: show queue [mine|unassigned|all]")
            if words[1:2] == ["ticket"]:
                if len(words) != 3:
                    raise _Mistake("Error: Usage: show ticket <id>")
                return _show_ticket(queue, _ticket(queue, words[2]))
            if words[1:] == ["kb"]:
                if not queue.articles:
                    return ToolResult(True, "There are no knowledge articles.")
                return ToolResult(True, clip("\n".join(f"{a['id']}  {a['title']}" for a in queue.articles)), count=len(queue.articles))
            if words[1:2] == ["article"]:
                article = queue.article(words[2]) if len(words) == 3 else None
                if article is None:
                    raise _Mistake("Error: no such article. Usage: show article <id>, with an id from 'show kb'.")
                return ToolResult(True, clip(f"{article['id']}  {article['title']}\n\n{article['text']}"), count=1)
            if words[1:] == ["groups"]:
                return ToolResult(True, "Support groups:\n" + "\n".join(
                    f"  {g}" + ("   (your group)" if g == queue.my_group else "") for g in queue.groups), count=len(queue.groups))
            if words[1:] == ["categories"]:
                return ToolResult(True, "Categories:\n" + "\n".join(f"  {c}" for c in queue.categories), count=len(queue.categories))
            return ToolResult(False, UNKNOWN_COMMAND)
        if words[0] == "search":
            if len(words) < 2:
                raise _Mistake("Error: Usage: search <words>")
            return _search(queue, words[1:])
        if words[0] in ("set", "assign", "link", "unlink"):
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if queue.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _triage(queue, words, rest)
        if words[0] in ("note", "reply", "resolve", "reopen"):
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _record(queue, words, rest)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 400))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
