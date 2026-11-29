"""A simulated mail console with a header analyzer.

The world file holds messages with their full headers, and what a lookup of a
domain or an address would return. A student reads a message the way its
recipient saw it, then its headers, then blocks senders and quarantines
messages. The console never says a message is fraudulent: SPF, DKIM and DMARC
are printed as they were recorded, and a lookalike domain can pass all three.
Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import re

from core.lab.network import ToolResult, _ip, _text, clip

MAX_MESSAGES = 300
MAX_HOPS = 8
MAX_LOOKUPS = 100
MAX_FOLLOWUPS = 20
MAX_BODY_LINES = 60
MAX_BLOCKED = 100
MAX_COMMAND_CHARS = 400
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,19}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
ADDRESS_RE = re.compile(rf"[a-z0-9._%+-]{{1,64}}@{_LABEL}(?:\.{_LABEL})+")
SPF_RESULTS = ("pass", "fail", "softfail", "neutral", "none")
DKIM_RESULTS = ("pass", "fail", "none")
CHECKS = ("senders_blocked", "senders_not_blocked", "messages_quarantined", "messages_not_quarantined")

HELP_TEXT = (
    "Mail console commands:\n"
    "  list [from <text>]         messages, oldest first; 'from' keeps senders whose name or address holds the text\n"
    "  show <id>                  a message as the person who received it saw it\n"
    "  headers <id>               the full headers, exactly as delivered (the newest Received line is on top)\n"
    "  analyze <id>               the headers taken apart: addresses, path and checks\n"
    "  lookup <domain or IP address>   when a domain was registered and by whom; who owns an IP address\n"
    "  show blocked               the senders this mail system rejects\n"
    "  block sender <address or domain>      unblock sender <address or domain>\n"
    "  quarantine <id>            take a delivered message out of its mailbox      release <id>\n"
    "  help\n"
    "A mail program shows the sender's name, not the address. The address is in the headers."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: blocking and quarantining are locked until the Defend phase. You can read and look things up now."


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Message:
    id: str
    time: str
    mailbox: str
    to: str
    sender: str  # the From address
    from_name: str
    subject: str
    body: str
    reply_to: str = ""
    return_path: str = ""
    message_id: str = ""
    mailer: str = ""
    attachments: List[str] = field(default_factory=list)
    received: List[dict] = field(default_factory=list)  # oldest hop first
    auth: Dict[str, str] = field(default_factory=dict)
    read: bool = True
    status: str = "delivered"  # "delivered" | "quarantined" | "rejected"

    @property
    def domain(self) -> str:
        return self.sender.split("@", 1)[1]

    def state(self) -> str:
        if self.status != "delivered":
            return self.status
        return "read" if self.read else "unread"


def _address(value) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if len(text) <= 254 and ADDRESS_RE.fullmatch(text) else ""


def _domain(value) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if len(text) <= 253 and DOMAIN_RE.fullmatch(text) else ""


def _sender_entry(value) -> str:
    return _address(value) or _domain(value)


def _lines(value) -> str:
    """Body text: line breaks are kept, everything else that is not printable is dropped."""
    if not isinstance(value, str):
        return ""
    return "\n".join(_text(line, 200) for line in value.split("\n")[:MAX_BODY_LINES])


def _message(raw, seen: set) -> Message:
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
        raise ValueError("every mail message needs an id made of letters, digits and dashes")
    mid = raw["id"].upper()
    if mid in seen:
        raise ValueError(f"the mail message id '{mid}' is used more than once")
    seen.add(mid)
    sender = _address(raw.get("from"))
    if not sender:
        raise ValueError(f"mail message '{mid}' needs a valid From address")
    hops = raw.get("received")
    if not isinstance(hops, list) or not 1 <= len(hops) <= MAX_HOPS:
        raise ValueError(f"mail message '{mid}' needs between 1 and {MAX_HOPS} received hops")
    received = []
    for hop in hops:
        if not isinstance(hop, dict) or not _text(hop.get("from"), 80) or not _text(hop.get("by"), 80) \
                or ("ip" in hop and _ip(hop["ip"]) is None):
            raise ValueError(f"mail message '{mid}': every received hop needs 'from' and 'by', and a valid address if it has one")
        received.append({"from": _text(hop["from"], 80), "by": _text(hop["by"], 80), "ip": hop.get("ip", ""),
                         "time": _text(hop.get("time"), 30)})
    auth = raw.get("auth")
    if not isinstance(auth, dict):
        raise ValueError(f"mail message '{mid}' needs an auth entry with its spf, dkim and dmarc results")
    if auth.get("spf") not in SPF_RESULTS:
        raise ValueError(f"mail message '{mid}': spf must be one of {', '.join(SPF_RESULTS)}")
    if auth.get("dkim") not in DKIM_RESULTS or auth.get("dmarc") not in DKIM_RESULTS:
        raise ValueError(f"mail message '{mid}': dkim and dmarc must each be one of {', '.join(DKIM_RESULTS)}")
    domain = sender.split("@", 1)[1]
    attachments = raw.get("attachments", [])
    return Message(
        id=mid, time=_text(raw.get("time"), 30), mailbox=_address(raw.get("mailbox")) or _text(raw.get("mailbox"), 80),
        to=_text(raw.get("to"), 120), sender=sender,
        from_name="".join(ch for ch in _text(raw.get("from_name"), 80) if ch not in '"<>'),
        subject=_text(raw.get("subject"), 150), body=_lines(raw.get("body")), reply_to=_address(raw.get("reply_to")),
        return_path=_address(raw.get("return_path")), message_id=_text(raw.get("message_id"), 120),
        mailer=_text(raw.get("mailer"), 80),
        attachments=[_text(a, 80) for a in attachments[:10]] if isinstance(attachments, list) else [],
        received=received,
        auth={"spf": auth["spf"], "dkim": auth["dkim"], "dmarc": auth["dmarc"],
              "spf_domain": _domain(auth.get("spf_domain")) or domain, "dkim_domain": _domain(auth.get("dkim_domain")) or domain},
        read=raw.get("read", True) is not False,
    )


class Mailbox:
    def __init__(self, org_domains: List[str], messages: List[Message], domains: dict, ips: dict, followups: List[Message]):
        self.org_domains = org_domains
        self.messages = messages
        self.domains = domains
        self.ips = ips
        self.blocked: List[str] = []
        self.followups_revealed = False
        self._followups = followups
        self._arrived: List[Message] = []

    @classmethod
    def from_spec(cls, spec) -> "Mailbox":
        if not isinstance(spec, dict):
            raise ValueError("the mail section must be a set of named parts")
        raw_org = spec.get("org_domains")
        if not isinstance(raw_org, list) or not raw_org or len(raw_org) > 10 or not all(_domain(d) for d in raw_org):
            raise ValueError("the mail section needs org_domains: the organisation's own mail domains")
        raw_messages = spec.get("messages")
        if not isinstance(raw_messages, list) or not raw_messages:
            raise ValueError("the mail section needs at least one message")
        if len(raw_messages) > MAX_MESSAGES:
            raise ValueError(f"the mail section has too many messages (at most {MAX_MESSAGES})")
        seen: set = set()
        messages = [_message(raw, seen) for raw in raw_messages]
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"the mail follow-up list must hold at most {MAX_FOLLOWUPS} messages")
        followups = [_message(raw, seen) for raw in raw_followups]
        raw_domains, raw_ips = spec.get("domains", {}), spec.get("ips", {})
        if not isinstance(raw_domains, dict) or not isinstance(raw_ips, dict) or len(raw_domains) + len(raw_ips) > MAX_LOOKUPS \
                or not all(_domain(name) and isinstance(info, dict) for name, info in raw_domains.items()) \
                or not all(_ip(name) is not None and isinstance(info, dict) for name, info in raw_ips.items()):
            raise ValueError(f"the mail lookup tables must map valid domains and addresses to details (at most {MAX_LOOKUPS})")
        domains = {_domain(name): {key: _text(info.get(key), 160) for key in ("registered", "registrar", "mx", "spf", "note")}
                   for name, info in raw_domains.items()}
        ips = {name: {key: _text(info.get(key), 120) for key in ("rdns", "org", "country")} for name, info in raw_ips.items()}
        return cls([_domain(d) for d in raw_org], messages, domains, ips, followups)

    # ---- lookups ----------------------------------------------------------------------

    def message(self, mid) -> Optional[Message]:
        if not isinstance(mid, str):
            return None
        return next((m for m in self.messages if m.id == mid.upper()), None)

    def is_blocked(self, message: Message) -> bool:
        return message.sender in self.blocked or message.domain in self.blocked

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name.startswith("senders"):
            return all(bool(_sender_entry(entry)) for entry in value)
        return all(self.message(entry) is not None and self.message(entry) not in self._arrived for entry in value)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a containment check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name.startswith("senders"):
            # An entry is a domain or one address. Blocking a domain blocks every address at it; blocking one
            # address does not block its domain, because an attacker can have more than one address there.
            entries = [_sender_entry(entry) for entry in value]
            if name == "senders_blocked":
                return all(self._stops(entry) for entry in entries)
            return not any(self._touches(entry) for entry in entries)
        quarantined = [self.message(entry).status == "quarantined" for entry in value]
        return all(quarantined) if name == "messages_quarantined" else not any(quarantined)

    def _stops(self, entry: str) -> bool:
        """For "blocked": is this sender fully stopped. For "not blocked": is any of its mail stopped."""
        if "@" in entry:
            return entry in self.blocked or entry.split("@", 1)[1] in self.blocked
        return entry in self.blocked

    def _touches(self, entry: str) -> bool:
        return self._stops(entry) or ("@" not in entry and any(b.endswith("@" + entry) for b in self.blocked))

    def reveal_followups(self) -> int:
        """Later mail arrives once. The block list decides whether each message is delivered."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        for message in self._followups:
            message.status = "rejected" if self.is_blocked(message) else "delivered"
            self.messages.append(message)
            self._arrived.append(message)
        return len(self._followups)

    def snapshot(self) -> List[dict]:
        rows = [{"kind": "blocked sender", "value": entry} for entry in self.blocked]
        rows += [{"kind": "quarantined", "value": f"{m.id}: {m.subject} (from {m.sender}, in {m.mailbox})"}
                 for m in self.messages if m.status == "quarantined"]
        rows += [{"kind": "arrived after containment", "value": f"{m.id} from {m.sender}: {m.status}"} for m in self._arrived]
        return rows


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _find(mailbox: Mailbox, text: str) -> Message:
    message = mailbox.message(text)
    if message is None:
        raise _Mistake(f"Error: no message with id {text[:20]}. Use an ID from 'list'.")
    return message


def _list(mailbox: Mailbox, needle: str) -> ToolResult:
    needle = needle.lower()
    messages = [m for m in mailbox.messages if needle in m.from_name.lower() or needle in m.sender]
    if not messages:
        return ToolResult(True, "No messages match.")
    messages.sort(key=lambda m: m.time)
    rows = [(m.id, m.time, m.state(), m.to, m.from_name or m.sender, m.subject) for m in messages]
    return ToolResult(True, clip(_table(("ID", "TIME", "STATE", "TO", "FROM", "SUBJECT"), rows)), count=len(rows))


def _show(message: Message) -> ToolResult:
    lines = [
        f"Message {message.id} ({message.state()}) in the mailbox of {message.mailbox}",
        f"From:    {message.from_name or message.sender}",
        f"To:      {message.to}",
        f"Date:    {message.time}",
        f"Subject: {message.subject}",
    ]
    if message.attachments:
        lines.append(f"Attachments: {', '.join(message.attachments)}")
    lines += ["", message.body]
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _hop(hop: dict) -> str:
    return hop["from"] + (f" ({hop['ip']})" if hop.get("ip") else "")


def _headers(message: Message) -> ToolResult:
    auth = message.auth
    lines = [f"Return-Path: <{message.return_path}>"] if message.return_path else []
    lines += [f"Received: from {_hop(hop)} by {hop['by']}; {hop['time']}" for hop in reversed(message.received)]
    lines.append(
        f"Authentication-Results: {message.received[0]['by']}; spf={auth['spf']} smtp.mailfrom={auth['spf_domain']}; "
        f"dkim={auth['dkim']} header.d={auth['dkim_domain']}; dmarc={auth['dmarc']} header.from={message.domain}"
    )
    lines.append(f'From: "{message.from_name}" <{message.sender}>' if message.from_name else f"From: <{message.sender}>")
    if message.reply_to:
        lines.append(f"Reply-To: <{message.reply_to}>")
    lines += [f"To: {message.to}", f"Subject: {message.subject}", f"Date: {message.time}"]
    if message.message_id:
        lines.append(f"Message-ID: {message.message_id}")
    if message.mailer:
        lines.append(f"X-Mailer: {message.mailer}")
    return ToolResult(True, "\n".join(lines), count=1)


def _analyze(message: Message) -> ToolResult:
    auth = message.auth
    width = max(len(auth["spf_domain"]), len(auth["dkim_domain"]), len(message.domain), 14)
    lines = [
        f"Message {message.id}",
        "Addresses",
        f"  Name shown to the reader:  {message.from_name or '(none)'}",
        f"  From address:              {message.sender}",
        f"  Reply-To:                  {message.reply_to or '(not set: a reply goes to the From address)'}",
        f"  Return-Path:               {message.return_path or '(not set)'}",
        f"  Message-ID:                {message.message_id or '(not set)'}",
        "Path, oldest hop first",
    ]
    lines += [f"  {i}  {_hop(hop)} -> {hop['by']}   {hop['time']}" for i, hop in enumerate(message.received, start=1)]
    lines += [
        f"Checks made by {message.received[0]['by']}",
        "  CHECK  RESULT    DOMAIN CHECKED" + " " * max(2, width - 12) + "WHAT IT ASKS",
        f"  SPF    {auth['spf']:<9} {auth['spf_domain']:<{width}}  May this server send mail for the Return-Path domain?",
        f"  DKIM   {auth['dkim']:<9} {auth['dkim_domain']:<{width}}  Was the message signed by this domain and left unchanged?",
        f"  DMARC  {auth['dmarc']:<9} {message.domain:<{width}}  Do SPF or DKIM agree with the domain in the From address?",
        "Each check is about the domain it names. None of them says who owns that domain.",
    ]
    return ToolResult(True, "\n".join(lines), count=1)


def _lookup(mailbox: Mailbox, text: str) -> ToolResult:
    if _ip(text) is not None:
        info = mailbox.ips.get(text)
        if info is None:
            raise _Mistake(f"Error: no record found for {text}")
        return ToolResult(True, "\n".join([
            f"Address {text}", f"  Reverse name:   {info['rdns'] or '(none)'}", f"  Network owner:  {info['org'] or '(not recorded)'}",
            f"  Country:        {info['country'] or '(not recorded)'}",
        ]), count=1)
    domain = _domain(text.split("@")[-1])  # an email address is looked up by its domain
    if not domain:
        raise _Mistake(f"Error: '{text[:60]}' is not a domain or an IP address. Example: lookup example.org")
    info = mailbox.domains.get(domain)
    if info is None:
        raise _Mistake(f"Error: no record found for {domain}")
    return ToolResult(True, "\n".join([
        f"Domain {domain}", f"  Registered:   {info['registered'] or '(not recorded)'}",
        f"  Registrar:    {info['registrar'] or '(not recorded)'}", f"  Mail server:  {info['mx'] or '(none)'}",
        f"  SPF record:   {info['spf'] or '(none)'}",
    ] + ([f"  Note:         {info['note']}"] if info["note"] else [])), count=1)


def _sender(mailbox: Mailbox, text: str) -> str:
    if _ip(text) is not None:
        raise _Mistake("Error: this mail system blocks by sender address or domain, not by IP address. "
                       "Examples: someone@example.org, example.org")
    entry = _address(text) or _domain(text)
    if not entry:
        raise _Mistake(f"Error: '{text[:60]}' is not an address or a domain. Examples: someone@example.org, example.org")
    return entry


def _block(mailbox: Mailbox, entry: str, block: bool) -> ToolResult:
    if not block:
        if entry not in mailbox.blocked:
            raise _Mistake(f"Error: {entry} is not blocked")
        mailbox.blocked.remove(entry)
        return ToolResult(True, f"Unblocked {entry}.", count=1, delta={"unblocked_sender": entry})
    if entry.split("@")[-1] in mailbox.org_domains:
        raise _Mistake(f"Error: {entry.split('@')[-1]} is your own mail domain and cannot be blocked")
    if entry in mailbox.blocked:
        raise _Mistake(f"Error: {entry} is already blocked")
    if len(mailbox.blocked) >= MAX_BLOCKED:
        raise _Mistake(f"Error: the block list is full ({MAX_BLOCKED} entries)")
    mailbox.blocked.append(entry)
    matched = f"is {entry}" if "@" in entry else f"is at {entry}"
    return ToolResult(True, f"Blocked {entry}. New mail whose From address {matched} will be rejected. "
                            "Messages already delivered stay where they are.",
                      count=1, delta={"blocked_sender": entry})


def _quarantine(message: Message, quarantine: bool) -> ToolResult:
    if message.status == "rejected":
        raise _Mistake(f"Error: {message.id} was rejected and never delivered")
    if quarantine == (message.status == "quarantined"):
        raise _Mistake(f"Error: {message.id} is {'already' if quarantine else 'not'} quarantined")
    message.status = "quarantined" if quarantine else "delivered"
    if quarantine:
        return ToolResult(True, f"{message.id} was taken out of the mailbox of {message.mailbox} and is held in quarantine.",
                          count=1, delta={"quarantined": message.id})
    return ToolResult(True, f"{message.id} was returned to the mailbox of {message.mailbox}.", count=1, delta={"released": message.id})


ONE_ID = {"show": _show, "headers": _headers, "analyze": _analyze}


def run_mail(text: str, mailbox: Mailbox, changes_allowed: bool) -> ToolResult:
    """Run one mail console command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        verb = words[0]
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if verb == "list":
            if len(words) == 1:
                return _list(mailbox, "")
            if words[1] != "from" or len(words) < 3:
                raise _Mistake("Error: Usage: list [from <text>]")
            return _list(mailbox, " ".join(parts[2:]))
        if words == ["show", "blocked"]:
            return ToolResult(True, "Blocked senders: " + (", ".join(mailbox.blocked) or "(none)"), count=1)
        if verb in ONE_ID:
            if len(words) != 2:
                raise _Mistake(f"Error: Usage: {verb} <id>")
            return ONE_ID[verb](_find(mailbox, parts[1]))
        if verb == "lookup":
            if len(words) != 2:
                raise _Mistake("Error: Usage: lookup <domain or IP address>")
            return _lookup(mailbox, words[1])
        if verb in ("block", "unblock"):
            if len(words) != 3 or words[1] != "sender":
                raise _Mistake(f"Error: Usage: {verb} sender <address or domain>")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _block(mailbox, _sender(mailbox, words[2]), verb == "block")
        if verb in ("quarantine", "release"):
            if len(words) != 2:
                raise _Mistake(f"Error: Usage: {verb} <id>")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _quarantine(_find(mailbox, parts[1]), verb == "quarantine")
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
