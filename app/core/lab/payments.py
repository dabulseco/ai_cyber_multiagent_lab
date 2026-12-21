"""A simulated payments console.

The world file lists the payee side of a payment system: who is paid, the bank details on file and every change to
them, the payments waiting for the next run and those already sent, and the rules in force. A student reads that
record, links the changes that belong together, and then holds payments, puts bank details back, locks payees and
contacts them. Nothing here models a person: what happens at Verify is a fixed rule (see PaymentsConsole.read)
applied to the state the student left. First the later attempts the world lists, in time order: a locked payee
refuses one, and otherwise the payee's bank details become the attempt's. Then the payment run: every pending
payment that is not held is sent to the bank details on file at that moment. Each contact is answered at the
time the world gives for contacts (`run.contacts_time`, the run's own time if none). These lines are told in time
order; at an equal time, attempts come first, then the run, then the contacts.

The console never says which change was the payee's own. Which bank details are really a payee's (`own`) and the
later attempts (`verify.attempts`) are never printed before Verify. A bank detail is an invented bank's name and
the last four digits: no account number is held in full. Everything is deterministic, and student input never
raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple
import ipaddress
import re

from core.lab.network import ToolResult, _text, clip

MAX_PAYEES = 200
MAX_DETAILS = 400
MAX_CHANGES = 300
MAX_PAYMENTS = 400
MAX_CONTROLS = 20
MAX_ATTEMPTS = 30
MAX_FOLLOWUPS = 20
MAX_TEXT = 400
MAX_NAME = 80  # a name, a bank, a contact detail, a device
MAX_OWN = 10  # bank details that are really one payee's
MAX_NOTES = 30  # per change
MAX_COMMAND_CHARS = 900
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
DAY_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
LAST4_RE = re.compile(r"[0-9]{4}")
AMOUNT_RE = re.compile(r"[0-9]{1,7}\.[0-9]{2}")
ADDRESS_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
DETAIL_PARTS = ("id", "bank", "last4")
CHANNELS = ("portal", "email request", "phone")  # how a change was asked for
PAYMENT_STATES = ("pending", "sent")  # in a world file; 'held' is the student's doing
VIEWS = ("pending", "sent", "held")
PHONE, EMAIL, NUMBER = "phone on file", "email on file", "number in the change"
CONTACT_CHANNELS = (PHONE, EMAIL, NUMBER)
REFUSED = "refused: payee is locked"
MADE = "made"
LIST_CHECKS = ("payments_safe", "payments_paid", "payees_restored", "payees_not_restored", "payees_locked", "payees_not_locked")
PAIR_CHECKS = ("payees_contacted", "payees_reached")  # [[payee, [channels]], ...]
CHECKS = ("changes_grouped", "payments_safe", "payments_paid", "payees_restored", "payees_not_restored", "payees_locked",
          "payees_contacted", "payees_not_locked", "payees_reached")

HELP_TEXT = (
    "Payments console commands:\n"
    "  show payees    show payee <id>     each payee: contact details on file, bank details now, changes and payments\n"
    "  show changes [<day>]               every change to bank details (a day looks like 2026-12-08)\n"
    "  show change <id>                   one change: who made it, from where, by which channel, the old and new details\n"
    "  show payments [pending|sent|held]    show payment <id>\n"
    "  show run                           when the next payment run is, and what it will send\n"
    "  show controls                      the rules in force, in words\n"
    "  search <words>                     payees, changes and payments that hold every word\n"
    "  show groups    show group <id>     the changes you have linked together\n"
    "  show events                        what followed from your changes, once Verify has begun\n"
    "  link <change> <change> [...]       put changes in one group\n"
    "  unlink <change>                    take a change out of its group\n"
    "  note <change> <text>               a note for yourself\n"
    "  hold payment <id>    release payment <id>    a held payment is not sent by the run\n"
    "  restore payee <id>                 put back the bank details from before the payee's last change\n"
    "  undo restore payee <id>            take back your own restore: the bank details are as they were before it\n"
    "  lock payee <id>    unlock payee <id>    no change to a locked payee's bank details\n"
    "  contact payee <id> by phone on file | email on file | number in the change\n"
    "                                     ask the payee about the last change. A contact cannot be taken back.\n"
    "  help\n"
    "Groups and notes are your own record. The other changes are made to the organisation's payment system.\n"
    "The run sends each pending payment to the bank details on file when it starts. Nothing is sent before then."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: changes are not open yet. You can read everything, link changes and write notes."
ACTED_ON = ("Error: Verify has begun, so the groups, the notes, the payments and the payees are fixed. "
            "You can still read everything.")
PAYEE_HINT = "Use an id from 'show payees'."
CHANGE_HINT = "Use an id from 'show changes'."
PAYMENT_HINT = "Use an id from 'show payments'."
LINK_USAGE = "Error: Usage: link <change> <change> [...]   Name at least two different changes."
CONTACT_USAGE = "Error: Usage: contact payee <id> by phone on file | email on file | number in the change"
NOTEBOOK = ("link", "unlink", "note")
UNDO_USAGE = "Error: Usage: undo restore payee <id>"
CHANGE_VERBS = ("hold", "release", "restore", "undo", "lock", "unlock", "contact")


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Detail:
    """Bank details: an invented bank and the last four digits of the account. Never more."""
    id: str
    bank: str
    last4: str

    @property
    def words(self) -> str:
        return f"{self.bank} ending {self.last4}"


@dataclass
class Payee:
    id: str
    name: str
    phone_on_file: str
    phone_confirmed: str
    email_on_file: str
    email_confirmed: str
    details: str  # the id of the bank details on file now
    own: List[str]  # the bank details that are really the payee's: never shown
    locked: bool = False
    restored: bool = False
    restored_change: str = ""  # the change whose 'from' the restore put back
    restored_from: str = ""  # the bank details on file just before the restore, for 'undo restore'
    contacts: List[Tuple[str, str]] = field(default_factory=list)  # (channel, the change asked about), in order

    def channels(self) -> List[str]:
        """The channels the payee was contacted by, each once, in the order they were first used."""
        return list(dict.fromkeys(channel for channel, _ in self.contacts))


@dataclass
class Change:
    id: str
    time: str
    payee: str
    by: str
    address: str
    device: str
    channel: str
    from_: str
    to: str
    contact_given: str
    mine: bool = False  # the student's own restore
    added: bool = False  # made by an attempt at Verify
    group: str = ""
    notes: List[str] = field(default_factory=list)


@dataclass
class Payment:
    id: str
    payee: str
    amount: str
    state: str  # pending, held or sent
    sent: str = ""
    to: str = ""
    in_run: bool = False  # waiting for the run when the world began
    was_held: bool = False  # the student held it at some point


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"payments: {label} must look like 2026-12-01T09:00:00Z") from None
    return value


def _is_day(value) -> bool:
    try:
        return isinstance(value, str) and DAY_RE.fullmatch(value) is not None and bool(datetime.strptime(value, "%Y-%m-%d"))
    except ValueError:
        return False


def _need(raw: dict, name: str, label: str, limit: int = MAX_NAME, empty: bool = False) -> str:
    value = raw.get(name, "") if empty else raw.get(name)
    if (not isinstance(value, str) or (not value.strip() and not empty) or len(value) > limit or _text(value, limit) != value):
        raise ValueError(f"payments: {label} needs {name} as text of at most {limit} characters that can be shown"
                         + (", or as nothing" if empty else ""))
    return value.strip()


def _ident(raw: dict, label: str) -> str:
    value = raw.get("id")
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValueError(f"payments: {label} needs id made of letters, digits, dots and dashes, with no spaces")
    return value


def _items(spec: dict, key: str, limit: int, required: bool = False, name: str = "") -> List[dict]:
    name = name or key
    value = spec.get(key, [])
    if not isinstance(value, list) or len(value) > limit or (required and not value):
        raise ValueError(f"payments: {name} must be a list of {'one' if required else 'none'} to {limit}")
    if not all(isinstance(item, dict) for item in value):
        raise ValueError(f"payments: every entry of {name} must be a set of named parts")
    return value


def _address(value) -> Optional[str]:
    if not isinstance(value, str) or not ADDRESS_RE.fullmatch(value):
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _find(items, name):
    if not isinstance(name, str):
        return None
    wanted = name.strip().lower()
    return next((i for i in items if i.id.lower() == wanted), None)


def _group_number(group_id: str) -> int:
    return int(group_id.split("-")[1])


def _channel(value) -> Optional[str]:
    wanted = " ".join(value.lower().split()) if isinstance(value, str) else None
    return wanted if wanted in CONTACT_CHANNELS else None


class PaymentsConsole:
    def __init__(self):
        self.now = ""
        self.run_time = ""
        self.contacts_time = ""  # when the contacts are made and answered
        self.run_name = ""
        self.controls: List[str] = []
        self.details: List[Detail] = []
        self.payees: List[Payee] = []
        self.changes: List[Change] = []  # in time order
        self.payments: List[Payment] = []
        self.events: List[dict] = []  # attempts, the run and contacts in time order, then follow-ups
        self.followups_revealed = False
        self._attempts: List[dict] = []  # never shown before Verify
        self._contacts: List[Tuple[str, str, str]] = []  # (payee, channel, the change asked about), in order
        self._outcome: Dict[str, dict] = {}  # fixed when Verify begins
        self._followups: List[dict] = []
        self._next_group = 1
        self._next_restore = 1

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "PaymentsConsole":
        if not isinstance(spec, dict):
            raise ValueError("payments: the section must be a set of named parts")
        self = cls()
        self.now = _time(spec.get("now"), "now")
        run = spec.get("run")
        if not isinstance(run, dict):
            raise ValueError("payments: the section needs run as a set of named parts, with a time and a name")
        self.run_time = _time(run.get("time"), "run.time")
        if self.run_time <= self.now:
            raise ValueError("payments: run.time must be after now")
        self.contacts_time = _time(run["contacts_time"], "run.contacts_time") if "contacts_time" in run else self.run_time
        if not self.now < self.contacts_time <= self.run_time:
            raise ValueError("payments: run.contacts_time must be after now and no later than run.time")
        self.run_name = _need(run, "name", "run", MAX_TEXT)
        controls = spec.get("controls", [])
        if not isinstance(controls, list) or len(controls) > MAX_CONTROLS:
            raise ValueError(f"payments: controls must be a list of at most {MAX_CONTROLS} rules in words")
        for control in controls:
            if not isinstance(control, str) or not control.strip() or len(control) > MAX_TEXT or _text(control, MAX_TEXT) != control:
                raise ValueError(f"payments: every entry of controls must be text of at most {MAX_TEXT} characters that can be shown")
            self.controls.append(control.strip())
        for raw in _items(spec, "details", MAX_DETAILS, required=True):
            self.details.append(self._detail(raw))
        for raw in _items(spec, "payees", MAX_PAYEES, required=True):
            self.payees.append(self._payee(raw))
        for raw in _items(spec, "changes", MAX_CHANGES):
            self.changes.append(self._change(raw))
        self.changes.sort(key=lambda c: c.time)  # stable: the world's order decides between changes at one time
        for payee in self.payees:
            history = self.changes_of(payee)
            if any(later.from_ != earlier.to for earlier, later in zip(history, history[1:])):
                raise ValueError(f"payments: the changes of payee '{payee.id}' must follow one another: each starts from the "
                                 "bank details the one before ended at")
            if history and history[-1].to != payee.details:
                raise ValueError(f"payments: the latest change of payee '{payee.id}' must end at the bank details on file for it")
        for raw in _items(spec, "payments", MAX_PAYMENTS):
            self.payments.append(self._payment(raw))
        verify = spec.get("verify")
        if not isinstance(verify, dict):
            raise ValueError("payments: the section needs verify as a set of named parts")
        for raw in _items(verify, "attempts", MAX_ATTEMPTS, name="verify.attempts"):
            self._attempts.append(self._attempt(raw))
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"payments: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        return self

    def _ref_detail(self, raw: dict, name: str, label: str) -> str:
        found = self.detail(raw.get(name))
        if found is None:
            raise ValueError(f"payments: {label} needs {name} as the id of one of the section's bank details")
        return found.id

    def _ref_payee(self, raw: dict, label: str) -> str:
        found = self.payee(raw.get("payee"))
        if found is None:
            raise ValueError(f"payments: {label} names a payee this section does not have")
        return found.id

    def _detail(self, raw: dict) -> Detail:
        did = _ident(raw, "a bank detail")
        label = f"bank detail '{did}'"
        extra = sorted(str(k) for k in raw if k not in DETAIL_PARTS)
        if extra:  # so that no account number, sort code or the like can ride along
            raise ValueError(f"payments: {label} may hold only id, bank and last4, not {', '.join(extra)[:80]}")
        if self.detail(did) is not None:
            raise ValueError(f"payments: the bank detail id '{did}' is used more than once")
        bank = _need(raw, "bank", label)
        if any(ch.isdigit() for ch in bank):
            raise ValueError(f"payments: {label} needs bank as an invented bank's name with no digits in it")
        last4 = raw.get("last4")
        if not isinstance(last4, str) or not LAST4_RE.fullmatch(last4):
            raise ValueError(f"payments: {label} needs last4 as exactly four digits, in quotes: no account number is held in full")
        if any(d.bank.lower() == bank.lower() and d.last4 == last4 for d in self.details):
            raise ValueError(f"payments: {label} has the same bank and the same last four digits as another, so the two could "
                             "not be told apart on the page")
        return Detail(did, bank, last4)

    def _payee(self, raw: dict) -> Payee:
        pid = _ident(raw, "a payee")
        if self.payee(pid) is not None:
            raise ValueError(f"payments: the payee id '{pid}' is used more than once")
        label = f"payee '{pid}'"
        for part in ("phone_confirmed", "email_confirmed"):
            if not _is_day(raw.get(part)):
                raise ValueError(f"payments: {label} needs {part} as a date such as 2026-03-04")
        own = raw.get("own")
        found = [self.detail(d) for d in own] if isinstance(own, list) and 1 <= len(own) <= MAX_OWN else [None]
        if any(d is None for d in found) or len({d.id for d in found}) != len(found):
            raise ValueError(f"payments: {label} needs own as a list of one to {MAX_OWN} of the section's bank details, each once")
        if not isinstance(raw.get("locked", False), bool):
            raise ValueError(f"payments: {label} needs locked as true or false")
        return Payee(pid, _need(raw, "name", label), _need(raw, "phone_on_file", label), raw["phone_confirmed"],
                     _need(raw, "email_on_file", label), raw["email_confirmed"], self._ref_detail(raw, "details", label),
                     [d.id for d in found], raw.get("locked", False))

    def _change(self, raw: dict) -> Change:
        cid = _ident(raw, "a change")
        if self.change(cid) is not None:
            raise ValueError(f"payments: the change id '{cid}' is used more than once")
        label = f"change '{cid}'"
        when = _time(raw.get("time"), f"the time of {label}")
        if when > self.now:
            raise ValueError(f"payments: {label} is later than now")
        address = raw.get("address", "")
        if address != "" and _address(address) is None:
            raise ValueError(f"payments: {label} needs address as one IPv4 address, or as nothing")
        if raw.get("channel") not in CHANNELS:
            raise ValueError(f"payments: {label} needs channel as one of: {', '.join(CHANNELS)}")
        old, new = self._ref_detail(raw, "from", label), self._ref_detail(raw, "to", label)
        if old == new:
            raise ValueError(f"payments: {label} must go from one set of bank details to a different one")
        return Change(cid, when, self._ref_payee(raw, label), _need(raw, "by", label), _address(address) or "",
                      _need(raw, "device", label), raw["channel"], old, new, _need(raw, "contact_given", label, empty=True))

    def _payment(self, raw: dict) -> Payment:
        pid = _ident(raw, "a payment")
        if self.payment(pid) is not None:
            raise ValueError(f"payments: the payment id '{pid}' is used more than once")
        label = f"payment '{pid}'"
        payee = self._ref_payee(raw, label)
        amount = raw.get("amount")
        if not isinstance(amount, str) or not AMOUNT_RE.fullmatch(amount):
            raise ValueError(f"payments: {label} needs amount in quotes, with two decimal places, such as \"412.60\"")
        if raw.get("state") not in PAYMENT_STATES:
            raise ValueError(f"payments: {label} needs a state of {' or '.join(PAYMENT_STATES)}")
        if raw["state"] == "pending":
            if raw.get("sent") not in (None, "") or raw.get("to") not in (None, ""):
                raise ValueError(f"payments: {label} is pending, so it can have no sent time and no bank details it went to")
            return Payment(pid, payee, amount, "pending", in_run=True)
        sent = _time(raw.get("sent"), f"the sent time of {label}")
        if sent > self.now:
            raise ValueError(f"payments: {label} was sent at a time that is later than now")
        return Payment(pid, payee, amount, "sent", sent, self._ref_detail(raw, "to", label))

    def _attempt(self, raw: dict) -> dict:
        aid = _ident(raw, "an entry of verify.attempts")
        if any(a["id"].lower() == aid.lower() for a in self._attempts):
            raise ValueError(f"payments: the id '{aid}' is used more than once in verify.attempts")
        if self.change(aid) is not None:
            raise ValueError(f"payments: '{aid}' in verify.attempts is also the id of a change")
        label = f"'{aid}' in verify.attempts"
        when = _time(raw.get("time"), f"the time of {label}")
        if not self.now <= when <= self.run_time:
            raise ValueError(f"payments: the time of {label} must be between now and the run")
        address = _address(raw.get("address"))
        if address is None:
            raise ValueError(f"payments: {label} needs address as one IPv4 address")
        return {"id": aid, "time": when, "payee": self._ref_payee(raw, label), "to": self._ref_detail(raw, "to", label),
                "address": address, "device": _need(raw, "device", label)}

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("payments: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("payments: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not isinstance(name, str):
                raise ValueError("payments: a follow-up condition must name a check")
            if name in CHECKS and not self.valid_check(name, value):  # another console's check is for the world to confirm
                raise ValueError(f"payments: a follow-up asks about the check '{name}' in a way this console cannot read")
            parsed.append((kind == "met", name, value))
        event = raw.get("event")
        text = event.get("text") if isinstance(event, dict) else None
        if not isinstance(text, str) or not _text(text, MAX_TEXT).strip() or len(text) > MAX_TEXT:
            raise ValueError(f"payments: a follow-up needs an event with text of at most {MAX_TEXT} characters")
        return {"when": parsed, "event": {"time": _time(event.get("time"), "a follow-up's time"), "text": _text(text, MAX_TEXT).strip()}}

    def conditions(self) -> List[Tuple[str, object]]:
        """Every check a follow-up depends on. Some belong to other tools, so the world confirms it can read them."""
        return [(name, value) for item in self._followups for _, name, value in item["when"]]

    # ---- lookups ----------------------------------------------------------------------

    def detail(self, did) -> Optional[Detail]:
        return _find(self.details, did)

    def payee(self, pid) -> Optional[Payee]:
        return _find(self.payees, pid)

    def change(self, cid) -> Optional[Change]:
        return _find(self.changes, cid)

    def payment(self, pid) -> Optional[Payment]:
        return _find(self.payments, pid)

    def words(self, did: str) -> str:
        """Bank details as they are printed: the bank and the last four digits."""
        return self.detail(did).words if did else "-"

    def changes_of(self, payee: Payee) -> List[Change]:
        return [c for c in self.changes if c.payee == payee.id]

    def given(self, payee: Payee) -> Optional[Change]:
        """The payee's latest change as the world gave it: not the student's restore and not an attempt at Verify."""
        given = [c for c in self.changes_of(payee) if not c.mine and not c.added]
        return given[-1] if given else None

    def attempts(self) -> List[dict]:
        """The attempts Verify runs, as the world listed them. For tests and tools, never for the page."""
        return [dict(a) for a in self._attempts]

    def group_ids(self) -> List[str]:
        return sorted({c.group for c in self.changes if c.group}, key=_group_number)

    def members(self, group_id: str) -> List[Change]:
        return [c for c in self.changes if c.group and c.group.lower() == group_id.lower()]

    # ---- the rule ---------------------------------------------------------------------

    def _ordered(self) -> List[dict]:
        return sorted(self._attempts, key=lambda a: a["time"])  # stable: the world's order decides at one time

    def _simulate(self) -> Dict[str, dict]:
        details = {p.id: p.details for p in self.payees}
        attempts: Dict[str, str] = {}
        for attempt in self._ordered():
            if self.payee(attempt["payee"]).locked:
                attempts[attempt["id"]] = REFUSED
            else:
                attempts[attempt["id"]] = MADE
                details[attempt["payee"]] = attempt["to"]
        payments: Dict[str, Tuple[str, str]] = {}
        for p in self.payments:
            if p.state == "sent":
                payments[p.id] = ("sent", p.to)
            elif p.state == "held":
                payments[p.id] = ("held", "")
            else:
                payments[p.id] = ("sent", details[p.payee])
        return {"attempts": attempts, "payments": payments}

    def read(self) -> Dict[str, dict]:
        """What Verify comes to, given the state now: each attempt's outcome, and each payment's state and where it went.

        Before Verify this is worked out over a copy of the bank details on file and changes nothing. Once Verify has
        begun it is what happened.
        """
        result = self._outcome if self.followups_revealed else self._simulate()
        return {"attempts": dict(result["attempts"]), "payments": dict(result["payments"])}

    # ---- evidence for the instructor ---------------------------------------------------

    def _given_change(self, cid) -> Optional[Change]:
        found = self.change(cid)
        return found if found is not None and not found.mine and not found.added else None

    def _contact_pairs(self, value) -> Optional[List[Tuple[Payee, List[str]]]]:
        pairs = []
        for entry in value:
            if not (isinstance(entry, (list, tuple)) and len(entry) == 2 and isinstance(entry[1], list) and entry[1]):
                return None
            payee, channels = self.payee(entry[0]), [_channel(c) for c in entry[1]]
            if payee is None or None in channels or any(payee is p for p, _ in pairs):
                return None
            if NUMBER in channels and not self._number_given(payee):
                return None
            pairs.append((payee, channels))
        return pairs

    def _number_given(self, payee: Payee) -> bool:
        latest = self.given(payee)
        return latest is not None and bool(latest.contact_given)

    def valid_check(self, name, value) -> bool:
        if not isinstance(name, str) or name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in PAIR_CHECKS:
            return self._contact_pairs(value) is not None
        if name == "changes_grouped":
            found = [self._given_change(v) for v in value]
            return len(value) >= 2 and None not in found and len({c.id for c in found}) == len(found)
        if name in ("payments_safe", "payments_paid"):
            return all(self.payment(v) is not None for v in value)
        payees = [self.payee(v) for v in value]
        if None in payees:
            return False
        return name in ("payees_locked", "payees_not_locked") or all(self.given(p) is not None for p in payees)

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "payees_contacted":
            return all(payee.contacts and set(payee.channels()) <= set(accepted) for payee, accepted in self._contact_pairs(value))
        if name == "payees_reached":  # by a listed channel at least once, whatever else was also used
            return all(set(payee.channels()) & set(accepted) for payee, accepted in self._contact_pairs(value))
        if name == "changes_grouped":
            changes = [self.change(v) for v in value]
            groups = {c.group for c in changes}
            return len(groups) == 1 and "" not in groups and {c.id for c in self.members(groups.pop())} == {c.id for c in changes}
        if name in ("payments_safe", "payments_paid"):
            outcome = self.read()["payments"]
            met = []
            for payment in (self.payment(v) for v in value):
                state, went_to = outcome[payment.id]
                own = went_to in self.payee(payment.payee).own
                met.append(state == "sent" and own if name == "payments_paid" else state != "sent" or own)
            return all(met)
        payees = [self.payee(v) for v in value]
        if name == "payees_locked":
            return all(p.locked for p in payees)
        if name == "payees_not_locked":
            return not any(p.locked for p in payees)
        return all(p.restored for p in payees) if name == "payees_restored" else not any(p.restored for p in payees)

    def reveal_followups(self, holds: Optional[Callable[[str, object], bool]] = None) -> int:
        """Run what happens at Verify, once, and fix the groups, the notes, the payments and the payees. Returns the events added.

        `holds` reads any check the world can read, so a follow-up may depend on another console. Without it, only
        this console's checks can be read and any other counts as not met.
        """
        if self.followups_revealed:
            return 0
        result = self._simulate()
        before = len(self.events)
        told: List[dict] = []  # attempts, the run and contacts, put in time order below
        for attempt in self._ordered():  # 1. the later attempts, in time order
            payee, outcome = self.payee(attempt["payee"]), result["attempts"][attempt["id"]]
            text = (f"{attempt['id']}  A change to the bank details of {payee.id} ({payee.name}) was asked for from "
                    f"{attempt['address']} on {attempt['device']}, to {self.words(attempt['to'])}. Result: {outcome}.")
            if outcome == MADE:
                self.changes.append(Change(attempt["id"], attempt["time"], payee.id, "(not recorded)", attempt["address"],
                                           attempt["device"], "-", payee.details, attempt["to"], "", added=True))
                payee.details = attempt["to"]
                text += f" {payee.id} is now paid to {self.words(attempt['to'])}."
            told.append({"time": attempt["time"], "text": text})
        for payment in self.payments:  # 2. the run
            if not payment.in_run:
                continue
            payee = self.payee(payment.payee)
            text = f"{self.run_name}: {payment.id}, {payment.amount} for {payee.id} ({payee.name}), was "
            if payment.state == "held":
                text += f"held and not sent. {payee.id} was not paid in this run."
            else:
                payment.state, payment.sent, payment.to = "sent", self.run_time, result["payments"][payment.id][1]
                text += f"sent to {self.words(payment.to)}."
            told.append({"time": self.run_time, "text": text})
        for payee_id, channel, change_id in self._contacts:  # 3. each contact is answered
            payee = self.payee(payee_id)
            if channel == NUMBER:
                text = (f"Contact with {payee.id} ({payee.name}) by the number given in change {change_id}: "
                        "the person who answered confirmed the change.")
            else:
                text = (f"Contact with {payee.id} ({payee.name}) by the {channel}: the payee "
                        + ("replied" if channel == EMAIL else "answered"))
                if change_id:
                    asked = self.change(change_id).to in payee.own
                    text += f" and said they {'asked' if asked else 'did not ask'} for change {change_id}."
                else:
                    text += ". There is no change to their bank details to ask about."
            told.append({"time": self.contacts_time, "text": text})
        self.events.extend(sorted(told, key=lambda event: event["time"]))  # a stable sort keeps attempts, run, contacts at one time
        self._outcome = result
        self.followups_revealed = True
        read = holds if holds is not None else (lambda name, value: self.check(name, value) is True)
        for item in self._followups:
            if all(bool(read(name, value)) == wanted for wanted, name, value in item["when"]):
                self.events.append(dict(item["event"]))
        return len(self.events) - before

    def snapshot(self) -> dict:
        return {
            "groups": [{"group": g, "changes": [c.id for c in self.members(g)]} for g in self.group_ids()],
            "holds": [{"payment": p.id, "payee": p.payee, "state": "held" if p.state == "held" else "released"}
                      for p in self.payments if p.was_held],
            "payees": [{"payee": p.id, "restored": p.restored, "locked": p.locked, "contacted": p.channels()}
                       for p in self.payees if p.restored or p.locked or p.contacts],
        }


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _lookup(found, what: str, text: str, hint: str):
    if found is None:
        raise _Mistake(f"Error: no {what} with id {_text(text, 40)}. {hint}")
    return found


def _payee(con: PaymentsConsole, text: str) -> Payee:
    return _lookup(con.payee(text), "payee", text, PAYEE_HINT)


def _change(con: PaymentsConsole, text: str) -> Change:
    return _lookup(con.change(text), "change", text, CHANGE_HINT)


def _payment(con: PaymentsConsole, text: str) -> Payment:
    return _lookup(con.payment(text), "payment", text, PAYMENT_HINT)


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _payees_table(con: PaymentsConsole) -> ToolResult:
    rows = [(p.id, p.name, _yes(p.locked), str(len(con.changes_of(p))), con.words(p.details)) for p in con.payees]
    top = f"As of {con.now}. Next run: {con.run_name} at {con.run_time}."
    if con.followups_revealed:
        top = f"{con.run_name} ran at {con.run_time}."
    return ToolResult(True, clip(top + "\n" + _table(("PAYEE", "NAME", "LOCKED", "CHANGES", "BANK DETAILS NOW"), rows)), count=len(rows))


def _sent_words(con: PaymentsConsole, p: Payment) -> str:
    return f"sent {p.sent} to {con.words(p.to)}" if p.state == "sent" else p.state


def _payee_detail(con: PaymentsConsole, p: Payee) -> ToolResult:
    lines = [f"Payee {p.id}   {p.name}",
             f"  Phone on file:    {p.phone_on_file} (last confirmed {p.phone_confirmed})",
             f"  Email on file:    {p.email_on_file} (last confirmed {p.email_confirmed})",
             f"  Bank details now: {con.words(p.details)}",
             f"  Locked:           {_yes(p.locked)}",
             f"  Contacted by you: {', '.join(p.channels()) or '(not yet)'}",
             "  Changes to bank details:"]
    lines += [f"    {c.id}  {c.time}  {c.channel}  by {c.by}: {con.words(c.from_)} -> {con.words(c.to)}"
              for c in con.changes_of(p)] or ["    (none)"]
    lines.append("  Payments:")
    lines += [f"    {m.id}  {m.amount}  {_sent_words(con, m)}" for m in con.payments if m.payee == p.id] or ["    (none)"]
    return ToolResult(True, clip("\n".join(lines)), count=1)


CHANGE_HEADER = ("CHANGE", "TIME", "PAYEE", "CHANNEL", "ADDRESS", "GROUP", "FROM -> TO")


def _change_rows(con: PaymentsConsole, changes: List[Change]) -> List[tuple]:
    return [(c.id, c.time, c.payee, c.channel, c.address or "-", c.group or "-", f"{con.words(c.from_)} -> {con.words(c.to)}")
            for c in changes]


def _changes_table(con: PaymentsConsole, day: str) -> ToolResult:
    changes = [c for c in con.changes if not day or c.time.startswith(day)]
    if not changes:
        return ToolResult(True, f"No changes to bank details are recorded{f' on {day}' if day else ''}.", count=0)
    return ToolResult(True, clip(_table(CHANGE_HEADER, _change_rows(con, changes))), count=len(changes))


def _change_detail(con: PaymentsConsole, c: Change) -> ToolResult:
    payee = con.payee(c.payee)
    lines = [f"Change {c.id}   payee {payee.id} ({payee.name})",
             f"  Time:     {c.time}",
             f"  Made by:  {c.by}",
             f"  Channel:  {c.channel}",
             f"  Address:  {c.address or '-'}",
             f"  Device:   {c.device}",
             f"  From:     {con.words(c.from_)}",
             f"  To:       {con.words(c.to)}",
             f"  Contact number the request gave: {c.contact_given or '(none)'}"]
    if c.group:
        others = [m.id for m in con.members(c.group) if m is not c]
        lines.append(f"  Group:    {c.group} (with {', '.join(others)})")
    lines.append("  Notes:")
    lines += [f"    {n}" for n in c.notes] or ["    (none)"]
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _payments_table(con: PaymentsConsole, view: str) -> ToolResult:
    payments = [p for p in con.payments if not view or p.state == view]
    if not payments:
        return ToolResult(True, f"No payments are {view or 'recorded'}.", count=0)
    rows = [(p.id, p.payee, con.payee(p.payee).name, p.amount, p.state, p.sent or "-", con.words(p.to)) for p in payments]
    return ToolResult(True, clip(_table(("PAYMENT", "PAYEE", "NAME", "AMOUNT", "STATE", "SENT", "TO"), rows)), count=len(rows))


def _payment_detail(con: PaymentsConsole, p: Payment) -> ToolResult:
    payee = con.payee(p.payee)
    if p.state == "sent":
        sent = f"{p.sent} to {con.words(p.to)}"
    elif p.state == "held":
        sent = "not yet. It is held, so the run will not send it." if not con.followups_revealed else (
            f"no. It was held, so the run at {con.run_time} did not send it.")
    else:
        sent = f"not yet. The run at {con.run_time} sends it to the bank details on file for the payee at that moment."
    return ToolResult(True, "\n".join([f"Payment {p.id}   {p.state}", f"  Payee:   {payee.id} ({payee.name})",
                                       f"  Amount:  {p.amount}", f"  Sent:    {sent}"]), count=1)


def _run(con: PaymentsConsole) -> ToolResult:
    payments = [p for p in con.payments if p.in_run]
    if con.followups_revealed:
        top = f"{con.run_name} ran at {con.run_time}."
        if not payments:
            return ToolResult(True, top + " It had no payments to send.", count=0)
        rows = [(p.id, p.payee, con.payee(p.payee).name, p.amount, p.state, con.words(p.to)) for p in payments]
        return ToolResult(True, clip(top + "\n" + _table(("PAYMENT", "PAYEE", "NAME", "AMOUNT", "STATE", "TO"), rows)), count=len(rows))
    top = f"{con.run_name} at {con.run_time}. Each payment goes to the bank details on file when the run starts."
    if not payments:
        return ToolResult(True, top + "\nNo payments are waiting for it.", count=0)
    # Where each would go is read from the details on file now, and from nothing else.
    rows = [(p.id, p.payee, con.payee(p.payee).name, p.amount, p.state, con.words(con.payee(p.payee).details)) for p in payments]
    return ToolResult(True, clip(top + "\n" + _table(("PAYMENT", "PAYEE", "NAME", "AMOUNT", "STATE", "ON FILE NOW"), rows)),
                      count=len(rows))


def _controls(con: PaymentsConsole) -> ToolResult:
    if not con.controls:
        return ToolResult(True, "No controls are recorded.", count=0)
    lines = ["The rules in force. They cannot be changed from this console."]
    lines += [f"  {n}. {control}" for n, control in enumerate(con.controls, 1)]
    return ToolResult(True, clip("\n".join(lines)), count=len(con.controls))


def _groups(con: PaymentsConsole) -> ToolResult:
    groups = con.group_ids()
    if not groups:
        return ToolResult(True, "No groups yet. Use 'link' to put changes together.", count=0)
    return ToolResult(True, clip("\n".join(f"{g}: {', '.join(c.id for c in con.members(g))}" for g in groups)), count=len(groups))


def _events(con: PaymentsConsole) -> ToolResult:
    if not con.followups_revealed:
        return ToolResult(True, "Nothing has followed yet.")
    if not con.events:
        return ToolResult(True, "Nothing has followed from your changes.")
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in con.events)), count=len(con.events))


def _search(con: PaymentsConsole, words: List[str]) -> ToolResult:
    def has(*parts: str) -> bool:
        blob = " ".join(parts).lower()
        return all(w in blob for w in words)

    lines = []
    for p in con.payees:
        now = con.words(p.details)
        if has(p.id, p.name, p.phone_on_file, p.phone_confirmed, p.email_on_file, p.email_confirmed, now):
            lines.append(f"payee {p.id}   {p.name}   {p.phone_on_file}   {p.email_on_file}   bank details now: {now}")
    for c in con.changes:
        old, new = con.words(c.from_), con.words(c.to)
        if has(c.id, c.time, c.payee, con.payee(c.payee).name, c.by, c.address, c.device, c.channel, old, new, c.contact_given):
            lines.append(f"change {c.id}   {c.time}   {c.payee}   {c.channel}   by {c.by}   {c.address or '-'}   {c.device}   "
                         f"{old} -> {new}   number given: {c.contact_given or '(none)'}")
    for m in con.payments:
        went = con.words(m.to) if m.to else ""
        if has(m.id, m.payee, con.payee(m.payee).name, m.amount, m.state, m.sent, went):
            lines.append(f"payment {m.id}   {m.payee}   {m.amount}   {_sent_words(con, m)}")
    if not lines:
        return ToolResult(True, "Nothing holds every one of those words.", count=0)
    return ToolResult(True, clip("\n".join(lines)), count=len(lines))


def _show(con: PaymentsConsole, words: List[str], rest: str) -> ToolResult:
    sub, parts = (words[1:2] or [""])[0], rest.split()
    plain = {"payees": _payees_table, "run": _run, "controls": _controls, "groups": _groups, "events": _events}
    if len(words) == 2 and sub in plain:
        return plain[sub](con)
    if sub in ("payee", "change", "payment"):
        if len(words) != 3:
            raise _Mistake(f"Error: Usage: show {sub} <id>")
        if sub == "payee":
            return _payee_detail(con, _payee(con, parts[2]))
        if sub == "change":
            return _change_detail(con, _change(con, parts[2]))
        return _payment_detail(con, _payment(con, parts[2]))
    if sub == "changes":
        if len(words) > 3 or (len(words) == 3 and not _is_day(parts[2])):
            raise _Mistake("Error: Usage: show changes [<day>]   A day looks like 2026-12-08.")
        return _changes_table(con, parts[2] if len(words) == 3 else "")
    if sub == "payments":
        if len(words) > 3 or (len(words) == 3 and words[2] not in VIEWS):
            raise _Mistake("Error: Usage: show payments [pending|sent|held]")
        return _payments_table(con, words[2] if len(words) == 3 else "")
    if sub == "group":
        members = con.members(words[2]) if len(words) == 3 else []
        if not members:
            raise _Mistake("Error: no such group. Usage: show group <id>, with an id from 'show groups'.")
        return ToolResult(True, clip(f"Group {members[0].group}\n" + _table(CHANGE_HEADER, _change_rows(con, members))),
                          count=len(members))
    return ToolResult(False, UNKNOWN_COMMAND)


def _link(con: PaymentsConsole, words: List[str], rest: str) -> ToolResult:
    if words[0] == "unlink":
        if len(words) != 2:
            raise _Mistake("Error: Usage: unlink <change>")
        c = _change(con, rest.split()[1])
        if not c.group:
            raise _Mistake(f"Error: change {c.id} is not in a group")
        old, c.group = c.group, ""
        left = con.members(old)
        if len(left) == 1:  # a group of one is no group
            left[0].group = ""
        return ToolResult(True, f"Change {c.id}: taken out of group {old}." + (" The group is dissolved." if len(left) <= 1 else ""),
                          count=1, delta={"change": c.id, "group": ""})
    chosen: List[Change] = []
    for word in rest.split()[1:]:
        found = _change(con, word)
        if found.mine:
            raise _Mistake(f"Error: change {found.id} is your own restore. A group holds the changes you were given.")
        if found not in chosen:
            chosen.append(found)
    if len(chosen) < 2:
        raise _Mistake(LINK_USAGE)
    existing = sorted({c.group for c in chosen if c.group}, key=_group_number)
    if existing:
        target = existing[0]
    else:
        target, con._next_group = f"G-{con._next_group}", con._next_group + 1
    for c in con.changes:
        if c in chosen or (c.group and c.group in existing):
            c.group = target
    ids = ", ".join(c.id for c in con.members(target))
    return ToolResult(True, f"Group {target}: {ids}.", count=len(chosen), delta={"group": target, "changes": [c.id for c in chosen]})


def _note(con: PaymentsConsole, words: List[str], rest: str) -> ToolResult:
    if len(words) < 3:
        raise _Mistake("Error: Usage: note <change> <text>")
    c = _change(con, rest.split()[1])
    text = _text(rest.split(None, 2)[2], MAX_TEXT).strip()
    if not text:
        raise _Mistake("Error: Usage: note <change> <text>")
    if len(c.notes) >= MAX_NOTES:
        raise _Mistake(f"Error: change {c.id} already has {MAX_NOTES} notes, which is the most it can hold.")
    c.notes.append(text)
    return ToolResult(True, f"Change {c.id}: note added.", count=1, delta={"change": c.id, "note": text})


def _hold(con: PaymentsConsole, verb: str, words: List[str], parts: List[str]) -> ToolResult:
    if len(words) != 3 or words[1] != "payment":
        raise _Mistake(f"Error: Usage: {verb} payment <id>")
    p = _payment(con, parts[2])
    if p.state == "sent":
        raise _Mistake(f"Error: payment {p.id} has already been sent")
    if verb == "hold":
        if p.state == "held":
            raise _Mistake(f"Error: payment {p.id} is already held")
        p.state, p.was_held = "held", True
        return ToolResult(True, f"Payment {p.id}: held. The run will not send it unless it is released.", count=1,
                          delta={"payment": p.id, "state": "held"})
    if p.state != "held":
        raise _Mistake(f"Error: payment {p.id} is not held")
    p.state = "pending"
    return ToolResult(True, f"Payment {p.id}: released. The run will send it.", count=1, delta={"payment": p.id, "state": "pending"})


def _own_change(con: PaymentsConsole, p: Payee, to: str) -> Change:
    """Record a change by the student, in the Y- series, and put the payee's bank details at `to`."""
    while con.change(f"Y-{con._next_restore}") is not None:  # the attempts are not looked at: nothing before Verify depends on them
        con._next_restore += 1
    mine = Change(f"Y-{con._next_restore}", con.now, p.id, "you", "", "this console", "console", p.details, to, "", mine=True)
    con._next_restore += 1
    con.changes.append(mine)
    p.details = to
    return mine


def _undo_restore(con: PaymentsConsole, words: List[str], parts: List[str]) -> ToolResult:
    if len(words) != 4 or words[1] != "restore" or words[2] != "payee":
        raise _Mistake(UNDO_USAGE)
    p = _payee(con, parts[3])
    if not p.restored or con.detail(p.restored_from) is None:
        raise _Mistake(f"Error: payee {p.id} has not been restored, so there is no restore to undo")
    if p.locked:
        raise _Mistake(f"Error: payee {p.id} is locked, so its bank details cannot be changed. Unlock it first.")
    mine = _own_change(con, p, p.restored_from)
    p.restored, p.restored_change, p.restored_from = False, "", ""
    return ToolResult(True, (f"Payee {p.id}: restore undone. Bank details are {con.words(p.details)} again, as they were before "
                             f"your restore. This is recorded as change {mine.id}."), count=1,
                      delta={"payee": p.id, "restored": False, "change": mine.id})


def _restore(con: PaymentsConsole, words: List[str], parts: List[str]) -> ToolResult:
    if len(words) != 3 or words[1] != "payee":
        raise _Mistake("Error: Usage: restore payee <id>")
    p = _payee(con, parts[2])
    if p.locked:
        raise _Mistake(f"Error: payee {p.id} is locked, so its bank details cannot be changed. Unlock it first.")
    if p.restored:
        raise _Mistake(f"Error: payee {p.id} has already been restored. Its bank details are as they were before change "
                       f"{p.restored_change}.")
    latest = con.given(p)
    if latest is None:
        raise _Mistake(f"Error: payee {p.id} has no change to its bank details to put back")
    before = p.details
    mine = _own_change(con, p, latest.from_)
    p.restored, p.restored_change, p.restored_from = True, latest.id, before
    return ToolResult(True, (f"Payee {p.id}: bank details put back to {con.words(p.details)}, as they were before change {latest.id}. "
                             f"This is recorded as change {mine.id}."), count=1,
                      delta={"payee": p.id, "restored": True, "change": mine.id})


def _lock(con: PaymentsConsole, verb: str, words: List[str], parts: List[str]) -> ToolResult:
    if len(words) != 3 or words[1] != "payee":
        raise _Mistake(f"Error: Usage: {verb} payee <id>")
    p, wanted = _payee(con, parts[2]), verb == "lock"
    if p.locked == wanted:
        raise _Mistake(f"Error: payee {p.id} is {'already' if wanted else 'not'} locked")
    p.locked = wanted
    tail = "locked. Its bank details cannot be changed until it is unlocked." if wanted else "unlocked."
    return ToolResult(True, f"Payee {p.id}: {tail}", count=1, delta={"payee": p.id, "locked": wanted})


def _contact(con: PaymentsConsole, words: List[str], parts: List[str]) -> ToolResult:
    channel = _channel(" ".join(words[4:])) if len(words) > 4 and words[1] == "payee" and words[3] == "by" else None
    if channel is None:
        raise _Mistake(CONTACT_USAGE)
    p = _payee(con, parts[2])
    latest = con.given(p)
    if channel == NUMBER and (latest is None or not latest.contact_given):
        raise _Mistake(f"Error: the latest change for payee {p.id} gave no contact number. Use phone on file or email on file.")
    asked_about = latest.id if latest is not None else ""
    by = f"the number given in change {asked_about}" if channel == NUMBER else f"the {channel}"
    if (channel, asked_about) in p.contacts:  # the same question the same way gets the same answer: once is recorded
        return ToolResult(True, (f"Payee {p.id} was already contacted by {by}"
                                 + (f" about change {asked_about}" if asked_about else "")
                                 + ". Asking again the same way gets the same answer, so nothing new was recorded."), count=0)
    p.contacts.append((channel, asked_about))
    con._contacts.append((p.id, channel, asked_about))
    return ToolResult(True, (f"Payee {p.id}: contacted by {by}. What comes of it is in 'show events' once Verify has begun. "
                             "A contact cannot be taken back."), count=1, delta={"payee": p.id, "channel": channel})


def run_payments(text: str, console: PaymentsConsole, changes_allowed: bool = True) -> ToolResult:
    """Run one payments console command. Never raises on student input.

    Groups and notes are the student's own record and are open in every phase. The other changes are made to the
    organisation's payment system and wait for `changes_allowed`. Both are fixed once Verify has begun.
    """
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
            return _show(console, words, rest)
        if words[0] == "search":
            wanted = [w for w in (_text(word, 80) for word in words[1:]) if w]
            if not wanted:
                raise _Mistake("Error: Usage: search <words>")
            return _search(console, wanted)
        if words[0] in NOTEBOOK:
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _note(console, words, rest) if words[0] == "note" else _link(console, words, rest)
        if words[0] in CHANGE_VERBS:
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            verb, parts = words[0], rest.split()
            if verb in ("hold", "release"):
                return _hold(console, verb, words, parts)
            if verb == "restore":
                return _restore(console, words, parts)
            if verb == "undo":
                return _undo_restore(console, words, parts)
            if verb in ("lock", "unlock"):
                return _lock(console, verb, words, parts)
            return _contact(console, words, parts)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 400))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
