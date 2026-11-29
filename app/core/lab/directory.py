"""A simulated directory console: accounts, computers and groups, in the style of Active Directory.

The world file lists the users, computers, groups and security events of one
made-up domain. A student reads them with a restricted set of the Active
Directory PowerShell commands, then unlocks, enables, resets and changes group
membership. The console prints what the directory holds and never says what the
right fix is. Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Dict, List, Optional, Tuple
import hashlib
import re
import uuid

from core.lab.attack import load_followups
from core.lab.network import ToolResult, _text, clip, digits

MAX_USERS = 500
MAX_COMPUTERS = 300
MAX_GROUPS = 200
MAX_MEMBERS = 1000  # per group
MAX_EVENTS = 500
MAX_CHANGES = 200
MAX_COMMAND_CHARS = 400
MAX_CELL = 60  # widest table cell before it is cut short, as PowerShell does
EVENT_MESSAGE_CHARS = 40
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
YEARS = (1970, 2100)
SAM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
GROUP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}")
DOMAIN_RE = re.compile(r"[a-z0-9-]{1,40}(\.[a-z0-9-]{1,40}){1,4}")
PARAM_RE = re.compile(r"-[A-Za-z]")
FILTER_RE = re.compile(r"\s*(\w+)\s+-(eq|ne|like)\s+(.*?)\s*")
LIST_CHECKS = ("dir_unlocked", "dir_enabled", "dir_disabled", "dir_password_reset", "dir_password_not_reset", "dir_must_change",
               "dir_unchanged", "dir_not_expired")
CHECKS = LIST_CHECKS + ("dir_members", "dir_not_members", "dir_expiry")
NEVER = "never"

HELP_TEXT = (
    "Directory console. It accepts these Active Directory PowerShell commands, in any letter case.\n"
    "Read:\n"
    "  Get-ADUser <name> [-Properties *]         one user. Without -Properties only a few properties are shown\n"
    "  Get-ADUser -Filter *                      every user. Or one test: -Filter \"Department -eq 'Finance'\"  (-eq, -ne, -like)\n"
    "  Get-ADComputer <name> [-Properties *]     Get-ADComputer -Filter *\n"
    "  Get-ADGroup <name> [-Properties *]        Get-ADGroup -Filter *\n"
    "  Get-ADGroupMember <group> [-Recursive]    who is in a group; -Recursive opens the groups inside it\n"
    "  Get-ADPrincipalGroupMembership <name>     the groups a user is in\n"
    "  Search-ADAccount -LockedOut               accounts in one state. In place of -LockedOut: -AccountDisabled,\n"
    "                                            -AccountExpired or -PasswordExpired. Add -UsersOnly or -ComputersOnly to narrow it\n"
    "  Get-EventLog -LogName Security [-InstanceId <n>] [-Newest <n>]\n"
    "After one | you can shape the output:\n"
    "  Format-List (fl)   Format-Table (ft)   Select-Object (select)   each with property names: | ft Name,Enabled\n"
    "  Measure-Object (measure)                  counts the results\n"
    "Change:\n"
    "  Unlock-ADAccount <name>    Enable-ADAccount <name>    Disable-ADAccount <name>\n"
    "  Set-ADAccountPassword <name> -Reset       sets a new temporary password. The real command asks you to type one;\n"
    "                                            this console makes one up\n"
    "  Set-ADUser <name> -ChangePasswordAtLogon $true\n"
    "  Add-ADGroupMember <group> -Members <name>[,<name>]     Remove-ADGroupMember <group> -Members <name>\n"
    "  Set-ADAccountExpiration <name> -DateTime 2027-01-31    Clear-ADAccountExpiration <name>\n"
    "Identify a user by the account name (SamAccountName), not the display name. Put a group name that has a space in quotes.\n"
    "A computer's account name ends in $. Dates and times are year-month-day.\n"
    "As in PowerShell, a change that works prints nothing. The console shows what the directory holds. What to change is your decision."
)
EMPTY = "Error: type a command. Type 'help' for the commands this console accepts."
LOCKED = "Error: changes to the directory are locked until the Fix phase. You can use the Get- and Search- commands now."
ACTED_ON = ("Error: the changes you made have taken effect, and the directory can no longer be changed. "
            "You can still use the Get- and Search- commands.")
NO_OUTPUT = "(no output: nothing matched)"
DONE = "(no output: the command completed)"
DENIED = "Insufficient access rights to perform the operation"
PIPE_HELP = "this console can pipe only to Format-List, Format-Table, Select-Object and Measure-Object"
VIEWS = {"format-list": "fl", "fl": "fl", "format-table": "ft", "ft": "ft", "select-object": "select", "select": "select",
         "measure-object": "measure", "measure": "measure"}


class _Mistake(Exception):
    """A student mistake: the message is what the console prints after the command's name."""


@dataclass
class User:
    sam: str
    name: str
    ou: str = ""
    title: str = ""
    department: str = ""
    manager: str = ""
    description: str = ""
    enabled: bool = True
    locked: bool = False
    bad_logons: int = 0
    last_bad: str = ""
    last_logon: str = ""
    password_last_set: str = ""
    password_expired: bool = False
    password_never_expires: bool = False
    must_change: bool = False
    expires: str = ""
    protected: bool = False
    password_reset: bool = False
    kind: str = "user"

    @property
    def key(self) -> str:
        return self.sam.lower()


@dataclass
class Computer:
    name: str
    ou: str = ""
    enabled: bool = True
    os: str = ""
    last_logon: str = ""
    description: str = ""
    managed_by: str = ""
    protected: bool = False
    kind: str = "computer"

    @property
    def key(self) -> str:
        return self.name.lower()

    @property
    def sam(self) -> str:
        return self.name + "$"


@dataclass
class Group:
    name: str
    ou: str = ""
    scope: str = "Global"
    category: str = "Security"
    description: str = ""
    managed_by: str = ""
    members: List[str] = field(default_factory=list)  # keys of users, computers and groups
    protected: bool = False
    kind: str = "group"

    @property
    def key(self) -> str:
        return self.name.lower()

    @property
    def sam(self) -> str:
        return self.name


def _time(value, label: str, required: bool = False) -> str:
    if value in (None, "") and not required:
        return ""
    try:
        parsed = datetime.strptime(value, TIME_FORMAT)
        if not YEARS[0] <= parsed.year <= YEARS[1] or parsed.strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"directory: {label} must look like 2026-11-16 08:40:00") from None
    return value


def _date(value) -> Optional[str]:
    """A date as year-month-day, from the forms a student is likely to type. None when it cannot be read."""
    if not isinstance(value, str):
        return None
    text = value.strip().split(" ")[0].split("T")[0]
    for layout in ("%Y-%m-%d", "%m/%d/%Y"):
        try:
            parsed = datetime.strptime(text, layout)
        except ValueError:
            continue
        return parsed.strftime("%Y-%m-%d") if YEARS[0] <= parsed.year <= YEARS[1] else None
    return None


def _entries(spec: dict, name: str, most: int) -> List[dict]:
    raw = spec.get(name, [])
    if not isinstance(raw, list) or len(raw) > most or not all(isinstance(item, dict) for item in raw):
        raise ValueError(f"directory: {name} must be a list of at most {most} entries")
    return raw


class Directory:
    def __init__(self, domain: str, now: str):
        self.domain = domain
        self.now = now
        self.objects: Dict[str, object] = {}  # users, computers and groups share one set of names
        self.events: List[dict] = []
        self.changes: List[dict] = []
        self.touched: set = set()
        self.followups_revealed = False
        self._followups: List[dict] = []

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "Directory":
        if not isinstance(spec, dict):
            raise ValueError("the directory section must be a set of named parts")
        domain = spec.get("domain")
        if not isinstance(domain, str) or not DOMAIN_RE.fullmatch(domain):
            raise ValueError("directory: the domain must look like corp.example")
        self = cls(domain, _time(spec.get("now"), "now", required=True))
        users = _entries(spec, "users", MAX_USERS)
        if not users:
            raise ValueError("the directory section needs at least one user")
        for raw in users:
            self._add(self._user(raw))
        for raw in _entries(spec, "computers", MAX_COMPUTERS):
            if not isinstance(raw.get("name"), str) or not SAM_RE.fullmatch(raw["name"]):
                raise ValueError("directory: every computer needs a name made of letters, digits, dots and dashes")
            self._add(Computer(raw["name"], _text(raw.get("ou"), 120), raw.get("enabled", True) is not False, _text(raw.get("os"), 60),
                               _time(raw.get("last_logon"), "a computer's last_logon"), _text(raw.get("description"), 200),
                               raw.get("managed_by") or ""))
        for raw in _entries(spec, "groups", MAX_GROUPS):
            if not isinstance(raw.get("name"), str) or not GROUP_RE.fullmatch(raw["name"]) or raw["name"] != raw["name"].strip():
                raise ValueError("directory: every group needs a name made of letters, digits, spaces, dots and dashes")
            members = raw.get("members", [])
            if not isinstance(members, list) or len(members) > MAX_MEMBERS or not all(isinstance(m, str) for m in members):
                raise ValueError(f"directory: the members of group '{raw['name']}' must be a list of names")
            self._add(Group(raw["name"], _text(raw.get("ou"), 120), _text(raw.get("scope"), 20) or "Global",
                            _text(raw.get("category"), 20) or "Security", _text(raw.get("description"), 200),
                            raw.get("managed_by") or "", [m.lower() for m in members], raw.get("protected") is True))
        for obj in self.objects.values():
            for owner in filter(None, (getattr(obj, "manager", ""), getattr(obj, "managed_by", ""))):
                if not isinstance(owner, str) or not isinstance(self.objects.get(owner.lower()), User):
                    raise ValueError(f"directory: '{obj.sam}' names a manager or owner that is not a user in the section")
            if isinstance(obj, Group) and (len(set(obj.members)) != len(obj.members) or any(m not in self.objects for m in obj.members)):
                raise ValueError(f"directory: group '{obj.name}' lists a member that is not in the section, or lists one twice")
        self._rids = {key: 1104 + index for index, key in enumerate(self.objects)}
        seen = set()
        for raw in _entries(spec, "events", MAX_EVENTS):
            index, number = raw.get("index"), raw.get("id")
            if type(index) is not int or type(number) is not int or not 0 < index < 10 ** 9 or not 0 < number < 10 ** 6 or index in seen:
                raise ValueError("directory: every event needs a whole-number index, used once, and a whole-number id")
            seen.add(index)
            self.events.append({"index": index, "time": _time(raw.get("time"), "an event's time", required=True), "id": number,
                                "type": "FailureAudit" if raw.get("type") == "FailureAudit" else "SuccessAudit",
                                "message": _text(raw.get("message"), 600)})
        raw_followups = spec.get("followups", [])
        for item, raw in zip(load_followups(raw_followups, self, "directory"), raw_followups):
            _time(item["event"]["time"], "a follow-up event's time", required=True)
            number, lock = raw["event"].get("id", 4740), raw.get("lock")
            item["event"]["type"] = "FailureAudit" if raw["event"].get("type") == "FailureAudit" else "SuccessAudit"
            if type(number) is not int or not 0 < number < 10 ** 6:
                raise ValueError("directory: a follow-up event's id must be a whole number")
            if lock is not None and not (isinstance(lock, str) and isinstance(self.objects.get(lock.lower()), User)):
                raise ValueError("directory: a follow-up can lock only a user in the section")
            self._followups.append({**item, "id": number, "lock": lock.lower() if lock else None})
        return self

    def _add(self, obj) -> None:
        if obj.key in self.objects:
            raise ValueError(f"directory: the name '{obj.key}' is used more than once")
        self.objects[obj.key] = obj

    @staticmethod
    def _user(raw: dict) -> User:
        sam, name = raw.get("sam"), _text(raw.get("name"), 80).strip()
        if not isinstance(sam, str) or not SAM_RE.fullmatch(sam) or not name:
            raise ValueError("directory: every user needs a sam name without spaces and a display name")
        expires = raw.get("expires") or ""
        if expires and _date(expires) != expires:
            raise ValueError(f"directory: user '{sam}': expires must be a date such as 2027-01-31")
        bad = raw.get("bad_logons", 0)
        if type(bad) is not int or not 0 <= bad <= 9999:
            raise ValueError(f"directory: user '{sam}': bad_logons must be a whole number")
        return User(
            sam, name, _text(raw.get("ou"), 120), _text(raw.get("title"), 80), _text(raw.get("department"), 80),
            raw.get("manager") or "", _text(raw.get("description"), 200), raw.get("enabled", True) is not False,
            raw.get("locked") is True, bad, _time(raw.get("last_bad"), f"user '{sam}': last_bad"),
            _time(raw.get("last_logon"), f"user '{sam}': last_logon"),
            _time(raw.get("password_last_set"), f"user '{sam}': password_last_set"), raw.get("password_expired") is True,
            raw.get("password_never_expires") is True, raw.get("must_change") is True, expires, raw.get("protected") is True,
        )

    # ---- lookups ----------------------------------------------------------------------

    def _typed(self, text, kind) -> Optional[object]:
        obj = self.objects.get(text.lower()) if isinstance(text, str) else None
        return obj if isinstance(obj, kind) else None

    def user(self, text) -> Optional[User]:
        return self._typed(text, User)  # by account name only, as in the real directory: a display name is not an identity

    def computer(self, text) -> Optional[Computer]:
        return self._typed(text[:-1] if isinstance(text, str) and text.endswith("$") else text, Computer)

    def group(self, text) -> Optional[Group]:
        return self._typed(text, Group)

    def account(self, text):
        """What the account commands accept: a user, or a computer by its account name, which ends in $."""
        if isinstance(text, str) and text.endswith("$"):
            return self.computer(text)
        return self.user(text)

    def principal(self, text):
        return self.account(text) or self.group(text)

    def anything(self, text):
        return self.user(text) or self.computer(text) or self.group(text)

    def _dcs(self) -> str:
        return ",".join(f"DC={part}" for part in self.domain.split("."))

    def dn(self, obj) -> str:
        ous = ",".join(f"OU={part}" for part in reversed([p for p in obj.ou.split("/") if p])) or "CN=Users"
        return f"CN={obj.name},{ous},{self._dcs()}"

    def _guid(self, obj) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{obj.key}.{self.domain}"))

    def _sid(self, obj) -> str:
        digest = hashlib.sha256(self.domain.encode()).digest()
        parts = "-".join(str(int.from_bytes(digest[i:i + 4], "big")) for i in (0, 4, 8))
        return f"S-1-5-21-{parts}-{self._rids[obj.key]}"

    def groups_of(self, obj) -> List[Group]:
        return [g for g in self.objects.values() if isinstance(g, Group) and obj.key in g.members]

    def members(self, group: Group, recursive: bool) -> List[object]:
        """Direct members, or with recursive every user and computer inside, each once. Groups may contain each other."""
        if not recursive:
            return [self.objects[key] for key in group.members]
        found, seen, queue = [], {group.key}, list(group.members)
        while queue:
            key = queue.pop(0)
            if key in seen:
                continue
            seen.add(key)
            obj = self.objects[key]
            if isinstance(obj, Group):
                queue.extend(obj.members)
            else:
                found.append(obj)
        return found

    def is_member(self, group: Group, obj) -> bool:
        """Whether the object is in the group, directly or through a group inside it."""
        return self._inside(group, obj, set())

    def _inside(self, group: Group, obj, seen: set) -> bool:
        if group.key in seen:
            return False
        seen.add(group.key)
        return obj.key in group.members or any(isinstance(self.objects[k], Group) and self._inside(self.objects[k], obj, seen)
                                               for k in group.members)

    def expired(self, user: User) -> bool:
        return bool(user.expires) and user.expires <= self.now[:10]

    # ---- what each kind of object looks like --------------------------------------------

    def _owner(self, name: str) -> str:
        return self.dn(self.objects[name.lower()]) if name else ""

    def _braces(self, objs) -> str:
        return "{" + ", ".join(self.dn(o) for o in objs) + "}"

    def props(self, obj) -> Tuple[dict, dict]:
        """The properties shown by default, and the ones that -Properties adds."""
        base = {"DistinguishedName": self.dn(obj), "Name": obj.name, "ObjectClass": obj.kind, "ObjectGUID": self._guid(obj),
                "SamAccountName": obj.sam, "SID": self._sid(obj)}
        if isinstance(obj, Group):
            base.update(GroupCategory=obj.category, GroupScope=obj.scope)
            return base, {"Description": obj.description, "ManagedBy": self._owner(obj.managed_by),
                          "Members": self._braces(self.members(obj, False)), "MemberOf": self._braces(self.groups_of(obj))}
        if isinstance(obj, Computer):
            base.update(DNSHostName=f"{obj.name}.{self.domain}", Enabled=obj.enabled, UserPrincipalName="")
            return base, {"Description": obj.description, "LastLogonDate": obj.last_logon, "ManagedBy": self._owner(obj.managed_by),
                          "MemberOf": self._braces(self.groups_of(obj)), "OperatingSystem": obj.os}
        first, _, last = obj.name.partition(" ")
        base.update(Enabled=obj.enabled, GivenName=first, Surname=last, UserPrincipalName=f"{obj.sam}@{self.domain}")
        return base, {
            "AccountExpirationDate": f"{obj.expires} 00:00:00" if obj.expires else "", "BadLogonCount": obj.bad_logons,
            "Department": obj.department, "Description": obj.description, "LastBadPasswordAttempt": obj.last_bad,
            "LastLogonDate": obj.last_logon, "LockedOut": obj.locked, "Manager": self._owner(obj.manager),
            "MemberOf": self._braces(self.groups_of(obj)),
            # As in the real directory: an account that must change its password shows no set date and an expired password.
            "PasswordExpired": obj.password_expired or obj.must_change,
            "PasswordLastSet": "" if obj.must_change else obj.password_last_set,
            "PasswordNeverExpires": obj.password_never_expires, "Title": obj.title,
        }

    def shown(self, obj, wanted: Optional[str]) -> dict:
        base, extra = self.props(obj)
        if wanted is not None:
            names = {name.lower(): name for name in list(base) + list(extra)}
            for name in ([] if wanted.strip() == "*" else [w.strip() for w in wanted.split(",")]):
                if name.lower() not in names:
                    raise _Mistake(f"One or more properties are invalid. Parameter name: {name[:40]}")
                base[names[name.lower()]] = {**base, **extra}[names[name.lower()]]
            if wanted.strip() == "*":
                base.update(extra)
        return {name: _cell(base[name]) for name in sorted(base, key=str.lower)}

    def found_account(self, obj) -> dict:
        base, extra = self.props(obj)
        everything = {**base, **extra}
        names = ("AccountExpirationDate", "DistinguishedName", "Enabled", "LastLogonDate", "LockedOut", "Name", "ObjectClass",
                 "ObjectGUID", "PasswordExpired", "PasswordNeverExpires", "SamAccountName", "SID", "UserPrincipalName")
        return {name: _cell(everything.get(name, "")) for name in names}

    # ---- evidence for the instructor ---------------------------------------------------

    def _checked(self, name: str, entry):
        """The object a check entry names, or None when this check cannot be about it."""
        if name in ("dir_unlocked", "dir_password_reset", "dir_password_not_reset", "dir_must_change", "dir_expiry", "dir_not_expired"):
            return self.user(entry) if isinstance(entry, str) else None
        if name in ("dir_enabled", "dir_disabled"):
            return (self.user(entry) or self.computer(entry)) if isinstance(entry, str) else None
        return self.anything(entry) if isinstance(entry, str) else None

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in LIST_CHECKS:
            return all(self._checked(name, entry) is not None for entry in value)
        if not all(isinstance(entry, (list, tuple)) and len(entry) == 2 for entry in value):
            return False
        if name == "dir_expiry":
            return all(self._checked(name, who) is not None and isinstance(dates, list) and dates
                       and all(d == NEVER or (isinstance(d, str) and _date(d) == d) for d in dates) for who, dates in value)
        return all(isinstance(g, str) and self.group(g) is not None and isinstance(m, str) and self.anything(m) is not None
                   for g, m in value)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "dir_members":
            return all(self.is_member(self.group(g), self.anything(m)) for g, m in value)
        if name == "dir_not_members":
            return not any(self.is_member(self.group(g), self.anything(m)) for g, m in value)
        if name == "dir_expiry":
            return all((self.user(who).expires or NEVER) in dates for who, dates in value)
        objs = [self._checked(name, entry) for entry in value]
        if name == "dir_unchanged":
            return not any(o.key in self.touched for o in objs)
        test = {"dir_unlocked": lambda o: not o.locked, "dir_enabled": lambda o: o.enabled, "dir_disabled": lambda o: not o.enabled,
                "dir_password_reset": lambda o: o.password_reset, "dir_password_not_reset": lambda o: not o.password_reset,
                "dir_must_change": lambda o: o.must_change, "dir_not_expired": lambda o: not self.expired(o)}[name]
        return all(test(o) for o in objs)

    def reveal_followups(self) -> int:
        """Add what happens next, decided on the state the student left. Happens once, and ends changes."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        due = [item for item in self._followups
               if all((self.check(name, value) is True) == wanted for wanted, name, value in item["when"])]
        for item in due:
            self.events.append({"index": max([e["index"] for e in self.events] or [9000]) + 1, "time": item["event"]["time"],
                                "id": item["id"], "type": item["event"]["type"], "message": item["event"]["text"]})
            if item["lock"]:
                user = self.objects[item["lock"]]
                user.locked, user.bad_logons, user.last_bad = True, max(user.bad_logons, 5), item["event"]["time"]
        return len(due)

    def record(self, obj, change: str, also=None) -> None:
        self.touched.update(o.key for o in (obj, also) if o is not None)
        if len(self.changes) < MAX_CHANGES:
            self.changes.append({"object": obj.sam, "change": change})

    def snapshot(self) -> List[dict]:
        return [dict(row) for row in self.changes]


# ---- output ---------------------------------------------------------------------------------

def _cell(value) -> str:
    return str(value) if type(value) in (bool, int) else value


def _as_list(rows: List[dict]) -> str:
    blocks = []
    for row in rows:
        width = max(len(name) for name in row)
        blocks.append("\n".join(f"{name.ljust(width)} : {value}" for name, value in row.items()))
    return "\n\n".join(blocks)


def _as_table(rows: List[dict]) -> str:
    names = list(rows[0])
    cut = [[v if len(v) <= MAX_CELL else v[:MAX_CELL - 3] + "..." for v in (row.get(n, "") for n in names)] for row in rows]
    widths = [max(len(name), *(len(line[i]) for line in cut)) for i, name in enumerate(names)]
    lines = [names, ["-" * len(name) for name in names]] + cut
    return "\n".join(" ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip() for line in lines)


def _pick(rows: List[dict], wanted: List[str]) -> List[dict]:
    picked = []
    for row in rows:
        names = {name.lower(): name for name in row}
        picked.append({names.get(w.lower(), w): row.get(names.get(w.lower(), w), "") for w in wanted})
    return picked


def _event_rows(events: List[dict], short: bool) -> List[dict]:
    if short:  # the default view cuts the message, as the real command does
        return [{"Index": str(e["index"]), "Time": e["time"], "EntryType": e["type"], "InstanceID": str(e["id"]),
                 "Message": e["message"] if len(e["message"]) <= EVENT_MESSAGE_CHARS else e["message"][:EVENT_MESSAGE_CHARS] + "..."}
                for e in events]
    return [{"Index": str(e["index"]), "EntryType": e["type"], "InstanceId": str(e["id"]), "Message": e["message"],
             "Source": "Microsoft-Windows-Security-Auditing", "TimeGenerated": e["time"]} for e in events]


def _render(rows: List[dict], view: Optional[Tuple[str, List[str]]], events: Optional[List[dict]]) -> ToolResult:
    """Print the results the way PowerShell would: a list by default, or what the pipe asked for."""
    count = len(events) if events is not None else len(rows)
    if view and view[0] == "measure":
        return ToolResult(True, _as_list([{"Count": str(count), "Average": "", "Sum": "", "Maximum": "", "Minimum": "", "Property": ""}]),
                          count=max(count, 1))
    if count == 0:
        return ToolResult(True, NO_OUTPUT)
    if events is not None:
        rows = _event_rows(events, short=view is None)
        if view is None:
            return ToolResult(True, clip(_as_table(rows)), count=count)
    if view is None:
        return ToolResult(True, clip(_as_list(rows)), count=count)
    kind, wanted = view
    if wanted:
        rows = _pick(rows, wanted)
    if kind == "ft" or (kind == "select" and len(rows[0]) <= 4):
        return ToolResult(True, clip(_as_table(rows)), count=count)
    return ToolResult(True, clip(_as_list(rows)), count=count)


# ---- reading a command -----------------------------------------------------------------------

def _tokens(text: str) -> List[Tuple[str, bool]]:
    """Words, with quoted text and {braces} kept whole. Each comes with whether it was quoted."""
    out: List[Tuple[str, bool]] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == "|":
            out.append(("|", False))
            i += 1
        elif ch in "'\"{(":
            close = {"{": "}", "(": ")"}.get(ch, ch)
            end = text.rfind(close, i + 1) if ch == "(" else text.find(close, i + 1)
            if end < 0:
                raise _Mistake(f"The string is missing the terminator: {close}.")
            out.append((text[i + 1:end], True))
            i = end + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "|'\"{(":
                j += 1
            out.append((text[i:j], False))
            i = j
    joined: List[Tuple[str, bool]] = []
    for word, quoted in out:  # a, b and 'a', b are one list
        if joined and joined[-1][0] != "|" and word != "|" and (joined[-1][0].endswith(",") or (word.startswith(",") and not quoted)):
            joined[-1] = (joined[-1][0] + word, True)
        elif joined and joined[-1][0].endswith(":") and PARAM_RE.match(joined[-1][0]) and not joined[-1][1]:  # -Name:'value'
            joined[-1] = (joined[-1][0] + word, False)
        else:
            joined.append((word, quoted))
    return joined


V, S = "value", "switch"
IDENTITY = {"Identity": V}
CMDLETS = {
    "get-aduser": ("Get-ADUser", {"Identity": V, "Properties": V, "Filter": V}, ("Identity",), False),
    "get-adcomputer": ("Get-ADComputer", {"Identity": V, "Properties": V, "Filter": V}, ("Identity",), False),
    "get-adgroup": ("Get-ADGroup", {"Identity": V, "Properties": V, "Filter": V}, ("Identity",), False),
    "get-adgroupmember": ("Get-ADGroupMember", {"Identity": V, "Recursive": S}, ("Identity",), False),
    "get-adprincipalgroupmembership": ("Get-ADPrincipalGroupMembership", IDENTITY, ("Identity",), False),
    "search-adaccount": ("Search-ADAccount", {"LockedOut": S, "AccountDisabled": S, "AccountExpired": S, "PasswordExpired": S,
                                              "UsersOnly": S, "ComputersOnly": S}, (), False),
    "get-eventlog": ("Get-EventLog", {"LogName": V, "InstanceId": V, "Newest": V}, ("LogName",), False),
    "unlock-adaccount": ("Unlock-ADAccount", {"Identity": V, "Confirm": S}, ("Identity",), True),
    "enable-adaccount": ("Enable-ADAccount", {"Identity": V, "Confirm": S}, ("Identity",), True),
    "disable-adaccount": ("Disable-ADAccount", {"Identity": V, "Confirm": S}, ("Identity",), True),
    "set-adaccountpassword": ("Set-ADAccountPassword", {"Identity": V, "Reset": S, "NewPassword": V}, ("Identity",), True),
    "set-aduser": ("Set-ADUser", {"Identity": V, "ChangePasswordAtLogon": V}, ("Identity",), True),
    "add-adgroupmember": ("Add-ADGroupMember", {"Identity": V, "Members": V, "Confirm": S}, ("Identity", "Members"), True),
    "remove-adgroupmember": ("Remove-ADGroupMember", {"Identity": V, "Members": V, "Confirm": S}, ("Identity", "Members"), True),
    "set-adaccountexpiration": ("Set-ADAccountExpiration", {"Identity": V, "DateTime": V}, ("Identity", "DateTime"), True),
    "clear-adaccountexpiration": ("Clear-ADAccountExpiration", IDENTITY, ("Identity",), True),
}


def _arguments(words: List[Tuple[str, bool]], params: dict, positional: tuple) -> Dict[str, str]:
    known = {name.lower(): name for name in params}
    args: Dict[str, str] = {}
    i = 0
    while i < len(words):
        word, quoted = words[i]
        i += 1
        if not quoted and PARAM_RE.match(word):
            typed, _, inline = word[1:].partition(":")
            name = known.get(typed.lower())
            if name is None:
                raise _Mistake(f"A parameter cannot be found that matches parameter name '{typed[:40]}'.")
            if params[name] == S:
                args[name] = inline or "$true"
            elif inline:
                args[name] = inline
            elif i < len(words) and (words[i][1] or not PARAM_RE.match(words[i][0])):
                args[name] = words[i][0]
                i += 1
            else:
                raise _Mistake(f"Missing an argument for parameter '{name}'.")
        else:
            free = next((name for name in positional if name not in args), None)
            if free is None:
                raise _Mistake(f"A positional parameter cannot be found that accepts argument '{word[:40]}'.")
            args[free] = word
    return args


def _need(args: dict, name: str) -> str:
    if not args.get(name):
        raise _Mistake(f"Cannot validate argument on parameter '{name}'. The argument is null or empty. "
                       "Provide an argument that is not null or empty, and then try the command again.")
    return args[name]


def _missing(d: Directory, text: str) -> _Mistake:
    return _Mistake(f"Cannot find an object with identity: '{text[:60]}' under: '{d._dcs()}'.")


def _find(d: Directory, lookup, text: str):
    obj = lookup(text)
    if obj is None:
        raise _missing(d, text)
    return obj


def _matches(row: dict, clause: Tuple[str, str, str]) -> bool:
    name, op, wanted = clause
    value = next((v for k, v in row.items() if k.lower() == name.lower()), None)
    if value is None:
        return False
    value, wanted = value.lower(), wanted.lower()
    if op == "like":
        return fnmatchcase(value, wanted)
    return (value == wanted) == (op == "eq")


def _filter(text: str) -> Optional[Tuple[str, str, str]]:
    if text.strip() == "*":
        return None
    match = FILTER_RE.fullmatch(text)
    if match is None or re.search(r"\s-(and|or|not)\b", match.group(3), re.I) or match.group(3).count("'") > 2:
        raise _Mistake(f"Error parsing query: '{text[:80]}'. This console reads * or one test such as \"Department -eq 'Finance'\".")
    value = match.group(3).strip("'\"")
    return match.group(1), match.group(2), {"$true": "True", "$false": "False"}.get(value.lower(), value)


# ---- the read commands ---------------------------------------------------------------------

def _get(d: Directory, args: dict, kind, lookup) -> List[dict]:
    if "Identity" in args:
        return [d.shown(_find(d, lookup, _need(args, "Identity")), args.get("Properties"))]
    if "Filter" not in args:
        raise _Mistake("Give a name, or use -Filter. For example: -Filter *")
    clause = _filter(args["Filter"])
    objs = [o for o in d.objects.values() if isinstance(o, kind)]
    if clause is not None:
        objs = [o for o in objs if _matches(d.shown(o, "*"), clause)]
    return [d.shown(o, args.get("Properties")) for o in objs]


def _member_row(d: Directory, obj) -> dict:
    return {"distinguishedName": d.dn(obj), "name": obj.name, "objectClass": obj.kind, "objectGUID": d._guid(obj),
            "SamAccountName": obj.sam, "SID": d._sid(obj)}


def _search(d: Directory, args: dict) -> List[dict]:
    kinds = [name for name in ("LockedOut", "AccountDisabled", "AccountExpired", "PasswordExpired") if name in args]
    if len(kinds) != 1:
        raise _Mistake("Choose one of -LockedOut, -AccountDisabled, -AccountExpired or -PasswordExpired.")
    if "UsersOnly" in args and "ComputersOnly" in args:
        raise _Mistake("Use -UsersOnly or -ComputersOnly, not both.")
    test = {"LockedOut": lambda o: getattr(o, "locked", False), "AccountDisabled": lambda o: not o.enabled,
            "AccountExpired": lambda o: isinstance(o, User) and d.expired(o),
            "PasswordExpired": lambda o: isinstance(o, User) and (o.password_expired or o.must_change)}[kinds[0]]
    wanted = User if "UsersOnly" in args else Computer if "ComputersOnly" in args else (User, Computer)
    return [d.found_account(o) for o in d.objects.values() if isinstance(o, wanted) and test(o)]


def _event_log(d: Directory, args: dict) -> List[dict]:
    if "LogName" not in args:
        raise _Mistake("The LogName parameter is required. For example: Get-EventLog -LogName Security -Newest 20")
    if args["LogName"].lower() != "security":
        raise _Mistake(f"The event log '{args['LogName'][:40]}' on computer '.' does not exist.")
    numbers = {}
    for name in ("InstanceId", "Newest"):
        if name in args:
            if not digits(args[name]) or len(args[name]) > 9:
                raise _Mistake(f"Cannot bind parameter '{name}'. Cannot convert value \"{args[name][:40]}\" to type \"System.Int32\".")
            numbers[name] = int(args[name])
    events = sorted(d.events, key=lambda e: (e["time"], e["index"]), reverse=True)
    if "InstanceId" in numbers:
        events = [e for e in events if e["id"] == numbers["InstanceId"]]
    return events[:numbers["Newest"]] if "Newest" in numbers else events


# ---- the change commands -------------------------------------------------------------------

def _guard(obj) -> None:
    if obj.protected:
        raise _Mistake(DENIED)


def _change(d: Directory, name: str, args: dict) -> dict:
    """Make one change. Returns what changed, for the session file."""
    if name in ("Add-ADGroupMember", "Remove-ADGroupMember"):
        group = _find(d, d.group, _need(args, "Identity"))
        members = [_find(d, d.principal, m.strip()) for m in _need(args, "Members").split(",")]
        _guard(group)
        adding = name.startswith("Add")
        for m in members:
            if adding and (m.key in group.members or m is group):
                raise _Mistake("The specified account name is already a member of the group")
            if not adding and m.key not in group.members:
                raise _Mistake("The specified account name is not a member of the group")
        if len({m.key for m in members}) != len(members) or len(group.members) + len(members) > MAX_MEMBERS:
            raise _Mistake("The list of members could not be used. Name each member once.")
        for m in members:
            group.members.append(m.key) if adding else group.members.remove(m.key)
            d.record(m, f"{'added to' if adding else 'removed from'} {group.name}", also=group)
        return {"group": group.name, "added" if adding else "removed": [m.sam for m in members]}
    if name in ("Set-ADAccountPassword", "Set-ADUser", "Set-ADAccountExpiration", "Clear-ADAccountExpiration"):
        user = _find(d, d.user, _need(args, "Identity"))
        if name == "Set-ADAccountPassword":
            if "Reset" not in args:
                raise _Mistake("To set a new password without the old one, add -Reset.")
            _guard(user)
            user.password_reset, user.password_last_set, user.password_expired, user.must_change = True, d.now, False, False
            d.record(user, "password reset")
            return {"password_reset": user.sam}
        if name == "Set-ADUser":
            if "ChangePasswordAtLogon" not in args:
                raise _Mistake("In this console Set-ADUser sets one thing: -ChangePasswordAtLogon $true or $false.")
            value = {"$true": True, "true": True, "1": True, "$false": False, "false": False, "0": False}.get(args["ChangePasswordAtLogon"].lower())
            if value is None:
                raise _Mistake(f"Cannot bind parameter 'ChangePasswordAtLogon'. Cannot convert value "
                               f"\"{args['ChangePasswordAtLogon'][:40]}\" to type \"System.Boolean\". Use $true or $false.")
            _guard(user)
            if user.must_change != value:
                user.must_change = value
                if not value:
                    user.password_last_set = d.now
                d.record(user, f"must change password at next sign-in: {'on' if value else 'off'}")
            return {"change_at_logon": user.sam, "value": value}
        if name == "Set-ADAccountExpiration":
            date = _date(_need(args, "DateTime"))
            if date is None:
                raise _Mistake(f"Cannot bind parameter 'DateTime'. Cannot convert value \"{args['DateTime'][:40]}\" to type "
                               "\"System.DateTime\". Use year-month-day, for example 2027-01-31.")
            _guard(user)
            user.expires = date
            d.record(user, f"expiry set to {date}")
            return {"expiry": user.sam, "date": date}
        _guard(user)
        if user.expires:
            user.expires = ""
            d.record(user, "expiry cleared")
        return {"expiry": user.sam, "date": NEVER}
    account = _find(d, d.account, _need(args, "Identity"))
    _guard(account)
    if name == "Unlock-ADAccount":
        if getattr(account, "locked", False):
            account.locked, account.bad_logons = False, 0
            d.record(account, "unlocked")
        return {"unlocked": account.sam}
    enable = name == "Enable-ADAccount"
    if account.enabled != enable:
        account.enabled = enable
        d.record(account, "enabled" if enable else "disabled")
    return {"enabled" if enable else "disabled": account.sam}


# ---- the console ---------------------------------------------------------------------------

def _stages(words: List[Tuple[str, bool]]) -> List[List[Tuple[str, bool]]]:
    stages, current = [], []
    for word in words:
        if word == ("|", False):
            stages.append(current)
            current = []
        else:
            current.append(word)
    return stages + [current]


def _view(words: List[Tuple[str, bool]]) -> Tuple[str, List[str]]:
    kind = VIEWS.get(words[0][0].lower()) if not words[0][1] else None
    if kind is None:
        raise _Mistake(f"{words[0][0][:40]} : {PIPE_HELP}.")
    rest = [w for w, quoted in words[1:] if quoted or w.lower() != "-property"]
    extra = next((w for w, quoted in words[1:] if not quoted and PARAM_RE.match(w) and w.lower() != "-property"), None)
    if extra is not None:
        raise _Mistake(f"{words[0][0][:40]} : A parameter cannot be found that matches parameter name '{extra[1:41]}'. "
                       "In this console it takes property names only.")
    wanted = [name.strip() for name in ",".join(rest).split(",") if name.strip() and name.strip() != "*"]
    if kind == "select" and not wanted:
        raise _Mistake("Select-Object : name the properties to keep, for example: | Select-Object Name,Enabled")
    return kind, wanted[:20]


def run_directory(text: str, directory: Directory, changes_allowed: bool) -> ToolResult:
    """Run one directory console command. Never raises on student input."""
    label = ""
    try:
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, EMPTY)
        if text.strip().lower().split()[0] in ("help", "get-help", "?"):
            return ToolResult(True, HELP_TEXT, count=1)
        stages = _stages(_tokens(text))
        if any(not stage for stage in stages):
            raise _Mistake("An empty pipe element is not allowed.")
        if len(stages) > 2:
            raise _Mistake(f"This console accepts one pipe. It {PIPE_HELP[13:]}.")
        typed = stages[0][0][0]
        if stages[0][0][1] or typed.lower() not in CMDLETS:
            raise _Mistake(f"{typed[:40]} : The term '{typed[:40]}' is not recognized as the name of a cmdlet, function, script file, "
                           "or operable program. Type 'help' for the commands this console accepts.")
        name, params, positional, changes = CMDLETS[typed.lower()]
        label = f"{name} : "
        args = _arguments(stages[0][1:], params, positional)
        if changes:
            if len(stages) > 1:
                raise _Mistake("This command prints nothing, so there is nothing to pipe.")
            if directory.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return ToolResult(True, DONE, count=1, delta=_change(directory, name, args))
        view = None
        if len(stages) > 1:
            label = ""
            view = _view(stages[1])
            label = f"{name} : "
        events = None
        if name == "Get-EventLog":
            rows, events = [], _event_log(directory, args)
        elif name == "Search-ADAccount":
            rows = _search(directory, args)
        elif name == "Get-ADGroupMember":
            group = _find(directory, directory.group, _need(args, "Identity"))
            rows = [_member_row(directory, o) for o in directory.members(group, "Recursive" in args)]
        elif name == "Get-ADPrincipalGroupMembership":
            obj = _find(directory, directory.principal, _need(args, "Identity"))
            rows = [directory.shown(g, None) for g in directory.groups_of(obj)]
        else:
            kind, lookup = {"Get-ADUser": (User, directory.user), "Get-ADComputer": (Computer, directory.computer),
                            "Get-ADGroup": (Group, directory.group)}[name]
            rows = _get(directory, args, kind, lookup)
        return _render(rows, view, events)
    except _Mistake as exc:
        return ToolResult(False, _text(label + str(exc), 600))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
