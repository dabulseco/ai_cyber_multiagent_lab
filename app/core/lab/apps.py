"""A simulated connected apps console.

The world file lists the outside apps an organisation's cloud office service has let in: who publishes
each, what it is for, who approved it, the permissions it holds, the keys it signs in with, where it has
signed in from and what it did. A student reads that record, marks the sign-ins that were out of
character for the app, and then removes keys, narrows permissions, restricts addresses or turns apps off.
Nothing here models an attacker: what happens at Verify is a fixed rule (see AppsConsole.outcome) applied,
in time order, to the attempts and the ordinary work the world lists, over the state the student left.
The console never says which sign-in is out of character, the baseline is counts only, and nothing from
`verify` or `followups` is shown before Verify. Sign-ins and activity older than `keeps_days` are not in
the console at all, and where `records_roll_over` is true the same number of days is counted back from
`verify.time` at Verify, for each app whose records were not preserved: that is ordinary retention, and the
console says which apps it reached and which kept their older records in a preserved copy. Everything is
deterministic, and student input never raises.

An app's `permissions` are what it holds at the start. Any of them that is not in `asked_for` was given to
the app after it was approved, and the console says so without saying by whom.

A key in an attempt or a work item is written `stolen:<key>` (a copy taken before the student acted: it
stops working once the key is removed or replaced) or `current:<key>` (whoever holds the key the
publisher has now: only removing the key stops it).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional, Set, Tuple
import ipaddress
import re

from core.lab.network import ToolResult, _text, clip

MAX_PERMISSIONS = 20
MAX_APPS = 20
MAX_KEYS = 10  # per app
MAX_SIGNINS = 600
MAX_ACTIVITY = 1500
MAX_BASELINE = 400
MAX_ATTEMPTS = 30
MAX_WORK = 60
MAX_FOLLOWUPS = 20
MAX_TEXT = 400
MAX_PERMISSION_CHARS = 40
MAX_KEEPS_DAYS = 3650
MAX_COUNT = 1_000_000
MAX_BASELINE_ADDRESSES = 20  # in one week
MAX_BASELINE_KINDS = 20  # kinds of activity in one week
MAX_COMMAND_CHARS = 900
SNAPSHOT_CHARS = 800
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
WEEK_RE = re.compile(r"[0-9]{4}-W[0-9]{2}")
DAY_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
NET_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?")
STATES = ("on", "off")
KEY_HOLDERS = ("stolen", "current")
DONE = "done"
MARK_CHECKS = ("signins_marked_outside", "signins_not_marked_outside")
KEY_CHECKS = ("app_keys_removed", "app_keys_kept", "app_keys_replaced")
PERMISSION_CHECKS = ("app_permissions_removed", "app_permissions_kept")
APP_CHECKS = ("apps_on", "apps_off", "app_records_preserved")
CHECKS = MARK_CHECKS + KEY_CHECKS + PERMISSION_CHECKS + ("apps_restricted",) + APP_CHECKS + ("app_attempts_stopped", "app_work_done")

HELP_TEXT = (
    "Connected apps console commands:\n"
    "  show apps    show app <name>       each app: publisher, purpose, who approved it, permissions, keys, where it may sign in from\n"
    "  show keys <app>    show key <app> <key>   who made a key and when, when it was last used and from where\n"
    "  show signins <app> [<day>]         each sign-in: time, address, key, result (a day looks like 2026-12-08)\n"
    "  show activity <app> [<day>]        what the app did after each sign-in, how much, and the permission it used\n"
    "  show baseline <app>                each earlier week: the addresses, the hours and how much of each kind of activity\n"
    "  search <words>                     apps, permissions, keys, sign-ins and activity that hold every word\n"
    "  show marks    show events          your marks; what followed from your changes, once Verify has begun\n"
    "  mark <signin> outside <reason>     your record: this sign-in was out of character for the app (say why)\n"
    "  mark <signin> inside    unmark <signin>\n"
    "  remove key <app> <key>             the key stops working, for everyone\n"
    "  replace key <app> <key>            the publisher is given a new key under the same name; the old copy stops working\n"
    "  remove permission <app> <permission>    grant permission <app> <permission>\n"
    "  restrict app <app> to <address range>    unrestrict app <app>   the app's keys work only from that range\n"
    "  turn off app <app>    turn on app <app>\n"
    "  preserve records <app>             keep a copy of the app's sign-ins and activity\n"
    "  help\n"
    "Marks are your own notes. The other changes are made to the organisation's systems."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: changes are not open yet. You can read everything and mark sign-ins."
ACTED_ON = "Error: Verify has begun, so the records, the marks and the settings are fixed. You can still read everything."
BAD_RANGE = ("Error: that is not an address range this console can use. Give one IPv4 address or a range such as "
             "198.51.100.0/28. To lift a restriction, use unrestrict app <app>.")
APP_HINT = "Use a name from 'show apps'."
KEY_HINT = "Use a name from 'show keys <app>'."
SIGNIN_HINT = "Use an id from 'show signins <app>'."


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Permission:
    name: str
    about: str


@dataclass
class Key:
    name: str
    created: str
    created_by: str
    removed: bool = False
    replaced: bool = False
    added: bool = False  # made by an attempt at Verify, so no check may name it

    @property
    def state(self) -> str:
        return "removed" if self.removed else "replaced" if self.replaced else "in use"


@dataclass
class App:
    name: str
    publisher: str
    purpose: str
    approved_by: str
    approved_on: str
    on: bool
    asked_for: List[str]
    permissions: List[str]
    restricted_to: Optional[ipaddress.IPv4Network]
    publisher_range: str
    keys: List[Key] = field(default_factory=list)
    preserved: bool = False
    held_at_start: Tuple[str, ...] = ()

    def may_hold(self, permission: str) -> bool:
        """Whether the app asked for the permission when it was approved, or held it at the start."""
        return permission in self.asked_for or permission in self.held_at_start

    def key(self, name, added: bool = True) -> Optional[Key]:
        if not isinstance(name, str):
            return None
        wanted = name.strip().lower()
        return next((k for k in self.keys if k.name.lower() == wanted and (added or not k.added)), None)


@dataclass
class Signin:
    id: str
    time: str
    app: str
    address: str
    key: str
    result: str
    gone: bool = False  # older than the days kept at Verify, with no preserved copy


@dataclass
class Activity:
    signin: str
    app: str
    time: str
    what: str
    permission: str
    count: int
    detail: str
    gone: bool = False  # older than the days kept at Verify, with no preserved copy


def _squeezed(text: str) -> str:
    return " ".join(text.lower().split())


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"apps: {label} must look like 2026-12-01T09:00:00Z") from None
    return value


def _is_day(value) -> bool:
    try:
        return isinstance(value, str) and DAY_RE.fullmatch(value) is not None and bool(datetime.strptime(value, "%Y-%m-%d"))
    except ValueError:
        return False


def _need(raw: dict, name: str, label: str, limit: int = MAX_TEXT) -> str:
    value = raw.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > limit or _text(value, limit) != value:
        raise ValueError(f"apps: {label} needs {name} as text of at most {limit} characters that can be shown")
    return value.strip()


def _ident(raw: dict, name: str, label: str) -> str:
    value = raw.get(name)
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValueError(f"apps: {label} needs {name} made of letters, digits, dots and dashes, with no spaces")
    return value


def _items(spec: dict, key: str, limit: int, required: bool = False) -> List[dict]:
    value = spec.get(key, [])
    if not isinstance(value, list) or len(value) > limit or (required and not value):
        raise ValueError(f"apps: {key} must be a list of {'one' if required else 'none'} to {limit}")
    if not all(isinstance(item, dict) for item in value):
        raise ValueError(f"apps: every entry of {key} must be a set of named parts")
    return value


def _network(text) -> Optional[ipaddress.IPv4Network]:
    """An IPv4 network or one address, written with the digits 0 to 9. None for anything else, and for every address."""
    if not isinstance(text, str) or not NET_RE.fullmatch(text):
        return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv4Network) and net.prefixlen > 0 else None


def _address(text) -> Optional[ipaddress.IPv4Address]:
    net = _network(text) if isinstance(text, str) and "/" not in text else None
    return net.network_address if net is not None else None


def _whole(value, most: int = MAX_COUNT) -> bool:
    return type(value) is int and 0 <= value <= most


def _find(items, attr: str, name):
    if not isinstance(name, str):
        return None
    wanted = name.strip().lower()
    return next((i for i in items if getattr(i, attr).lower() == wanted), None)


class AppsConsole:
    def __init__(self):
        self.now = ""
        self.keeps_days = 0
        self.rolls = False
        self.permissions: List[Permission] = []
        self.apps: List[App] = []
        self.signins: List[Signin] = []
        self.activity: List[Activity] = []
        self.baseline: List[dict] = []
        self.marks: Dict[str, Tuple[str, str]] = {}
        self.events: List[dict] = []
        self.followups_revealed = False
        self.verify_time = ""
        self._items: List[dict] = []  # the attempts, then the work: never shown before Verify
        self._outcomes: Dict[str, str] = {}  # fixed when Verify begins
        self._followups: List[dict] = []

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "AppsConsole":
        if not isinstance(spec, dict):
            raise ValueError("apps: the section must be a set of named parts")
        self = cls()
        self.now = _time(spec.get("now"), "now")
        if not _whole(spec.get("keeps_days"), MAX_KEEPS_DAYS) or spec["keeps_days"] < 1:
            raise ValueError(f"apps: keeps_days must be a whole number of days from 1 to {MAX_KEEPS_DAYS}")
        self.keeps_days = spec["keeps_days"]
        if not isinstance(spec.get("records_roll_over", False), bool):
            raise ValueError("apps: records_roll_over must be true or false")
        self.rolls = spec.get("records_roll_over", False)
        for raw in _items(spec, "permissions", MAX_PERMISSIONS, required=True):
            name = raw.get("name")
            if (not isinstance(name, str) or not name or len(name) > MAX_PERMISSION_CHARS or name != " ".join(name.split())
                    or _text(name, MAX_PERMISSION_CHARS) != name):
                raise ValueError(f"apps: a permission needs a name of at most {MAX_PERMISSION_CHARS} characters, in words with single spaces")
            if self.permission(name) is not None:
                raise ValueError(f"apps: the permission '{name}' is used more than once")
            self.permissions.append(Permission(name, _need(raw, "about", f"permission '{name}'")))
        for raw in _items(spec, "apps", MAX_APPS, required=True):
            self.apps.append(self._app(raw))
        seen: Set[str] = set()
        for raw in _items(spec, "signins", MAX_SIGNINS):
            sid = _ident(raw, "id", "a sign-in")
            if sid.lower() in seen:
                raise ValueError(f"apps: the sign-in id '{sid}' is used more than once")
            seen.add(sid.lower())
            label = f"sign-in '{sid}'"
            app = self._ref_app(raw.get("app"), label)
            self.signins.append(Signin(sid, _time(raw.get("time"), f"the time of {label}"), app.name, self._ref_address(raw, label),
                                       self._ref_key(app, raw.get("key"), label), _need(raw, "result", label, 60)))
        for raw in _items(spec, "activity", MAX_ACTIVITY):
            signin = self.signin(raw.get("signin"))
            if signin is None:
                raise ValueError("apps: an activity line names a sign-in this section does not have")
            label = f"an activity line after sign-in '{signin.id}'"
            detail = raw.get("detail", "")
            if not isinstance(detail, str) or len(detail) > MAX_TEXT or _text(detail, MAX_TEXT) != detail:
                raise ValueError(f"apps: {label} needs detail as text of at most {MAX_TEXT} characters, or none")
            if not _whole(raw.get("count")):
                raise ValueError(f"apps: {label} needs count as a whole number from 0 to {MAX_COUNT}")
            self.activity.append(Activity(signin.id, signin.app, _time(raw.get("time"), f"the time of {label}"), _need(raw, "what", label, 80),
                                          self._ref_permission(raw.get("permission"), label), raw["count"], detail.strip()))
        for raw in _items(spec, "baseline", MAX_BASELINE):
            self.baseline.append(self._baseline_row(raw))
        self._verification(spec.get("verify"))
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"apps: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        # What the console no longer keeps is not in it at all, so no command and no check can reach it.
        oldest = (datetime.strptime(self.now, TIME_FORMAT) - timedelta(days=self.keeps_days)).strftime(TIME_FORMAT)
        self.signins = sorted((s for s in self.signins if s.time >= oldest), key=lambda s: s.time)
        kept = {s.id for s in self.signins}
        self.activity = sorted((a for a in self.activity if a.signin in kept and a.time >= oldest), key=lambda a: a.time)
        return self

    def _ref_app(self, value, label: str) -> App:
        found = self.app(value)
        if found is None:
            raise ValueError(f"apps: {label} names an app this section does not have")
        return found

    def _ref_permission(self, value, label: str) -> str:
        found = self.permission(value)
        if found is None:
            raise ValueError(f"apps: {label} names a permission this section does not list")
        return found.name

    @staticmethod
    def _ref_key(app: App, value, label: str) -> str:
        found = app.key(value)
        if found is None:
            raise ValueError(f"apps: {label} names a key that app '{app.name}' does not have")
        return found.name

    @staticmethod
    def _ref_address(raw: dict, label: str) -> str:
        found = _address(raw.get("address"))
        if found is None:
            raise ValueError(f"apps: {label} needs address as one IPv4 address")
        return str(found)

    def _permission_list(self, raw: dict, name: str, label: str) -> List[str]:
        value = raw.get(name)
        if not isinstance(value, list) or len(value) > MAX_PERMISSIONS:
            raise ValueError(f"apps: {label} needs {name} as a list of permissions")
        names = [self._ref_permission(p, f"{label} ({name})") for p in value]
        if len(set(names)) != len(names):
            raise ValueError(f"apps: {label} lists a permission twice in {name}")
        return names

    def _app(self, raw: dict) -> App:
        name = _ident(raw, "name", "an app")
        if self.app(name) is not None:
            raise ValueError(f"apps: the app '{name}' is used more than once")
        label = f"app '{name}'"
        approved_on = raw.get("approved_on")
        if not _is_day(approved_on):
            raise ValueError(f"apps: {label} needs approved_on as a date such as 2025-03-04")
        if raw.get("state") not in STATES:
            raise ValueError(f"apps: {label} needs a state of {' or '.join(STATES)}")
        asked = self._permission_list(raw, "asked_for", label)
        held = self._permission_list(raw, "permissions", label)  # what is not in asked_for was given after approval
        ranges = {}
        for part in ("restricted_to", "publisher_range"):
            value = raw.get(part)
            ranges[part] = _network(value) if value is not None else None
            if value is not None and ranges[part] is None:
                raise ValueError(f"apps: {label} needs {part} as an IPv4 range such as 198.51.100.0/28, or as nothing")
        app = App(name, _need(raw, "publisher", label, 80), _need(raw, "purpose", label), _need(raw, "approved_by", label, 80), approved_on,
                  raw["state"] == "on", asked, held, ranges["restricted_to"],
                  str(ranges["publisher_range"]) if ranges["publisher_range"] is not None else "", held_at_start=tuple(held))
        raw_keys = raw.get("keys", [])
        if not isinstance(raw_keys, list) or len(raw_keys) > MAX_KEYS or not all(isinstance(k, dict) for k in raw_keys):
            raise ValueError(f"apps: {label} needs keys as a list of at most {MAX_KEYS}")
        for raw_key in raw_keys:
            key_name = _ident(raw_key, "name", f"a key of {label}")
            if app.key(key_name) is not None:
                raise ValueError(f"apps: {label} has the key '{key_name}' more than once")
            where = f"key '{key_name}' of {label}"
            app.keys.append(Key(key_name, _time(raw_key.get("created"), f"the creation time of {where}"), _need(raw_key, "created_by", where, 80)))
        return app

    def _baseline_row(self, raw: dict) -> dict:
        app = self._ref_app(raw.get("app"), "a baseline row")
        label = f"a baseline row of '{app.name}'"
        if not isinstance(raw.get("week"), str) or not WEEK_RE.fullmatch(raw["week"]):
            raise ValueError(f"apps: {label} needs week written like 2026-W47")
        addresses = raw.get("addresses")
        if not isinstance(addresses, list) or len(addresses) > MAX_BASELINE_ADDRESSES or any(_address(a) is None for a in addresses):
            raise ValueError(f"apps: {label} needs addresses as a list of at most {MAX_BASELINE_ADDRESSES} IPv4 addresses")
        counts = raw.get("activity")
        if (not isinstance(counts, dict) or len(counts) > MAX_BASELINE_KINDS
                or not all(isinstance(k, str) and k.strip() and len(k) <= 80 and _text(k, 80) == k and _whole(n) for k, n in counts.items())):
            raise ValueError(f"apps: {label} needs activity as at most {MAX_BASELINE_KINDS} kinds, each with a whole number")
        return {"app": app.name, "week": raw["week"], "addresses": [str(_address(a)) for a in addresses],
                "hours": _need(raw, "hours", label, 40), "activity": {k.strip(): n for k, n in counts.items()}}

    def _verification(self, raw) -> None:
        if not isinstance(raw, dict):
            raise ValueError("apps: the section needs verify as a set of named parts")
        self.verify_time = _time(raw.get("time"), "verify.time")
        seen: Set[str] = set()
        for part, limit in (("attempts", MAX_ATTEMPTS), ("work", MAX_WORK)):
            for raw_item in _items(raw, part, limit):
                iid = _ident(raw_item, "id", f"an entry of verify.{part}")
                if iid.lower() in seen:
                    raise ValueError(f"apps: the id '{iid}' is used more than once in verify")
                seen.add(iid.lower())
                label = f"'{iid}' in verify.{part}"
                holder, _, key = raw_item["key"].partition(":") if isinstance(raw_item.get("key"), str) else ("", "", "")
                if holder not in KEY_HOLDERS or not ID_RE.fullmatch(key):
                    raise ValueError(f"apps: {label} needs key written as stolen:<key> or current:<key>")
                adds = raw_item.get("adds_key")
                if adds is not None and (part == "work" or not isinstance(adds, str) or not ID_RE.fullmatch(adds)):
                    raise ValueError(f"apps: {label} can add a key only if it is an attempt, and the key needs a name with no spaces")
                self._items.append({
                    "id": iid, "attempt": part == "attempts", "time": _time(raw_item.get("time"), f"the time of {label}"),
                    "app": self._ref_app(raw_item.get("app"), label).name, "address": self._ref_address(raw_item, label),
                    "holder": holder, "key": key, "permission": self._ref_permission(raw_item.get("permission"), label),
                    "what": _need(raw_item, "what", label, 160), "adds_key": adds or ""})
        # In time order, a key must be one the app has or one an earlier attempt adds.
        known = {(a.name, k.name.lower()) for a in self.apps for k in a.keys}
        for item in self._ordered():
            if (item["app"], item["key"].lower()) not in known:
                raise ValueError(f"apps: '{item['id']}' in verify names a key that app '{item['app']}' does not have by then")
            if item["adds_key"]:
                if (item["app"], item["adds_key"].lower()) in known:
                    raise ValueError(f"apps: '{item['id']}' in verify adds a key that app '{item['app']}' already has by then")
                known.add((item["app"], item["adds_key"].lower()))
        for item in self._items:  # the app's own spelling of a key it has from the start
            found = self.app(item["app"]).key(item["key"])
            item["key"] = found.name if found is not None else item["key"]

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("apps: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("apps: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not isinstance(name, str):
                raise ValueError("apps: a follow-up condition must name a check")
            if name in CHECKS and not self.valid_check(name, value):  # another console's check is for the world to confirm
                raise ValueError(f"apps: a follow-up asks about the check '{name}' in a way this console cannot read")
            parsed.append((kind == "met", name, value))
        event = raw.get("event")
        text = event.get("text") if isinstance(event, dict) else None
        if not isinstance(text, str) or not _text(text, MAX_TEXT).strip() or len(text) > MAX_TEXT:
            raise ValueError(f"apps: a follow-up needs an event with text of at most {MAX_TEXT} characters")
        return {"when": parsed, "event": {"time": _time(event.get("time"), "a follow-up's time"), "text": _text(text, MAX_TEXT).strip()}}

    def conditions(self) -> List[Tuple[str, object]]:
        """Every check a follow-up depends on. Some belong to other tools, so the world confirms it can read them."""
        return [(name, value) for item in self._followups for _, name, value in item["when"]]

    # ---- lookups ----------------------------------------------------------------------

    def app(self, name) -> Optional[App]:
        return _find(self.apps, "name", name)

    def permission(self, name) -> Optional[Permission]:
        wanted = _squeezed(name) if isinstance(name, str) else None
        return next((p for p in self.permissions if p.name.lower() == wanted), None)

    def signin(self, sid) -> Optional[Signin]:
        return _find(self.signins, "id", sid)

    def items(self) -> List[dict]:
        """The attempts and the work Verify runs, as the world listed them. For tests and tools, never for the page."""
        return [dict(item) for item in self._items]

    def visible_signins(self, app: Optional[App] = None) -> List[Signin]:
        return [s for s in self.signins if not s.gone and (app is None or s.app == app.name)]

    def visible_activity(self, app: Optional[App] = None) -> List[Activity]:
        shown = {s.id for s in self.visible_signins(app)}
        return [a for a in self.activity if a.signin in shown and not a.gone]

    def records_gone(self, app: App) -> bool:
        return any(r.gone for r in self.signins + self.activity if r.app == app.name)

    def older_kept(self, app: App) -> bool:
        """Whether the app still lists a record older than the service keeps at Verify, as a preserved copy does."""
        oldest = self.kept_from()
        return any(not r.gone and r.time < oldest for r in self.signins + self.activity if r.app == app.name)

    def retention(self) -> str:
        """The first line of `show apps`: the time the console reads at, the days kept, and how the lists stand against them."""
        text = f"As of {self.as_of()}. Sign-ins and activity are kept for {self.keeps_days} days."
        if not self.followups_revealed:
            return text
        if not self.rolls:
            return f"{text} The lists here are as they stood at {self.now}: nothing has been taken out of them since."
        if any(self.older_kept(a) for a in self.apps):
            return f"{text} Older ones are listed only for an app with a preserved copy."
        return text

    def uses(self, app: App, key: Optional[Key] = None) -> List[Tuple[str, str, str]]:
        """Each use of the app's keys, or of one key, in time order, as (time, address, where to read it).

        The records still kept and, once Verify has begun, the attempts and the work that ran, as `last_signin` counts them.
        """
        def wanted(name: str) -> bool:
            return key is None or name.lower() == key.name.lower()

        found = [(s.time, s.address, f"sign-in {s.id}") for s in self.visible_signins(app) if wanted(s.key)]
        if self.followups_revealed:
            found += [(i["time"], i["address"], f"{i['id']} in show events") for i in self._ordered()
                      if i["app"] == app.name and wanted(i["key"]) and self._outcomes.get(i["id"]) == DONE]
        return sorted(found, key=lambda use: use[0])

    def kept_from(self) -> str:
        """The oldest time the service still keeps at Verify: `keeps_days` before `verify.time`."""
        return (datetime.strptime(self.verify_time, TIME_FORMAT) - timedelta(days=self.keeps_days)).strftime(TIME_FORMAT)

    def as_of(self) -> str:
        """The time the console reads at: `now`, and `verify.time` once Verify has begun."""
        return self.verify_time if self.followups_revealed else self.now

    def last_signin(self, app: App) -> str:
        """When the app last signed in: the latest record still kept and, once Verify has begun, the latest item that ran."""
        return max((time for time, _, _ in self.uses(app)), default="")

    # ---- the rule ---------------------------------------------------------------------

    def _ordered(self) -> List[dict]:
        return sorted(self._items, key=lambda item: item["time"])  # stable: attempts before work at the same time

    def outcome(self, item: dict, added: Optional[Set[Tuple[str, str]]] = None) -> str:
        """What one attempt or piece of work comes to, given the state now. The first rule that applies decides.

        `added` holds the keys that earlier attempts in the same reading have made, as (app, key in lower case).
        """
        app = self.app(item["app"])
        if not app.on:
            return "not run (app is off)"
        key = app.key(item["key"])
        if key is None:
            if (app.name, item["key"].lower()) not in (added or set()):
                return "denied (key)"
        elif key.removed or (key.replaced and item["holder"] == "stolen"):
            return "denied (key)"
        if app.restricted_to is not None and ipaddress.IPv4Address(item["address"]) not in app.restricted_to:
            return "denied (address)"
        if item["permission"] not in app.permissions:
            return "denied (permission)"
        return DONE

    def _read(self) -> List[Tuple[dict, str]]:
        """Every attempt and piece of work, in time order, with its outcome. Changes nothing."""
        added: Set[Tuple[str, str]] = set()
        results = []
        for item in self._ordered():
            result = self.outcome(item, added)
            if result == DONE and item["adds_key"]:
                added.add((item["app"], item["adds_key"].lower()))
            results.append((item, result))
        return results

    def _results(self) -> Dict[str, str]:
        return self._outcomes if self.followups_revealed else {item["id"]: result for item, result in self._read()}

    def outcome_of(self, item_id) -> Optional[str]:
        """The outcome of one attempt or piece of work, by id: as it would be now, or as it was once Verify has begun."""
        wanted = item_id.strip().lower() if isinstance(item_id, str) else None
        return next((result for iid, result in self._results().items() if iid.lower() == wanted), None)

    # ---- evidence for the instructor ---------------------------------------------------

    def _item(self, item_id, attempt: bool) -> Optional[dict]:
        wanted = item_id.strip().lower() if isinstance(item_id, str) else None
        return next((i for i in self._items if i["id"].lower() == wanted and i["attempt"] == attempt), None)

    def _pairs(self, value, finder: Callable[[App, object], object]) -> Optional[List[Tuple[App, list]]]:
        pairs = []
        for entry in value:
            if not (isinstance(entry, (list, tuple)) and len(entry) == 2 and isinstance(entry[1], list) and entry[1]):
                return None
            app = self.app(entry[0])
            found = [finder(app, name) for name in entry[1]] if app is not None else [None]
            if any(f is None for f in found):
                return None
            pairs.append((app, found))
        return pairs

    def _asked(self, app: App, name) -> Optional[str]:
        """A permission a check may name: one the app asked for when it was approved, or held at the start."""
        found = self.permission(name)
        return found.name if found is not None and app.may_hold(found.name) else None

    def _restrictions(self, value) -> Optional[List[Tuple[App, ipaddress.IPv4Network]]]:
        pairs = []
        for entry in value:
            if not (isinstance(entry, (list, tuple)) and len(entry) == 2):
                return None
            app, net = self.app(entry[0]), _network(entry[1])
            if app is None or net is None:
                return None
            pairs.append((app, net))
        return pairs

    def valid_check(self, name, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in KEY_CHECKS:
            return self._pairs(value, lambda app, key: app.key(key, added=False)) is not None
        if name in PERMISSION_CHECKS:
            return self._pairs(value, self._asked) is not None
        if name == "apps_restricted":
            return self._restrictions(value) is not None
        if name in MARK_CHECKS:
            return all(self.signin(v) is not None for v in value)
        if name == "app_attempts_stopped":
            return all(self._item(v, attempt=True) is not None for v in value)
        if not all(self.app(v) is not None for v in value):
            return False
        return name != "app_work_done" or all(any(not i["attempt"] and i["app"] == self.app(v).name for i in self._items) for v in value)

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name in KEY_CHECKS:
            keys = [k for _, found in self._pairs(value, lambda app, key: app.key(key, added=False)) for k in found]
            wanted = {"app_keys_removed": "removed", "app_keys_kept": "in use", "app_keys_replaced": "replaced"}[name]
            return all(k.state == wanted for k in keys)
        if name in PERMISSION_CHECKS:
            held = [p in app.permissions for app, found in self._pairs(value, self._asked) for p in found]
            return all(held) if name == "app_permissions_kept" else not any(held)
        if name == "apps_restricted":
            return all(app.restricted_to is not None and app.restricted_to.subnet_of(net) for app, net in self._restrictions(value))
        if name in MARK_CHECKS:
            outside = [self.marks.get(self.signin(v).id, ("", ""))[0] == "outside" for v in value]
            return all(outside) if name == "signins_marked_outside" else not any(outside)
        if name == "app_attempts_stopped":
            results = self._results()
            return all(results[self._item(v, attempt=True)["id"]] != DONE for v in value)
        apps = [self.app(v) for v in value]
        if name == "apps_on":
            return all(a.on for a in apps)
        if name == "apps_off":
            return not any(a.on for a in apps)
        if name == "app_records_preserved":
            return all(a.preserved for a in apps)
        results, names = self._results(), {a.name for a in apps}
        return all(results[i["id"]] == DONE for i in self._items if not i["attempt"] and i["app"] in names)

    def reveal_followups(self, holds: Optional[Callable[[str, object], bool]] = None) -> int:
        """Run what happens at Verify, once, and fix the records, the marks and the settings. Returns the events added.

        `holds` reads any check the world can read, so a follow-up may depend on another console. Without it, only
        this console's checks can be read and any other counts as not met.
        """
        if self.followups_revealed:
            return 0
        results = self._read()
        self._outcomes = {item["id"]: result for item, result in results}
        self.followups_revealed = True
        before = len(self.events)
        if self.rolls:
            # The service keeps the same number of days at Verify as at the start. A copy the student kept loses nothing.
            oldest, lost, copied = self.kept_from(), [], []
            for app in self.apps:
                if app.preserved:
                    if self.older_kept(app):
                        copied.append(app.name)
                    continue
                old = {s.id for s in self.signins if s.app == app.name and s.time < oldest}
                for signin in self.signins:
                    signin.gone = signin.gone or signin.id in old
                for line in self.activity:
                    line.gone = line.gone or (line.app == app.name and (line.signin in old or line.time < oldest))
                if self.records_gone(app):
                    lost.append(app.name)
            if lost or copied:
                text = (f"The service keeps sign-ins and activity for {self.keeps_days} days, counted back from now, so the oldest "
                        f"it lists is {oldest}.")
                if lost:
                    text += f" Older ones are no longer listed for: {', '.join(lost)}."
                if copied:
                    text += f" Older ones are still listed, because a copy was preserved, for: {', '.join(copied)}."
                self.events.append({"time": self.verify_time, "text": text})
        for item, result in results:
            text = f"{item['id']}  {item['app']} from {item['address']} with key {item['key']}: {item['what']}. Result: {result}."
            if result == DONE and item["adds_key"]:
                self.app(item["app"]).keys.append(Key(item["adds_key"], item["time"], "the app", added=True))
                text += f" It added the key {item['adds_key']}."
            self.events.append({"time": item["time"], "text": text})
        read = holds if holds is not None else (lambda name, value: self.check(name, value) is True)
        for item in self._followups:
            if all(bool(read(name, value)) == wanted for wanted, name, value in item["when"]):
                self.events.append(dict(item["event"]))
        return len(self.events) - before

    def snapshot(self) -> dict:
        order = {s.id: n for n, s in enumerate(self.signins)}
        return {
            "marks": [{"signin": sid, "mark": mark, "reason": reason[:SNAPSHOT_CHARS]}
                      for sid, (mark, reason) in sorted(self.marks.items(), key=lambda kv: order.get(kv[0], 0))],
            "settings": [{"app": a.name, "state": "on" if a.on else "off", "permissions": sorted(a.permissions),
                          "keys": [k.name if k.state == "in use" else f"{k.name} ({k.state})" for k in a.keys],
                          "restricted_to": str(a.restricted_to) if a.restricted_to is not None else ""} for a in self.apps],
            "preserved": [{"app": a.name} for a in self.apps if a.preserved],
        }


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _lookup(found, what: str, text: str, hint: str):
    if found is None:
        raise _Mistake(f"Error: no {what} named {_text(text, 40)}. {hint}")
    return found


def _app(con: AppsConsole, text: str) -> App:
    return _lookup(con.app(text), "app", text, APP_HINT)


def _signin(con: AppsConsole, text: str) -> Signin:
    found = con.signin(text)
    if found is None:
        raise _Mistake(f"Error: no sign-in with id {_text(text, 40)}. {SIGNIN_HINT}")
    return found


def _last_use(con: AppsConsole, app: App, key: Key) -> Optional[Tuple[str, str, str]]:
    used = con.uses(app, key)
    return used[-1] if used else None


def _gone_text(con: AppsConsole, app: App) -> str:
    return f"The records of {app.name} from before {con.kept_from()} are no longer listed: the service keeps {con.keeps_days} days."


def _apps_table(con: AppsConsole) -> ToolResult:
    rows = []
    for a in con.apps:
        rows.append((a.name, "on" if a.on else "off", a.approved_by, a.approved_on, con.last_signin(a) or "-",
                     str(len(a.permissions)), str(sum(1 for k in a.keys if not k.removed)), a.publisher))
    header = ("APP", "STATE", "APPROVED BY", "APPROVED ON", "LAST SIGN-IN", "PERMISSIONS", "KEYS", "PUBLISHER")
    return ToolResult(True, clip(con.retention() + "\n" + _table(header, rows)),
                      count=len(rows))


def _app_detail(con: AppsConsole, a: App) -> ToolResult:
    lines = [f"App {a.name}   {'on' if a.on else 'off'}", f"  Purpose:     {a.purpose}", f"  Publisher:   {a.publisher}",
             f"  Approved by: {a.approved_by} on {a.approved_on}", "  Permissions it holds now:"]
    later = [p for p in a.permissions if p not in a.asked_for]
    lines += ([f"    {p}   ({con.permission(p).about})" for p in a.permissions if p in a.asked_for]
              or [f"    ({'none of those it asked for' if later else 'none'})"])
    for heading, names in (("Given after it was approved, held now:", later),
                           ("Asked for when it was approved, not held now:", [p for p in a.asked_for if p not in a.permissions]),
                           ("Given after it was approved, not held now:",
                            [p for p in a.held_at_start if p not in a.asked_for and p not in a.permissions])):
        if names:
            lines.append(f"  {heading}")
            lines += [f"    {p}   ({con.permission(p).about})" for p in names]
    lines.append("  Keys:")
    lines += [f"    {k.name}   {k.state}   created {k.created} by {k.created_by}" for k in a.keys] or ["    (none)"]
    lines.append(f"  Its keys work from: {a.restricted_to if a.restricted_to is not None else 'any address'}")
    if a.publisher_range:
        lines.append(f"  The publisher says it signs in from: {a.publisher_range}")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _keys_table(con: AppsConsole, a: App) -> ToolResult:
    if not a.keys:
        return ToolResult(True, f"App {a.name} has no keys.", count=0)
    rows = []
    for k in a.keys:
        last = _last_use(con, a, k)
        rows.append((k.name, k.state, k.created, k.created_by, last[0] if last else "-", last[1] if last else "-"))
    return ToolResult(True, clip(_table(("KEY", "STATE", "CREATED", "CREATED BY", "LAST USED", "FROM"), rows)), count=len(rows))


def _key_detail(con: AppsConsole, a: App, k: Key) -> ToolResult:
    last = _last_use(con, a, k)
    lines = [f"Key {k.name} of {a.name}   {k.state}", f"  Created:    {k.created}", f"  Created by: {k.created_by}",
             f"  Last used:  {f'{last[0]} from {last[1]} ({last[2]})' if last else '(no sign-in on record)'}"]
    return ToolResult(True, "\n".join(lines), count=1)


def _on_day(rows: list, day: str) -> list:
    return [r for r in rows if not day or r.time.startswith(day)]


def _signins_table(con: AppsConsole, a: App, day: str) -> ToolResult:
    rows = _on_day(con.visible_signins(a), day)
    if not rows:
        if con.records_gone(a):
            return ToolResult(True, _gone_text(con, a), count=0)
        return ToolResult(True, f"No sign-ins are recorded for {a.name}{f' on {day}' if day else ''}.", count=0)
    table = [(s.id, s.time, s.address, s.key, s.result, con.marks.get(s.id, ("-", ""))[0]) for s in rows]
    return ToolResult(True, clip(_table(("SIGN-IN", "TIME", "ADDRESS", "KEY", "RESULT", "MARK"), table)), count=len(table))


def _activity_table(con: AppsConsole, a: App, day: str) -> ToolResult:
    rows = _on_day(con.visible_activity(a), day)
    if not rows:
        if con.records_gone(a):
            return ToolResult(True, _gone_text(con, a), count=0)
        return ToolResult(True, f"No activity is recorded for {a.name}{f' on {day}' if day else ''}.", count=0)
    table = [(r.signin, r.time, str(r.count), r.what, r.permission, r.detail or "-") for r in rows]
    return ToolResult(True, clip(_table(("SIGN-IN", "TIME", "COUNT", "WHAT", "PERMISSION USED", "DETAIL"), table)), count=len(table))


def _baseline(con: AppsConsole, a: App) -> ToolResult:
    weeks = sorted((w for w in con.baseline if w["app"] == a.name), key=lambda w: w["week"])
    if not weeks:
        return ToolResult(True, f"No earlier weeks are recorded for {a.name}.", count=0)
    rows = [(w["week"], w["hours"], ", ".join(w["addresses"]) or "-", "; ".join(f"{k} {n}" for k, n in w["activity"].items()) or "-")
            for w in weeks]
    return ToolResult(True, clip(f"Each earlier week for {a.name}: when it signed in, from where, and how much it did\n"
                                 + _table(("WEEK", "HOURS", "ADDRESSES", "ACTIVITY (COUNT)"), rows)), count=len(rows))


def _marks(con: AppsConsole) -> ToolResult:
    snap = con.snapshot()["marks"]
    if not snap:
        return ToolResult(True, "No sign-ins are marked yet.", count=0)
    rows = []
    for m in snap:
        s = con.signin(m["signin"])
        rows.append((s.id, m["mark"], s.app, s.time, s.address, m["reason"] or "-"))
    return ToolResult(True, clip(_table(("SIGN-IN", "MARK", "APP", "TIME", "ADDRESS", "REASON"), rows)), count=len(rows))


def _events(con: AppsConsole) -> ToolResult:
    if not con.followups_revealed:
        return ToolResult(True, "Nothing has followed yet.")
    if not con.events:
        return ToolResult(True, "Nothing has followed from your changes.")
    events = sorted(con.events, key=lambda e: e["time"])
    return ToolResult(True, clip("\n".join(f"{e['time']}  {e['text']}" for e in events)), count=len(events))


def _search(con: AppsConsole, words: List[str]) -> ToolResult:
    def has(*parts: str) -> bool:
        blob = " ".join(parts).lower()
        return all(w in blob for w in words)

    lines = [f"app {a.name}   {a.publisher}   {a.purpose}" for a in con.apps if has(a.name, a.publisher, a.purpose, a.approved_by, a.approved_on)]
    lines += [f"permission {p.name}   {p.about}" for p in con.permissions if has(p.name, p.about)]
    lines += [f"key {k.name} of {a.name}   created {k.created} by {k.created_by}" for a in con.apps for k in a.keys
              if has(a.name, k.name, k.created, k.created_by)]
    lines += [f"sign-in {s.id}   {s.time}   {s.app}   {s.address}   key {s.key}   {s.result}" for s in con.visible_signins()
              if has(s.id, s.time, s.app, s.address, s.key, s.result)]
    lines += [f"activity after {r.signin}   {r.time}   {r.app}   {r.what}   {r.count}   {r.permission}   {r.detail or '-'}"
              for r in con.visible_activity() if has(r.signin, r.time, r.app, r.what, str(r.count), r.permission, r.detail)]
    if not lines:
        return ToolResult(True, "Nothing holds every one of those words.", count=0)
    return ToolResult(True, clip("\n".join(lines)), count=len(lines))


def _show(con: AppsConsole, words: List[str], rest: str) -> ToolResult:
    sub, parts = (words[1:2] or [""])[0], rest.split()
    if words[1:] == ["apps"]:
        return _apps_table(con)
    if words[1:] == ["marks"]:
        return _marks(con)
    if words[1:] == ["events"]:
        return _events(con)
    if sub in ("app", "keys", "baseline"):
        if len(words) != 3:
            raise _Mistake(f"Error: Usage: show {sub} <{'name' if sub == 'app' else 'app'}>")
        app = _app(con, parts[2])
        return {"app": _app_detail, "keys": _keys_table, "baseline": _baseline}[sub](con, app)
    if sub == "key":
        if len(words) != 4:
            raise _Mistake("Error: Usage: show key <app> <key>")
        app = _app(con, parts[2])
        return _key_detail(con, app, _lookup(app.key(parts[3]), "key", parts[3], KEY_HINT))
    if sub in ("signins", "activity"):
        if len(words) not in (3, 4) or (len(words) == 4 and not _is_day(parts[3])):
            raise _Mistake(f"Error: Usage: show {sub} <app> [<day>]   A day looks like 2026-12-08.")
        app = _app(con, parts[2])
        return (_signins_table if sub == "signins" else _activity_table)(con, app, parts[3] if len(words) == 4 else "")
    return ToolResult(False, UNKNOWN_COMMAND)


def _mark(con: AppsConsole, words: List[str], rest: str) -> ToolResult:
    if words[0] == "unmark":
        if len(words) != 2:
            raise _Mistake("Error: Usage: unmark <signin>")
        signin = _signin(con, rest.split()[1])
        if con.marks.pop(signin.id, None) is None:
            raise _Mistake(f"Error: sign-in {signin.id} is not marked")
        return ToolResult(True, f"Sign-in {signin.id}: mark removed.", count=1, delta={"signin": signin.id, "mark": ""})
    if len(words) < 3 or words[2] not in ("outside", "inside"):
        raise _Mistake("Error: Usage: mark <signin> outside <reason>   or   mark <signin> inside")
    signin = _signin(con, rest.split()[1])
    reason = _text(rest.split(None, 3)[3], MAX_TEXT).strip() if len(words) > 3 else ""
    if words[2] == "outside" and not reason:
        raise _Mistake("Error: mark outside needs a reason. Usage: mark <signin> outside <reason>")
    con.marks[signin.id] = (words[2], reason)
    return ToolResult(True, f"Sign-in {signin.id}: marked {words[2]}.", count=1, delta={"signin": signin.id, "mark": words[2], "reason": reason})


CHANGE_USAGE = {
    "remove": "remove key <app> <key>   or   remove permission <app> <permission>",
    "replace": "replace key <app> <key>",
    "grant": "grant permission <app> <permission>",
    "restrict": "restrict app <app> to <address range>",
    "unrestrict": "unrestrict app <app>",
    "turn": "turn off app <app>   or   turn on app <app>",
    "preserve": "preserve records <app>",
}


def _change_key(con: AppsConsole, verb: str, parts: List[str]) -> ToolResult:
    app = _app(con, parts[2])
    key = _lookup(app.key(parts[3]), "key", parts[3], KEY_HINT)
    if key.removed and verb == "remove":
        raise _Mistake(f"Error: key {key.name} of {app.name} has already been removed")
    if key.removed:  # the publisher is issued a new key under the same name: the key is there again, and replaced
        key.removed, key.replaced = False, True
        return ToolResult(True, (f"App {app.name}: key {key.name} had been removed. The publisher has been given a new key under the "
                                 "same name, so the key works again for the publisher; the old copy still does not work."),
                          count=1, delta={"app": app.name, "key": key.name, "replaced": True, "removed": False})
    if verb == "remove":
        key.removed = True
        return ToolResult(True, f"App {app.name}: key {key.name} removed. It no longer works.", count=1,
                          delta={"app": app.name, "key": key.name, "removed": True})
    if key.replaced:
        raise _Mistake(f"Error: key {key.name} of {app.name} has already been replaced")
    key.replaced = True
    return ToolResult(True, f"App {app.name}: key {key.name} replaced. The publisher has the new one, and the old copy no longer works.",
                      count=1, delta={"app": app.name, "key": key.name, "replaced": True})


def _change_permission(con: AppsConsole, verb: str, parts: List[str]) -> ToolResult:
    app = _app(con, parts[2])
    asked = " ".join(parts[3:])
    found = _lookup(con.permission(asked), "permission", asked, "Use a name from 'show app <name>'.").name
    if verb == "remove":
        if found not in app.permissions:
            raise _Mistake(f"Error: app {app.name} does not hold '{found}' now")
        app.permissions.remove(found)
    else:
        if found in app.permissions:
            raise _Mistake(f"Error: app {app.name} already holds '{found}'")
        if not app.may_hold(found):
            raise _Mistake(f"Error: app {app.name} did not ask for '{found}' when it was approved and did not hold it at the start, "
                           "so it cannot be granted here")
        app.permissions.append(found)
    return ToolResult(True, f"App {app.name}: '{found}' {'removed' if verb == 'remove' else 'granted'}.", count=1,
                      delta={"app": app.name, "permissions": sorted(app.permissions)})


def _change(con: AppsConsole, words: List[str], rest: str) -> ToolResult:
    verb, parts = words[0], rest.split()
    usage = _Mistake(f"Error: Usage: {CHANGE_USAGE[verb]}")
    if verb in ("remove", "replace") and words[1:2] == ["key"]:
        if len(words) != 4:
            raise usage
        return _change_key(con, verb, parts)
    if verb in ("remove", "grant") and words[1:2] == ["permission"]:
        if len(words) < 4:
            raise usage
        return _change_permission(con, verb, parts)
    if verb == "restrict":
        if len(words) != 5 or words[1] != "app" or words[3] != "to":
            raise usage
        app, net = _app(con, parts[2]), _network(parts[4])
        if net is None:
            raise _Mistake(BAD_RANGE)
        if app.restricted_to == net:
            raise _Mistake(f"Error: app {app.name} is already restricted to {net}")
        app.restricted_to = net
        return ToolResult(True, f"App {app.name}: its keys now work only from {net}.", count=1,
                          delta={"app": app.name, "restricted_to": str(net)})
    if verb == "unrestrict":
        if len(words) != 3 or words[1] != "app":
            raise usage
        app = _app(con, parts[2])
        if app.restricted_to is None:
            raise _Mistake(f"Error: app {app.name} is not restricted")
        app.restricted_to = None
        return ToolResult(True, f"App {app.name}: its keys now work from any address.", count=1, delta={"app": app.name, "restricted_to": ""})
    if verb == "turn":
        if len(words) != 4 or words[1] not in STATES or words[2] != "app":
            raise usage
        app, wanted = _app(con, parts[3]), words[1] == "on"
        if app.on == wanted:
            raise _Mistake(f"Error: app {app.name} is already {words[1]}")
        app.on = wanted
        tail = "turned on." if wanted else "turned off. It can do nothing until it is turned on again."
        return ToolResult(True, f"App {app.name}: {tail}", count=1, delta={"app": app.name, "state": words[1]})
    if verb == "preserve":
        if len(words) != 3 or words[1] != "records":
            raise usage
        app = _app(con, parts[2])
        if app.preserved:
            raise _Mistake(f"Error: the records of {app.name} are already preserved")
        app.preserved = True
        return ToolResult(True, f"App {app.name}: a copy of its sign-ins and activity is saved.", count=1,
                          delta={"app": app.name, "preserved": True})
    raise usage


def run_apps(text: str, console: AppsConsole, changes_allowed: bool = True) -> ToolResult:
    """Run one connected apps console command. Never raises on student input."""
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
        if words[0] in ("mark", "unmark"):
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _mark(console, words, rest)
        if words[0] in CHANGE_USAGE:
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            if console.followups_revealed:
                return ToolResult(False, ACTED_ON)
            return _change(console, words, rest)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 400))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
