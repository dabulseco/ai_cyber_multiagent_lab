"""A simulated mobile device management (MDM) console.

The world file lists the organisation's people, the phones, tablets and laptops enrolled
with it, the compliance policies, the configuration profiles and the exemptions. A student
reads those and sends actions to devices: lock, lost mode, a passcode reset, a wipe, a
retire, a profile. A device that has checked in within the last quarter of an hour takes
an action at once. Any other device has the action queued, and it runs when the Verify
step begins if the device is due to check in before then. The console says what it sent
and what happened, and never says whether that was the right thing to do. Everything
here is deterministic, and student input never raises.

Compliance is worked out from the device and the policies each time it is shown. It is
never stored.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import copy
import re

from core.lab.network import NAME_RE, ToolResult, _text, clip

MAX_USERS = 300
MAX_DEVICES = 400
MAX_APPS = 30
MAX_POLICIES = 20
MAX_PROFILES = 40
MAX_EXEMPTIONS = 60
MAX_LOG = 500
MAX_FOLLOWUPS = 20
MAX_CHANGES = 200  # the newest are kept
MAX_QUEUE = 10
MAX_LOG_AFTER = 2000
MAX_COMMAND_CHARS = 300
MAX_EXEMPT_DAYS = 90
LIVE_MINUTES = 15
STALE_DAYS = 7
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
ID_RE = re.compile(r"[A-Za-z]{1,6}-?\d{1,8}")
UPN_RE = re.compile(r"[A-Za-z0-9._-]{1,40}@[A-Za-z0-9.-]{1,60}")
VERSION_RE = re.compile(r"\d{1,6}(\.\d{1,6}){0,3}")
SERIAL_RE = re.compile(r"[A-Za-z0-9]{4,20}")
PLATFORMS = ("ios", "android", "windows", "macos")
OWNERSHIPS = ("corporate", "personal")
STATES = ("managed", "locked", "lost", "wiped", "retired")
GONE = ("wiped", "retired")  # no longer managed
ACCESS = ("mail", "files", "apps")
DEVICE_CHECKS = ("mdm_company_data_removed", "mdm_personal_data_kept", "mdm_wiped", "mdm_locked", "mdm_compliant", "mdm_not_exempt",
                 "mdm_records_kept", "mdm_unchanged")
PROFILE_CHECKS = ("mdm_profiles", "mdm_not_profiles")
CHECKS = DEVICE_CHECKS + PROFILE_CHECKS

HELP_TEXT = (
    "Device management commands:\n"
    "  show devices [noncompliant|personal|corporate|stale|pending]\n"
    "  show device <device>     show apps <device>      one device, and the apps on it\n"
    "  show compliance <device>                         each policy rule the device meets or fails\n"
    "  show user <address>                              one person and their devices\n"
    "  show policies            show policy <name>      the compliance policies\n"
    "  show profiles            show profile <name>     the configuration profiles\n"
    "  show exemptions                                  devices let off a policy, and until when\n"
    "  show log [<device>]                              what the devices and the console have done\n"
    "  locate <device>                                  where a lost device last reported it was\n"
    "  sync <device>                                    ask a device to check in now\n"
    "Changes:\n"
    "  lock <device>            lost mode <device> on|off        reset passcode <device>\n"
    "  wipe <device>                                    erase everything on the device\n"
    "  retire <device>                                  remove the organisation's mail, files, apps and profiles; leave the rest\n"
    "  cancel <device>                                  cancel the actions still waiting for the device\n"
    "  assign profile <profile> <device>                remove profile <profile> <device>\n"
    "  exempt <device> <policy> <days>                  remove exemption <device> <policy>\n"
    "  delete device <device>                           remove the record from this console\n"
    "  help\n"
    "A device can be named by its id (D-0142), its name or its serial number.\n"
    "An action reaches a device when it checks in. The console shows what was sent. What to send is your decision."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: actions on devices, profiles and exemptions are locked until the Fix phase. You can read everything, and sync a device, now."
ACTED_ON = "Error: nothing can be sent or changed any more. The Verify step looks at the devices as you left them."
DENIED = "Access is denied."
CHANGE_VERBS = ("lock", "lost", "reset", "wipe", "retire", "cancel", "assign", "remove", "exempt", "delete")
DEVICE_ACTIONS = {"lock": "lock", "wipe": "wipe", "retire": "retire"}


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Device:
    id: str
    name: str
    user: str
    ownership: str
    platform: str
    model: str
    os_version: str
    serial: str
    enrolled: str
    last_checkin: str
    next_checkin: str
    encrypted: bool
    passcode: bool
    jailbroken: bool
    supervised: bool
    state: str
    apps: List[dict]
    profiles: List[str]
    location: Optional[dict] = None
    protected: bool = False
    description: str = ""
    queue: List[str] = field(default_factory=list)  # actions waiting for the device to check in

    def condition(self) -> tuple:
        return (self.state, tuple(sorted(self.profiles)), self.passcode, self.encrypted, tuple(self.queue))


# ---- small readers ---------------------------------------------------------------------------

def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"mdm: {label} must look like 2026-12-08 22:00:00") from None
    return value


def _date(value, label: str) -> str:
    try:
        if datetime.strptime(value, "%Y-%m-%d").strftime("%Y-%m-%d") != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"mdm: {label} must be a date such as 2026-12-08") from None
    return value


def _flag(raw: dict, key: str, label: str, default: bool = False) -> bool:
    value = raw.get(key, default)
    if type(value) is not bool:
        raise ValueError(f"mdm: {label}: '{key}' must be true or false")
    return value


def _version(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(str(row[i])) for row in [header] + rows) for i in range(len(header))]
    return "\n".join("  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in [header] + rows)


def _yes(value: bool) -> str:
    return "yes" if value else "no"


class DeviceManager:
    def __init__(self):
        self.now = ""
        self.after = ""
        self.clock = ""  # the time compliance is read at: now, and the Verify step's time once it begins
        self.organisation = ""
        self.users: List[dict] = []
        self.devices: List[Device] = []
        self.deleted: List[Device] = []  # records removed from the console; the devices are as they were
        self.policies: List[dict] = []
        self.profiles: List[dict] = []
        self.access: List[str] = []
        self.exemptions: List[dict] = []
        self.log: List[dict] = []
        self.changes: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []
        self._spec: dict = {}
        self._baseline: Optional[Dict[str, tuple]] = None
        self._edits = 0
        self._ahead: Optional[Tuple[int, "DeviceManager"]] = None

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "DeviceManager":
        if not isinstance(spec, dict):
            raise ValueError("the mdm section must be a set of named parts")
        self = cls()
        self.now, self.after = _time(spec.get("now"), "now"), _time(spec.get("after"), "after")
        if self.after <= self.now:
            raise ValueError("mdm: 'after' must be later than 'now'")
        self.clock = self.now
        self.organisation = _text(spec.get("organisation"), 80)
        for name, most in (("users", MAX_USERS), ("devices", MAX_DEVICES), ("policies", MAX_POLICIES)):
            if not isinstance(spec.get(name), list) or not 1 <= len(spec[name]) <= most:
                raise ValueError(f"the mdm section needs one to {most} {name}")
        profiles = spec.get("profiles", [])
        if not isinstance(profiles, list) or len(profiles) > MAX_PROFILES:
            raise ValueError(f"mdm: 'profiles' must be a list of at most {MAX_PROFILES}")
        for raw in spec["users"]:
            self.users.append(self._user(raw))
        for raw in spec["policies"]:
            self.policies.append(self._policy(raw))
        for raw in profiles:
            self.profiles.append(self._profile(raw))
        for raw in spec["devices"]:
            self.devices.append(self._device(raw))
        access = spec.get("access", [])
        if (not isinstance(access, list) or not all(isinstance(a, str) and a in ACCESS for a in access)
                or len(set(access)) != len(access)):
            raise ValueError(f"mdm: 'access' must list what a device that is not compliant loses, from: {', '.join(ACCESS)}")
        self.access = [a for a in ACCESS if a in access]
        exemptions, log = spec.get("exemptions", []), spec.get("log", [])
        if not isinstance(exemptions, list) or len(exemptions) > MAX_EXEMPTIONS or not isinstance(log, list) or len(log) > MAX_LOG:
            raise ValueError(f"mdm: exemptions and log must be lists, of at most {MAX_EXEMPTIONS} and {MAX_LOG} entries")
        for raw in exemptions:
            dev = self.device(raw.get("device")) if isinstance(raw, dict) else None
            policy = self.policy(raw.get("policy")) if isinstance(raw, dict) else None
            if dev is None or policy is None or self.exemption(dev, policy) is not None:
                raise ValueError("mdm: every exemption needs a device and a policy in this section, and to be listed once")
            self.exemptions.append({"device": dev.id, "policy": policy["name"], "until": _date(raw.get("until"), "an exemption's 'until'")})
        self.log = [self._event(raw) for raw in log]
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"mdm: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        self._spec = copy.deepcopy({key: value for key, value in spec.items() if key != "followups"})
        return self

    def _user(self, raw) -> dict:
        upn = raw.get("upn") if isinstance(raw, dict) else None
        if not isinstance(upn, str) or not UPN_RE.fullmatch(upn) or self.user(upn) is not None or raw.get("status") not in ("active", "left"):
            raise ValueError("mdm: every user needs an address such as a.bell@example.org, used once, and a status (active or left)")
        left = _date(raw.get("left_on"), f"user '{upn}': left_on") if raw.get("left_on") else ""
        return {"upn": upn.lower(), "name": _text(raw.get("name"), 60) or upn, "department": _text(raw.get("department"), 60),
                "status": raw["status"], "left_on": left}

    def _policy(self, raw) -> dict:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("mdm: every policy needs a name without spaces")
        label = f"policy '{raw['name']}'"
        min_os, days = raw.get("min_os", ""), raw.get("max_checkin_days", 0)
        if (self.policy(raw["name"]) is not None or raw.get("platform") not in PLATFORMS or raw.get("ownership") not in OWNERSHIPS + ("any",)
                or not isinstance(min_os, str) or (min_os and not VERSION_RE.fullmatch(min_os)) or type(days) is not int or not 0 <= days <= 365):
            raise ValueError(f"mdm: {label} needs a name used once, a platform, an ownership (corporate, personal or any), "
                             "a lowest version such as 17.0 or none, and days from 0 to 365")
        return {"name": raw["name"], "platform": raw["platform"], "ownership": raw["ownership"], "min_os": min_os,
                "require_passcode": _flag(raw, "require_passcode", label), "require_encryption": _flag(raw, "require_encryption", label),
                "block_jailbroken": _flag(raw, "block_jailbroken", label), "max_checkin_days": days, "protected": _flag(raw, "protected", label)}

    def _profile(self, raw) -> dict:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("mdm: every profile needs a name without spaces")
        sets = raw.get("sets", {})
        if (self.profile(raw["name"]) is not None or raw.get("platform") not in PLATFORMS or not isinstance(sets, dict)
                or set(sets) - {"passcode", "encryption"} or not all(type(v) is bool for v in sets.values())):
            raise ValueError(f"mdm: profile '{raw['name']}' needs a name used once, a platform, and 'sets' with passcode or encryption as true or false")
        return {"name": raw["name"], "platform": raw["platform"], "description": _text(raw.get("description"), 160), "sets": dict(sets)}

    def _device(self, raw) -> Device:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ID_RE.fullmatch(raw["id"]):
            raise ValueError("mdm: every device needs an id such as D-0142")
        did, label = raw["id"].upper(), f"device '{raw['id'].upper()}'"
        name, serial, apps, profiles = raw.get("name"), raw.get("serial"), raw.get("apps", []), raw.get("profiles", [])
        if (self.device(did) is not None or not isinstance(name, str) or not NAME_RE.fullmatch(name)
                or not isinstance(serial, str) or not SERIAL_RE.fullmatch(serial)
                or any(d.serial.lower() == serial.lower() for d in self.devices)):
            raise ValueError(f"mdm: {label} needs an id used once, a name without spaces, and a serial number of letters and digits used once")
        if (self.user(raw.get("user")) is None or raw.get("ownership") not in OWNERSHIPS or raw.get("platform") not in PLATFORMS
                or not isinstance(raw.get("os_version"), str) or not VERSION_RE.fullmatch(raw["os_version"]) or raw.get("state", "managed") not in STATES):
            raise ValueError(f"mdm: {label} needs a user in this section, an ownership, a platform, a version such as 17.4, and a state")
        if (not isinstance(apps, list) or len(apps) > MAX_APPS
                or not all(isinstance(a, dict) and isinstance(a.get("name"), str) and _text(a["name"], 60) and type(a.get("managed", False)) is bool
                           for a in apps)):
            raise ValueError(f"mdm: {label}: 'apps' must list at most {MAX_APPS} apps, each with a name")
        if (not isinstance(profiles, list) or len({str(p).lower() for p in profiles}) != len(profiles)
                or any(self.profile(p) is None or self.profile(p)["platform"] != raw["platform"] for p in profiles)):
            raise ValueError(f"mdm: {label}: 'profiles' must list profiles in this section that are for its platform, each once")
        last = _time(raw.get("last_checkin"), f"{label}: last_checkin")
        nxt = _time(raw["next_checkin"], f"{label}: next_checkin") if raw.get("next_checkin") else ""
        if last > self.now or (nxt and nxt < self.now):
            raise ValueError(f"mdm: {label}: the last check-in cannot be after 'now', and the next cannot be before it")
        location = raw.get("location")
        if location is not None:
            if not isinstance(location, dict) or not _text(location.get("place"), 80):
                raise ValueError(f"mdm: {label}: 'location' needs a time and a place")
            location = {"time": _time(location.get("time"), f"{label}: location time"), "place": _text(location["place"], 80)}
        return Device(
            id=did, name=name, user=self.user(raw["user"])["upn"], ownership=raw["ownership"], platform=raw["platform"],
            model=_text(raw.get("model"), 40), os_version=raw["os_version"], serial=serial,
            enrolled=_time(raw.get("enrolled"), f"{label}: enrolled"), last_checkin=last, next_checkin=nxt,
            encrypted=_flag(raw, "encrypted", label), passcode=_flag(raw, "passcode", label), jailbroken=_flag(raw, "jailbroken", label),
            supervised=_flag(raw, "supervised", label), state=raw.get("state", "managed"),
            apps=[{"name": _text(a["name"], 60), "version": _text(a.get("version"), 20), "managed": a.get("managed", False)} for a in apps],
            profiles=[self.profile(p)["name"] for p in profiles], location=location, protected=_flag(raw, "protected", label),
            description=_text(raw.get("description"), 200))

    def _event(self, raw) -> dict:
        dev = self.device(raw.get("device")) if isinstance(raw, dict) else None
        if dev is None or not _text(raw.get("text"), 200):
            raise ValueError("mdm: every log line needs a time, a device in this section, and some text")
        return {"time": _time(raw.get("time"), "a log line's time"), "device": dev.id, "text": _text(raw["text"], 200)}

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("mdm: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("mdm: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not self.valid_check(name, value):
                raise ValueError(f"mdm: a follow-up uses the check '{str(name)[:40]}' in a way this section cannot read")
            parsed.append((kind == "met", name, value))
        return {"when": parsed, "event": self._event(raw.get("event"))}

    # ---- lookups ----------------------------------------------------------------------

    def user(self, upn) -> Optional[dict]:
        return next((u for u in self.users if isinstance(upn, str) and u["upn"] == upn.lower()), None)

    def policy(self, name) -> Optional[dict]:
        return next((p for p in self.policies if isinstance(name, str) and p["name"].lower() == name.lower()), None)

    def profile(self, name) -> Optional[dict]:
        return next((p for p in self.profiles if isinstance(name, str) and p["name"].lower() == name.lower()), None)

    def matches(self, text, deleted: bool = False) -> List[Device]:
        """The devices a student could mean: by id, or by serial number, or every device with that name."""
        if not isinstance(text, str):
            return []
        among, key = self.devices + (self.deleted if deleted else []), text.lower()
        for pick in (lambda d: d.id.lower(), lambda d: d.serial.lower(), lambda d: d.name.lower()):
            found = [d for d in among if pick(d) == key]
            if found:
                return found
        return []

    def device(self, text, deleted: bool = False) -> Optional[Device]:
        found = self.matches(text, deleted)
        return found[0] if len(found) == 1 else None

    def exemption(self, dev: Device, policy: dict) -> Optional[dict]:
        return next((e for e in self.exemptions if e["device"] == dev.id and e["policy"] == policy["name"]), None)

    def exempt_now(self, dev: Device, policy: dict) -> bool:
        found = self.exemption(dev, policy)
        return found is not None and found["until"] >= self.clock[:10]

    def is_live(self, dev: Device) -> bool:
        """Whether the device has checked in recently enough to take an action at once."""
        gap = datetime.strptime(self.now, TIME_FORMAT) - datetime.strptime(dev.last_checkin, TIME_FORMAT)
        return dev.state not in GONE and gap <= timedelta(minutes=LIVE_MINUTES)

    # ---- compliance ----------------------------------------------------------------------

    def policies_for(self, dev: Device) -> List[dict]:
        return [p for p in self.policies if p["platform"] == dev.platform and p["ownership"] in (dev.ownership, "any")]

    def failures(self, dev: Device, policy: dict) -> List[str]:
        """Each rule of the policy the device fails, with what was found and what is required."""
        found = []
        if policy["min_os"] and _version(dev.os_version) < _version(policy["min_os"]):
            found.append(f"system version {dev.os_version}; {policy['min_os']} or later is required")
        if policy["require_passcode"] and not dev.passcode:
            found.append("no passcode is set; a passcode is required")
        if policy["require_encryption"] and not dev.encrypted:
            found.append("storage is not encrypted; encryption is required")
        if policy["block_jailbroken"] and dev.jailbroken:
            found.append("the device is jailbroken or rooted; that is not allowed")
        days = (datetime.strptime(self.clock, TIME_FORMAT) - datetime.strptime(dev.last_checkin, TIME_FORMAT)).days
        if policy["max_checkin_days"] and days > policy["max_checkin_days"]:
            found.append(f"last check-in {days} days ago; a check-in every {policy['max_checkin_days']} days is required")
        return found

    def standing(self, dev: Device) -> str:
        """compliant, exempt, not compliant, or not managed."""
        if dev.state in GONE:
            return "not managed"
        failing = [p for p in self.policies_for(dev) if self.failures(dev, p)]
        if not failing:
            return "compliant"
        return "exempt" if all(self.exempt_now(dev, p) for p in failing) else "not compliant"

    # ---- actions on a device ---------------------------------------------------------------

    def write(self, when: str, dev: Device, text: str) -> None:
        self.log.append({"time": when, "device": dev.id, "text": text})
        del self.log[:-MAX_LOG_AFTER]

    def perform(self, dev: Device, action: str, when: str) -> str:
        """Carry out one action on a device that is answering. Gives back what happened."""
        if dev.state in GONE:
            text = f"'{action}' dropped: the device is no longer managed."
            self.write(when, dev, text)
            return text
        if action == "lock":
            dev.state, text = ("locked" if dev.state == "managed" else dev.state), "Locked."
        elif action == "lost mode on":
            dev.state, text = "lost", "Lost mode on. The device is locked and reports where it is."
        elif action == "lost mode off":
            dev.state, text = "managed", "Lost mode off."
        elif action == "reset passcode":
            dev.passcode = any(self.profile(p)["sets"].get("passcode") for p in dev.profiles)
            dev.state = "managed" if dev.state == "locked" else dev.state
            text = "Passcode cleared." + (" A profile requires one, so the user was asked to set a new one." if dev.passcode else "")
        elif action == "wipe":
            dev.state, dev.apps, dev.profiles = "wiped", [], []
            text = "Wiped. Everything on the device was erased and it is no longer managed."
        elif action == "retire":
            dev.state, dev.apps, dev.profiles = "retired", [a for a in dev.apps if not a["managed"]], []
            text = "Retired. The organisation's mail, files, managed apps and profiles were removed. It is no longer managed."
        elif action.startswith("assign profile "):
            name = action[len("assign profile "):]
            if name not in dev.profiles:
                dev.profiles.append(name)
            for key, value in self.profile(name)["sets"].items():
                setattr(dev, {"passcode": "passcode", "encryption": "encrypted"}[key], value)
            text = f"Profile {name} applied."
        else:
            name = action[len("remove profile "):]
            if name in dev.profiles:
                dev.profiles.remove(name)
            text = f"Profile {name} removed."
        self.write(when, dev, text)
        return text

    def _settle(self) -> int:
        """Every device due to check in before the Verify step does so, and takes what was waiting for it."""
        before = len(self.log)
        for dev in self.devices + self.deleted:
            if dev.next_checkin and dev.next_checkin <= self.after and dev.state not in GONE:
                dev.last_checkin = dev.next_checkin
                waiting, dev.queue = dev.queue, []
                for action in waiting:
                    self.perform(dev, action, dev.last_checkin)
        self.clock = self.after
        return len(self.log) - before

    def _after(self) -> "DeviceManager":
        if self.followups_revealed:
            return self
        if self._ahead is None or self._ahead[0] != self._edits:
            self._ahead = None
            ahead = copy.deepcopy(self)
            ahead._settle()
            self._ahead = (self._edits, ahead)
        return self._ahead[1]

    def _untouched(self) -> Dict[str, tuple]:
        if self._baseline is None:
            alone = DeviceManager.from_spec(self._spec)
            alone._settle()
            self._baseline = {d.id: d.condition() + (tuple(sorted(e["policy"] for e in alone.exemptions if e["device"] == d.id)),)
                              for d in alone.devices}
        return self._baseline

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in DEVICE_CHECKS:
            return all(self.device(entry, deleted=True) is not None for entry in value)
        return all(isinstance(entry, (list, tuple)) and len(entry) == 2 and self.device(entry[0], deleted=True) is not None
                   and isinstance(entry[1], list) and entry[1] and all(self.profile(p) is not None for p in entry[1]) for entry in value)

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met once the devices due back have checked in. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        then = self._after()
        if name in PROFILE_CHECKS:
            def holds(entry) -> bool:
                dev, names = then.device(entry[0], deleted=True), [then.profile(p)["name"] for p in entry[1]]
                return all((n in dev.profiles) == (name == "mdm_profiles") for n in names)
            return all(holds(entry) for entry in value)
        devices = [then.device(entry, deleted=True) for entry in value]
        if name == "mdm_company_data_removed":
            return all(d.state in GONE for d in devices)
        if name == "mdm_personal_data_kept":
            return all(d.state != "wiped" for d in devices)
        if name == "mdm_wiped":
            return all(d.state == "wiped" for d in devices)
        if name == "mdm_locked":
            return all(d.state in ("locked", "lost") for d in devices)
        if name == "mdm_compliant":
            return all(d not in then.deleted and then.standing(d) == "compliant" for d in devices)
        if name == "mdm_not_exempt":
            return all(not any(then.exempt_now(d, p) for p in then.policies) for d in devices)
        if name == "mdm_records_kept":
            return all(d not in then.deleted for d in devices)
        return all(d not in then.deleted and d.condition() + (tuple(sorted(e["policy"] for e in then.exemptions if e["device"] == d.id)),)
                   == self._untouched()[d.id] for d in devices)

    def reveal_followups(self) -> int:
        """Let the devices due back check in, then add the lines that follow. Happens once, and ends changes."""
        if self.followups_revealed:
            return 0
        self._ahead = None
        written = self._settle()
        self.followups_revealed = True
        due = [item for item in self._followups
               if all((self.check(name, value) is True) == wanted for wanted, name, value in item["when"])]
        for item in due:
            self.log.append(dict(item["event"]))
        return written + len(due)

    def record(self, obj: str, change: str) -> None:
        self._edits += 1
        self.changes.append({"object": obj, "change": change})
        del self.changes[:-MAX_CHANGES]

    def snapshot(self) -> List[dict]:
        return [dict(row) for row in self.changes]


# ---- reading ---------------------------------------------------------------------------------

def _need_device(dm: DeviceManager, text: str) -> Device:
    found = dm.matches(text)
    if not found:
        raise _Mistake(f"Error: no device with the id, name or serial number {_text(text, 40)}. See 'show devices'.")
    if len(found) > 1:
        listed = ", ".join(f"{d.id} ({d.user}, {d.platform})" for d in found)
        raise _Mistake(f"Error: {len(found)} devices are named {_text(text, 40)}: {listed}. Use the id.")
    return found[0]


def _need_managed(dm: DeviceManager, text: str) -> Device:
    dev = _need_device(dm, text)
    if dev.protected:
        raise _Mistake(DENIED)
    if dev.state in GONE:
        raise _Mistake(f"Error: {dev.id} has been {dev.state} and is no longer managed. Nothing can be sent to it.")
    return dev


def _need_policy(dm: DeviceManager, text: str) -> dict:
    found = dm.policy(text)
    if found is None:
        raise _Mistake(f"Error: no policy named {_text(text, 40)}. See 'show policies'.")
    return found


def _need_profile(dm: DeviceManager, text: str) -> dict:
    found = dm.profile(text)
    if found is None:
        raise _Mistake(f"Error: no profile named {_text(text, 40)}. See 'show profiles'.")
    return found


def _stale(dm: DeviceManager, dev: Device) -> bool:
    return (datetime.strptime(dm.clock, TIME_FORMAT) - datetime.strptime(dev.last_checkin, TIME_FORMAT)).days >= STALE_DAYS


def _show_device(dm: DeviceManager, dev: Device) -> ToolResult:
    person, standing = dm.user(dev.user), dm.standing(dev)
    who = f"{person['name']} <{dev.user}>, {person['department'] or '-'}" + (
        f"   [left the organisation{' on ' + person['left_on'] if person['left_on'] else ''}]" if person["status"] == "left" else "")
    lines = [f"Device {dev.id}   {dev.name}   [{dev.state}]", f"  Description: {dev.description or '(none)'}", f"  User:        {who}",
             f"  Owned by:    {'the organisation (corporate)' if dev.ownership == 'corporate' else 'the user (personal)'}",
             f"  Model:       {dev.model or '-'}   {dev.platform} {dev.os_version}   serial {dev.serial}",
             f"  Supervised:  {_yes(dev.supervised)}", f"  Enrolled:    {dev.enrolled}", f"  Last check-in: {dev.last_checkin}",
             f"  Passcode:    {'set' if dev.passcode else 'not set'}   Encrypted: {_yes(dev.encrypted)}   Jailbroken or rooted: {_yes(dev.jailbroken)}",
             f"  Profiles:    {', '.join(dev.profiles) or '(none)'}",
             f"  Apps:        {len(dev.apps)} ({sum(1 for a in dev.apps if a['managed'])} managed by the organisation)",
             f"  Compliance:  {standing}"]
    if standing == "exempt":
        held = [f"{e['policy']} until {e['until']}" for e in dm.exemptions if e["device"] == dev.id]
        lines.append(f"  Exempt from: {', '.join(held)}")
    if standing == "not compliant":
        lines.append(f"  Access:      blocked from {', '.join(dm.access)}" if dm.access else "  Access:      no access is taken away")
    if dev.queue:
        lines.append(f"  Waiting for the device to check in: {'; '.join(dev.queue)}")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _show_compliance(dm: DeviceManager, dev: Device) -> ToolResult:
    lines = [f"Compliance of {dev.id} ({dev.name}, {dev.ownership}, {dev.platform} {dev.os_version}): {dm.standing(dev)}"]
    if dev.state in GONE:
        return ToolResult(True, lines[0], count=1)
    for policy in dm.policies_for(dev):
        failing = dm.failures(dev, policy)
        note = "   [exempt until " + dm.exemption(dev, policy)["until"] + "]" if dm.exempt_now(dev, policy) else ""
        lines.append(f"  Policy {policy['name']}: {'fails' if failing else 'meets every rule'}{note}")
        lines += [f"    - {text}" for text in failing]
    if len(lines) == 1:
        lines.append("  No policy applies to this device.")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _show(dm: DeviceManager, words: List[str], raw: List[str]) -> ToolResult:
    what = words[1] if len(words) > 1 else ""
    if what == "devices" and len(words) in (2, 3):
        which = words[2] if len(words) == 3 else "all"
        keep = {"all": lambda d: True, "noncompliant": lambda d: dm.standing(d) == "not compliant", "personal": lambda d: d.ownership == "personal",
                "corporate": lambda d: d.ownership == "corporate", "stale": lambda d: d.state not in GONE and _stale(dm, d),
                "pending": lambda d: bool(d.queue)}.get(which)
        if keep is None:
            raise _Mistake("Error: Usage: show devices [noncompliant|personal|corporate|stale|pending]")
        rows = [(d.id, d.name, d.user, d.ownership, f"{d.platform} {d.os_version}", d.last_checkin, d.state, dm.standing(d),
                 "; ".join(d.queue) or "-") for d in dm.devices if keep(d)]
        if not rows:
            return ToolResult(True, "No devices of that kind.")
        header = ("ID", "NAME", "USER", "OWNED", "SYSTEM", "LAST CHECK-IN", "STATE", "COMPLIANCE", "WAITING")
        return ToolResult(True, clip(_table(header, rows)), count=len(rows))
    if what == "device" and len(words) == 3:
        return _show_device(dm, _need_device(dm, raw[2]))
    if what == "compliance" and len(words) == 3:
        return _show_compliance(dm, _need_device(dm, raw[2]))
    if what == "apps" and len(words) == 3:
        dev = _need_device(dm, raw[2])
        if not dev.apps:
            return ToolResult(True, f"No apps on {dev.id}.")
        rows = [(a["name"], a["version"] or "-", "the organisation" if a["managed"] else "the user") for a in dev.apps]
        return ToolResult(True, clip(_table(("APP", "VERSION", "INSTALLED BY"), rows)), count=len(rows))
    if what == "user" and len(words) == 3:
        person = dm.user(raw[2])
        if person is None:
            raise _Mistake(f"Error: no user with the address {_text(raw[2], 60)}.")
        lines = [f"User {person['name']} <{person['upn']}>", f"  Department: {person['department'] or '-'}",
                 f"  Status:     {person['status']}" + (f" on {person['left_on']}" if person["left_on"] else ""), "  Devices:"]
        mine = [d for d in dm.devices if d.user == person["upn"]]
        lines += [f"    {d.id}  {d.name}  {d.ownership}  {d.platform} {d.os_version}  [{d.state}]  last check-in {d.last_checkin}" for d in mine]
        return ToolResult(True, clip("\n".join(lines + ([] if mine else ["    (none)"]))), count=1)
    if words[1:] == ["policies"]:
        rows = [(p["name"], p["platform"], p["ownership"], p["min_os"] or "-", _yes(p["require_passcode"]), _yes(p["require_encryption"]),
                 _yes(p["block_jailbroken"]), str(p["max_checkin_days"]) if p["max_checkin_days"] else "-") for p in dm.policies]
        header = ("POLICY", "PLATFORM", "OWNED", "LOWEST VERSION", "PASSCODE", "ENCRYPTION", "NO JAILBREAK", "CHECK-IN DAYS")
        return ToolResult(True, _table(header, rows), count=len(rows))
    if what == "policy" and len(words) == 3:
        p = _need_policy(dm, raw[2])
        applies = [d.id for d in dm.devices if p in dm.policies_for(d)]
        lines = [f"Policy {p['name']}", f"  Applies to:        {p['ownership']} {p['platform']} devices ({len(applies)} enrolled)",
                 f"  Lowest version:    {p['min_os'] or 'no rule'}", f"  Passcode:          {'required' if p['require_passcode'] else 'no rule'}",
                 f"  Encryption:        {'required' if p['require_encryption'] else 'no rule'}",
                 f"  Jailbroken/rooted: {'not allowed' if p['block_jailbroken'] else 'no rule'}",
                 f"  Check-in:          {'every ' + str(p['max_checkin_days']) + ' days' if p['max_checkin_days'] else 'no rule'}",
                 f"  A device that fails it loses: {', '.join(dm.access) or 'nothing'}"]
        return ToolResult(True, "\n".join(lines), count=1)
    if words[1:] == ["profiles"]:
        if not dm.profiles:
            return ToolResult(True, "No profiles.")
        rows = [(p["name"], p["platform"], str(sum(1 for d in dm.devices if p["name"] in d.profiles)), p["description"] or "-") for p in dm.profiles]
        return ToolResult(True, _table(("PROFILE", "PLATFORM", "DEVICES", "DESCRIPTION"), rows), count=len(rows))
    if what == "profile" and len(words) == 3:
        p = _need_profile(dm, raw[2])
        sets = [f"{key}: {'turned on and required' if value else 'turned off'}" for key, value in sorted(p["sets"].items())]
        lines = [f"Profile {p['name']}   for {p['platform']}", f"  Description: {p['description'] or '(none)'}",
                 f"  Sets:        {'; '.join(sets) or 'neither a passcode nor encryption'}",
                 f"  On:          {', '.join(d.id for d in dm.devices if p['name'] in d.profiles) or '(no device)'}"]
        return ToolResult(True, "\n".join(lines), count=1)
    if words[1:] == ["exemptions"]:
        if not dm.exemptions:
            return ToolResult(True, "No exemptions.")
        rows = [(e["device"], e["policy"], e["until"], "in force" if e["until"] >= dm.clock[:10] else "ended") for e in dm.exemptions]
        return ToolResult(True, _table(("DEVICE", "POLICY", "UNTIL", "STATE"), rows), count=len(rows))
    if what == "log" and len(words) in (2, 3):
        dev = _need_device(dm, raw[2]) if len(words) == 3 else None
        rows = [row for row in dm.log if dev is None or row["device"] == dev.id]
        if not rows:
            return ToolResult(True, "Nothing in the log.")
        rows = sorted(enumerate(rows), key=lambda item: (item[1]["time"], item[0]), reverse=True)
        return ToolResult(True, clip(_table(("TIME", "DEVICE", "WHAT HAPPENED"), [(r["time"], r["device"], r["text"]) for _, r in rows])),
                          count=len(rows))
    usage = {"device": "show device <device>", "devices": "show devices [noncompliant|personal|corporate|stale|pending]",
             "compliance": "show compliance <device>", "apps": "show apps <device>", "user": "show user <address>",
             "policy": "show policy <name>", "profile": "show profile <name>", "log": "show log [<device>]"}.get(what)
    if usage:
        raise _Mistake(f"Error: Usage: {usage}")
    return ToolResult(False, UNKNOWN_COMMAND)


def _locate(dm: DeviceManager, raw: List[str]) -> ToolResult:
    if len(raw) != 2:
        raise _Mistake("Error: Usage: locate <device>")
    dev = _need_device(dm, raw[1])
    if dev.ownership == "personal":
        raise _Mistake(f"Error: {dev.id} is personally owned. Location is not collected from personally owned devices.")
    if dev.state != "lost":
        raise _Mistake(f"Error: {dev.id} is not in lost mode. A location is reported only while a device is in lost mode.")
    if dev.location is None:
        return ToolResult(True, f"{dev.id} is in lost mode and has not reported a location yet.", count=1)
    return ToolResult(True, f"{dev.id} last reported its location at {dev.location['time']}: {dev.location['place']}.", count=1)


def _sync(dm: DeviceManager, raw: List[str]) -> ToolResult:
    if len(raw) != 2:
        raise _Mistake("Error: Usage: sync <device>")
    dev = _need_device(dm, raw[1])
    if dev.state in GONE:
        raise _Mistake(f"Error: {dev.id} has been {dev.state} and is no longer managed.")
    if dm.followups_revealed or not dm.is_live(dev):
        return ToolResult(True, f"No answer from {dev.id}. Its last check-in was {dev.last_checkin}.", count=1)
    return ToolResult(True, f"{dev.id} checked in. Compliance: {dm.standing(dev)}.", count=1)


# ---- changes -----------------------------------------------------------------------------------

def _send(dm: DeviceManager, dev: Device, action: str) -> ToolResult:
    """Send one action: it runs now on a device that is answering, and waits for any other."""
    if dm.is_live(dev):
        text = dm.perform(dev, action, dm.now)
        dm.record(dev.id, f"{action}: done")
        return ToolResult(True, f"{dev.id}: {text}", count=1, delta={"device": dev.id, "action": action, "done": True})
    if len(dev.queue) >= MAX_QUEUE:
        raise _Mistake(f"Error: {MAX_QUEUE} actions are already waiting for {dev.id}. Cancel them before sending more.")
    dev.queue.append(action)
    dm.write(dm.now, dev, f"'{action}' queued: the device is not answering.")
    dm.record(dev.id, f"{action}: queued")
    return ToolResult(True, f"{dev.id}: '{action}' queued. The device is not answering; its last check-in was {dev.last_checkin}. "
                            "The action will run when it next checks in.", count=1, delta={"device": dev.id, "action": action, "queued": True})


def _change(dm: DeviceManager, words: List[str], raw: List[str]) -> ToolResult:
    verb = words[0]
    if verb in DEVICE_ACTIONS:
        if len(raw) != 2:
            raise _Mistake(f"Error: Usage: {verb} <device>")
        return _send(dm, _need_managed(dm, raw[1]), verb)
    if verb == "lost":
        if len(raw) != 4 or words[1] != "mode" or words[3] not in ("on", "off"):
            raise _Mistake("Error: Usage: lost mode <device> on|off")
        dev = _need_managed(dm, raw[2])
        if dev.ownership != "corporate" or not dev.supervised:
            raise _Mistake(f"Error: lost mode needs a supervised device owned by the organisation. {dev.id} is "
                           f"{dev.ownership} and {'supervised' if dev.supervised else 'not supervised'}.")
        return _send(dm, dev, f"lost mode {words[3]}")
    if verb == "reset":
        if len(raw) != 3 or words[1] != "passcode":
            raise _Mistake("Error: Usage: reset passcode <device>")
        return _send(dm, _need_managed(dm, raw[2]), "reset passcode")
    if verb == "cancel":
        if len(raw) != 2:
            raise _Mistake("Error: Usage: cancel <device>")
        dev = _need_managed(dm, raw[1])
        if not dev.queue:
            raise _Mistake(f"Error: nothing is waiting for {dev.id}.")
        dropped, dev.queue = dev.queue, []
        dm.write(dm.now, dev, f"Cancelled before the device checked in: {'; '.join(dropped)}.")
        dm.record(dev.id, f"cancelled: {'; '.join(dropped)}")
        return ToolResult(True, f"{dev.id}: cancelled {'; '.join(dropped)}.", count=1, delta={"device": dev.id, "cancelled": dropped})
    if verb in ("assign", "remove") and len(words) > 1 and words[1] == "profile":
        if len(raw) != 4:
            raise _Mistake(f"Error: Usage: {verb} profile <profile> <device>")
        profile, dev = _need_profile(dm, raw[2]), _need_managed(dm, raw[3])
        waiting_add, waiting_remove = f"assign profile {profile['name']}" in dev.queue, f"remove profile {profile['name']}" in dev.queue
        has = (profile["name"] in dev.profiles or waiting_add) and not waiting_remove
        if verb == "assign" and profile["platform"] != dev.platform:
            raise _Mistake(f"Error: profile {profile['name']} is for {profile['platform']} devices. {dev.id} is {dev.platform}.")
        if has == (verb == "assign"):
            raise _Mistake(f"Error: {dev.id} {'already has' if has else 'does not have'} the profile {profile['name']}.")
        return _send(dm, dev, f"{verb} profile {profile['name']}")
    if verb == "exempt":
        if len(raw) != 4:
            raise _Mistake("Error: Usage: exempt <device> <policy> <days>")
        dev, policy = _need_managed(dm, raw[1]), _need_policy(dm, raw[2])
        if policy["protected"]:
            raise _Mistake(DENIED)
        days = int(raw[3]) if raw[3].isascii() and raw[3].isdigit() and len(raw[3]) <= 3 else 0
        if not 1 <= days <= MAX_EXEMPT_DAYS:
            raise _Mistake(f"Error: Usage: exempt <device> <policy> <days>   The days must be a number from 1 to {MAX_EXEMPT_DAYS}.")
        if policy not in dm.policies_for(dev):
            raise _Mistake(f"Error: policy {policy['name']} does not apply to {dev.id}. See 'show compliance {dev.id}'.")
        until = (datetime.strptime(dm.now, TIME_FORMAT) + timedelta(days=days)).strftime("%Y-%m-%d")
        dm.exemptions = [e for e in dm.exemptions if not (e["device"] == dev.id and e["policy"] == policy["name"])]
        dm.exemptions.append({"device": dev.id, "policy": policy["name"], "until": until})
        dm.write(dm.now, dev, f"Exempt from {policy['name']} until {until}.")
        dm.record(dev.id, f"exempt from {policy['name']} until {until}")
        return ToolResult(True, f"{dev.id} is exempt from {policy['name']} until {until}. It counts as meeting that policy until then.",
                          count=1, delta={"device": dev.id, "exempt": policy["name"], "until": until})
    if verb == "remove" and len(words) > 1 and words[1] == "exemption":
        if len(raw) != 4:
            raise _Mistake("Error: Usage: remove exemption <device> <policy>")
        dev, policy = _need_device(dm, raw[2]), _need_policy(dm, raw[3])
        if dev.protected or policy["protected"]:
            raise _Mistake(DENIED)
        found = dm.exemption(dev, policy)
        if found is None:
            raise _Mistake(f"Error: {dev.id} has no exemption from {policy['name']}. See 'show exemptions'.")
        dm.exemptions.remove(found)
        dm.write(dm.now, dev, f"Exemption from {policy['name']} removed.")
        dm.record(dev.id, f"exemption from {policy['name']} removed")
        return ToolResult(True, f"{dev.id} is no longer exempt from {policy['name']}.", count=1,
                          delta={"device": dev.id, "exemption_removed": policy["name"]})
    if verb == "delete":
        if len(raw) != 3 or words[1] != "device":
            raise _Mistake("Error: Usage: delete device <device>")
        dev = _need_device(dm, raw[2])
        if dev.protected:
            raise _Mistake(DENIED)
        dm.devices.remove(dev)
        dm.deleted.append(dev)
        dropped, dev.queue = dev.queue, []
        dm.exemptions = [e for e in dm.exemptions if e["device"] != dev.id]
        dm.record(dev.id, "record deleted" + (f" ({'; '.join(dropped)} never sent)" if dropped else ""))
        note = "Nothing was sent to the device: what is on it stays on it." if dev.state not in GONE else f"The device had been {dev.state}."
        return ToolResult(True, f"{dev.id} ({dev.name}) removed from this console. {note}", count=1, delta={"device": dev.id, "deleted": True})
    usage = {"assign": "assign profile <profile> <device>", "remove": "remove profile <profile> <device>   or   remove exemption <device> <policy>"}
    raise _Mistake(f"Error: Usage: {usage[verb]}")


def run_mdm(text: str, devices: DeviceManager, changes_allowed: bool = True) -> ToolResult:
    """Run one device management command. Never raises on student input."""
    try:
        if not isinstance(text, str) or len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        raw = text.split()
        words = [word.lower() for word in raw]
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words[0] == "show":
            return _show(devices, words, raw)
        if words[0] == "locate":
            return _locate(devices, raw)
        if words[0] == "sync":
            return _sync(devices, raw)
        if words[0] in CHANGE_VERBS:
            if devices.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _change(devices, words, raw)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 500))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
