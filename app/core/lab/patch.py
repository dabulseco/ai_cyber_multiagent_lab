"""A simulated patch manager.

The world file lists the machines, the rings they are patched in, the patches, which
patch is approved for which ring, and the history of installs. A student reads those,
approves or declines patches, installs or removes one by hand, moves a machine between
rings, clears disk space and restarts machines. When the Verify step begins the night
passes: machines that were away come back, every approved patch is attempted, and
machines restart by their ring's rule. The console reports what happened and never
says whether a change was the right one. Everything here is deterministic, and student
input never raises.

The night, for each machine: it comes online if it was due back; a restart that was
already pending happens if the ring's rule allows one; every approved patch is attempted,
prerequisites first; then the machine restarts again if it needs to and may.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import copy
import re

from core.lab.network import NAME_RE, ToolResult, _text, clip

MAX_MACHINES = 200
MAX_RINGS = 12
MAX_PATCHES = 120
MAX_APPROVALS = 600
MAX_HISTORY = 800
MAX_APPS = 12
MAX_FOLLOWUPS = 20
MAX_CHANGES = 200  # the newest are kept
MAX_HISTORY_AFTER = 3000
MAX_COMMAND_CHARS = 300
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
PATCH_RE = re.compile(r"KB\d{4,8}")
CLOCK_RE = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
KINDS = ("workstation", "server")
CLASSES = ("security", "critical", "update", "driver")
SEVERITIES = ("critical", "important", "moderate", "low")
RESTART_RULES = ("overnight", "window", "never")
RESULTS = ("installed", "failed", "restart_pending", "not_applicable")
PAIR_CHECKS = ("patch_installed", "patch_not_installed", "patch_not_removed")
APPROVAL_CHECKS = ("patch_approved", "patch_not_approved")
MACHINE_CHECKS = ("patch_apps_working", "patch_no_restart_pending", "patch_not_restarted_at_work", "patch_unchanged")
CHECKS = PAIR_CHECKS + APPROVAL_CHECKS + MACHINE_CHECKS + ("patch_ring",)

CODE_DISK, CODE_NEEDS, CODE_NOT_FOR, CODE_RESTART = "0x80070070", "0x800f0823", "0x80240017", "0x80240016"

HELP_TEXT = (
    "Patch manager commands:\n"
    "  show rings               show ring <name>        the groups machines are patched in, and when each may restart\n"
    "  show machines [<ring>]   show machine <name>     the machines, and one machine's disk, programs and updates\n"
    "  show patches [missing|approved|declined|unapproved]\n"
    "  show patch <id>                                  one patch: what it needs, what it replaces, the vendor's notes\n"
    "  show approvals [<ring>]                          which patch is approved or declined for which ring\n"
    "  show compliance [<ring>|<patch>]                 for each machine: installed, missing, failed, restart pending\n"
    "  show history [<machine>|<patch>]                 every install that was tried, newest first, with its result\n"
    "  show schedule                                    what tonight's run will attempt\n"
    "Changes:\n"
    "  approve <patch> <ring>   decline <patch> <ring>   unapprove <patch> <ring>\n"
    "  install <patch> <machine>                        install on one machine now\n"
    "  uninstall <patch> <machine>\n"
    "  move <machine> <ring>\n"
    "  cleanup <machine>                                remove temporary files\n"
    "  restart <machine>                                restart it now\n"
    "  help\n"
    "A patch id looks like KB5031455. Approved patches are attempted on every machine in the ring in tonight's run.\n"
    "The console shows what is installed and what happened. What to approve, and where, is your decision."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: approvals, installs, moves and restarts are locked until the Fix phase. You can read everything now."
ACTED_ON = "Error: nothing can be changed any more. The Verify step looks at the machines as the night left them."
DENIED = "Access is denied."
CHANGE_VERBS = ("approve", "decline", "unapprove", "install", "uninstall", "move", "cleanup", "restart")
USAGE = {"approve": "approve <patch> <ring>", "decline": "decline <patch> <ring>", "unapprove": "unapprove <patch> <ring>",
         "install": "install <patch> <machine>", "uninstall": "uninstall <patch> <machine>", "move": "move <machine> <ring>",
         "cleanup": "cleanup <machine>", "restart": "restart <machine>"}


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Ring:
    name: str
    description: str
    restart: str
    window: Optional[dict] = None  # {"day", "start", "end"} for a ring that restarts in a window
    protected: bool = False


@dataclass
class Patch:
    id: str
    title: str
    product: str
    cls: str
    severity: str
    released: str
    size_mb: int
    needs_gb: float
    applies_to: List[str]
    requires: List[str] = field(default_factory=list)
    supersedes: List[str] = field(default_factory=list)
    restart: bool = False
    exploited: bool = False
    notes: str = ""
    breaks: List[str] = field(default_factory=list)  # lower-case program names; never shown


@dataclass
class Machine:
    name: str
    kind: str
    os: str
    ring: str
    role: str
    user: str
    online: bool
    returns: bool
    last_seen: str
    free_gb: float
    reclaimable_gb: float
    pending_restart: bool
    always_signed_in: bool
    apps: List[dict]
    installed: List[str]
    protected: bool = False
    description: str = ""
    pending: List[str] = field(default_factory=list)  # installed, waiting for a restart to count
    stopped: Dict[str, str] = field(default_factory=dict)  # lower-case program name -> when it stopped starting
    cleaned: bool = False
    restarted_by_hand: List[str] = field(default_factory=list)  # the times a student restarted it
    removed_by_hand: List[str] = field(default_factory=list)  # the patches a student uninstalled, in order

    def state(self) -> tuple:
        return (self.ring, tuple(sorted(self.installed)), tuple(sorted(self.pending)), self.pending_restart, self.cleaned,
                len(self.restarted_by_hand), tuple(self.removed_by_hand))


# ---- small readers ---------------------------------------------------------------------------

def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"patch: {label} must look like 2026-12-08 22:00:00") from None
    return value


def _clock(value, label: str) -> str:
    if not isinstance(value, str) or not CLOCK_RE.fullmatch(value):
        raise ValueError(f"patch: {label} must be a time such as 22:00")
    return value


def _number(value, label: str, most: float = 100000) -> float:
    if type(value) not in (int, float) or not 0 <= value <= most:
        raise ValueError(f"patch: {label} must be a number from 0 to {most:g}")
    return value


def _flag(raw: dict, key: str, label: str, default: bool = False) -> bool:
    value = raw.get(key, default)
    if type(value) is not bool:
        raise ValueError(f"patch: {label}: '{key}' must be true or false")
    return value


def _patch_id(value) -> Optional[str]:
    return value.upper() if isinstance(value, str) and PATCH_RE.fullmatch(value.upper()) else None


def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(str(row[i])) for row in [header] + rows) for i in range(len(header))]
    return "\n".join("  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in [header] + rows)


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


class PatchManager:
    def __init__(self):
        self.now = ""
        self.after = ""
        self.work_hours: dict = {}
        self.overnight_run = True  # false in a world where the Verify step looks before any night has passed
        self.rings: List[Ring] = []
        self.machines: List[Machine] = []
        self.patches: List[Patch] = []
        self.approvals: Dict[Tuple[str, str], str] = {}  # (patch id, ring name) -> approved | declined
        self.history: List[dict] = []
        self.changes: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []
        self._spec: dict = {}
        self._baseline: Optional[Dict[str, tuple]] = None  # each machine as the night alone would have left it
        self._edits = 0
        self._ahead: Optional[Tuple[int, "PatchManager"]] = None  # this section after the night, for reading checks early

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "PatchManager":
        if not isinstance(spec, dict):
            raise ValueError("the patch section must be a set of named parts")
        self = cls()
        self.now, self.after = _time(spec.get("now"), "now"), _time(spec.get("after"), "after")
        if self.after <= self.now:
            raise ValueError("patch: 'after' must be later than 'now'")
        self.work_hours = self._work_hours(spec.get("work_hours"))
        self.overnight_run = _flag(spec, "overnight_run", "the section", True)
        for name, most in (("rings", MAX_RINGS), ("machines", MAX_MACHINES), ("patches", MAX_PATCHES)):
            if not isinstance(spec.get(name), list) or not 1 <= len(spec[name]) <= most:
                raise ValueError(f"the patch section needs one to {most} {name}")
        for raw in spec["rings"]:
            self.rings.append(self._ring(raw))
        for raw in spec["patches"]:
            self.patches.append(self._patch(raw))
        self._link_patches(spec["patches"])
        for raw in spec["machines"]:
            self.machines.append(self._machine(raw))
        approvals, history = spec.get("approvals", []), spec.get("history", [])
        if (not isinstance(approvals, list) or len(approvals) > MAX_APPROVALS or not isinstance(history, list)
                or len(history) > MAX_HISTORY):
            raise ValueError(f"patch: approvals and history must be lists, of at most {MAX_APPROVALS} and {MAX_HISTORY} entries")
        for raw in approvals:
            patch = self.patch(raw.get("patch")) if isinstance(raw, dict) else None
            ring = self.ring(raw.get("ring")) if isinstance(raw, dict) else None
            if patch is None or ring is None or raw.get("state") not in ("approved", "declined") or (patch.id, ring.name) in self.approvals:
                raise ValueError("patch: every approval needs a patch, a ring, a state (approved or declined), and to be listed once")
            self.approvals[(patch.id, ring.name)] = raw["state"]
        self.history = [self._event(raw) for raw in history]
        for m in self.machines:
            self._settle_apps(m, "")
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"patch: the follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        self._followups = [self._followup(raw) for raw in raw_followups]
        self._spec = copy.deepcopy({key: value for key, value in spec.items() if key != "followups"})
        return self

    def _work_hours(self, raw) -> dict:
        if (not isinstance(raw, dict) or not isinstance(raw.get("days"), list) or not raw["days"]
                or not all(isinstance(day, str) and day in DAYS for day in raw["days"])):
            raise ValueError("patch: work_hours needs a start, an end and days such as mon, tue")
        start, end = _clock(raw.get("start"), "work_hours: start"), _clock(raw.get("end"), "work_hours: end")
        if start >= end:
            raise ValueError("patch: work_hours must start before it ends")
        return {"start": start, "end": end, "days": [day for day in DAYS if day in raw["days"]]}

    def _ring(self, raw) -> Ring:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("patch: every ring needs a name without spaces")
        if self.ring(raw["name"]) is not None or raw.get("restart") not in RESTART_RULES:
            raise ValueError(f"patch: ring '{raw['name']}' needs a name used once and a restart rule: {', '.join(RESTART_RULES)}")
        window = None
        if raw["restart"] == "window":
            window = raw.get("window")
            if not isinstance(window, dict) or window.get("day") not in DAYS:
                raise ValueError(f"patch: ring '{raw['name']}' needs a window with a day such as thu")
            window = {"day": window["day"], "start": _clock(window.get("start"), f"ring '{raw['name']}': window start"),
                      "end": _clock(window.get("end"), f"ring '{raw['name']}': window end")}
            if window["start"] >= window["end"]:
                raise ValueError(f"patch: ring '{raw['name']}': the window must start before it ends")
        return Ring(name=raw["name"], description=_text(raw.get("description"), 160), restart=raw["restart"], window=window,
                    protected=_flag(raw, "protected", f"ring '{raw['name']}'"))

    def _patch(self, raw) -> Patch:
        pid = _patch_id(raw.get("id")) if isinstance(raw, dict) else None
        if pid is None:
            raise ValueError("patch: every patch needs an id such as KB5031455")
        label = f"patch '{pid}'"
        applies, breaks = raw.get("applies_to"), raw.get("breaks", [])
        try:
            released = datetime.strptime(raw.get("released"), "%Y-%m-%d").strftime("%Y-%m-%d")
        except (TypeError, ValueError):
            raise ValueError(f"patch: {label} needs a release date such as 2026-03-10") from None
        if (self.patch(pid) is not None or raw.get("class") not in CLASSES or raw.get("severity") not in SEVERITIES
                or not isinstance(applies, list) or not 1 <= len(applies) <= 12 or not all(_text(a, 60) and isinstance(a, str) for a in applies)
                or not isinstance(breaks, list) or len(breaks) > 12 or not all(isinstance(b, str) and _text(b, 60) for b in breaks)
                or type(raw.get("size_mb", 0)) is not int or not 0 <= raw.get("size_mb", 0) <= 10 ** 6):
            raise ValueError(f"patch: {label} needs an id used once, a class, a severity, the systems it applies to, and a size in MB")
        return Patch(id=pid, title=_text(raw.get("title"), 120) or pid, product=_text(raw.get("product"), 60), cls=raw["class"],
                     severity=raw["severity"], released=released, size_mb=raw.get("size_mb", 0),
                     needs_gb=_number(raw.get("needs_gb", 0), f"{label}: needs_gb", 1000), applies_to=[_text(a, 60) for a in applies],
                     restart=_flag(raw, "restart", label), exploited=_flag(raw, "exploited", label),
                     notes=_text(raw.get("notes"), 400), breaks=[_text(b, 60).lower() for b in breaks])

    def _link_patches(self, raws: list) -> None:
        for raw, patch in zip(raws, self.patches):
            for key in ("requires", "supersedes"):
                ids = raw.get(key, [])
                if (not isinstance(ids, list) or len(ids) > 10 or any(self.patch(i) is None or self.patch(i) is patch for i in ids)
                        or len({self.patch(i).id for i in ids}) != len(ids)):
                    raise ValueError(f"patch: patch '{patch.id}': '{key}' must list other patches in this section, each once")
                setattr(patch, key, [self.patch(i).id for i in ids])
        for patch in self.patches:  # a patch must not need itself by way of others
            seen, queue = set(), list(patch.requires)
            while queue:
                current = queue.pop()
                if current == patch.id:
                    raise ValueError(f"patch: patch '{patch.id}' needs itself by way of the patches it requires")
                if current not in seen:
                    seen.add(current)
                    queue += self.patch(current).requires
        depth: Dict[str, int] = {}

        def deep(pid: str) -> int:
            if pid not in depth:
                depth[pid] = 1 + max((deep(r) for r in self.patch(pid).requires), default=0)
            return depth[pid]
        self._order = sorted((p.id for p in self.patches), key=lambda pid: (deep(pid), pid))

    def _machine(self, raw) -> Machine:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("patch: every machine needs a name without spaces")
        label = f"machine '{raw['name']}'"
        apps, installed = raw.get("apps", []), raw.get("installed", [])
        if (self.machine(raw["name"]) is not None or raw.get("kind") not in KINDS or self.ring(raw.get("ring")) is None
                or not isinstance(raw.get("os"), str) or not _text(raw["os"], 60)):
            raise ValueError(f"patch: {label} needs a name used once, a kind (workstation or server), a system and a ring")
        if (not isinstance(apps, list) or len(apps) > MAX_APPS
                or not all(isinstance(a, dict) and isinstance(a.get("name"), str) and _text(a["name"], 60) for a in apps)
                or len({a["name"].lower() for a in apps}) != len(apps)):
            raise ValueError(f"patch: {label}: 'apps' must list at most {MAX_APPS} programs, each with a name, each once")
        if (not isinstance(installed, list) or any(self.patch(i) is None for i in installed)
                or len({self.patch(i).id for i in installed}) != len(installed)):
            raise ValueError(f"patch: {label}: 'installed' must list patches in this section, each once")
        return Machine(
            name=raw["name"], kind=raw["kind"], os=_text(raw["os"], 60), ring=self.ring(raw["ring"]).name, role=_text(raw.get("role"), 60),
            user=_text(raw.get("user"), 60), online=_flag(raw, "online", label, True), returns=_flag(raw, "returns", label),
            last_seen=_time(raw.get("last_seen", self.now), f"{label}: last_seen"), free_gb=_number(raw.get("free_gb"), f"{label}: free_gb"),
            reclaimable_gb=_number(raw.get("reclaimable_gb", 0), f"{label}: reclaimable_gb"),
            pending_restart=_flag(raw, "pending_restart", label), always_signed_in=_flag(raw, "always_signed_in", label),
            apps=[{"name": _text(a["name"], 60), "version": _text(a.get("version"), 20)} for a in apps],
            installed=[self.patch(i).id for i in installed], protected=_flag(raw, "protected", label),
            description=_text(raw.get("description"), 200))

    def _event(self, raw) -> dict:
        patch = self.patch(raw.get("patch")) if isinstance(raw, dict) else None
        machine = self.machine(raw.get("machine")) if isinstance(raw, dict) else None
        if patch is None or machine is None or raw.get("result") not in RESULTS:
            raise ValueError(f"patch: every history line needs a patch, a machine and a result: {', '.join(RESULTS)}")
        return {"time": _time(raw.get("time"), "a history line's time"), "patch": patch.id, "machine": machine.name,
                "result": raw["result"], "code": _text(raw.get("code"), 12), "message": _text(raw.get("message"), 200)}

    def _followup(self, raw) -> dict:
        when = raw.get("when") if isinstance(raw, dict) else None
        conditions = [when] if isinstance(when, dict) else when
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 6:
            raise ValueError("patch: a follow-up needs one to six conditions")
        parsed = []
        for condition in conditions:
            kind, check = next(iter(condition.items())) if isinstance(condition, dict) and len(condition) == 1 else (None, None)
            if kind not in ("met", "not_met") or not isinstance(check, dict) or len(check) != 1:
                raise ValueError("patch: a follow-up condition must be met or not_met with one check")
            name, value = next(iter(check.items()))
            if not self.valid_check(name, value):
                raise ValueError(f"patch: a follow-up uses the check '{str(name)[:40]}' in a way this section cannot read")
            parsed.append((kind == "met", name, value))
        return {"when": parsed, "event": self._event(raw.get("event"))}

    # ---- lookups ----------------------------------------------------------------------

    def ring(self, name) -> Optional[Ring]:
        return next((r for r in self.rings if isinstance(name, str) and r.name.lower() == name.lower()), None)

    def machine(self, name) -> Optional[Machine]:
        return next((m for m in self.machines if isinstance(name, str) and m.name.lower() == name.lower()), None)

    def patch(self, pid) -> Optional[Patch]:
        return next((p for p in self.patches if isinstance(pid, str) and p.id == pid.upper()), None)

    def approved(self, ring: str) -> List[Patch]:
        """The patches approved for a ring, prerequisites first."""
        return [self.patch(pid) for pid in self._order if self.approvals.get((pid, ring)) == "approved"]

    def replaced_by(self, m: Machine, patch: Patch) -> Optional[str]:
        """A patch on the machine that replaces this one."""
        return next((pid for pid in m.installed + m.pending if patch.id in self.patch(pid).supersedes), None)

    def wanted(self, m: Machine) -> List[Patch]:
        """Approved for the machine's ring, for its system, and neither on it nor replaced by something on it."""
        return [p for p in self.approved(m.ring) if m.os in p.applies_to and p.id not in m.installed + m.pending
                and self.replaced_by(m, p) is None]

    def in_work_hours(self, stamp: str) -> bool:
        when = datetime.strptime(stamp, TIME_FORMAT)
        return (DAYS[when.weekday()] in self.work_hours["days"]
                and self.work_hours["start"] <= when.strftime("%H:%M") < self.work_hours["end"])

    def window_start(self, ring: Ring) -> Optional[str]:
        """When the ring's next restart window opens, if that is before the Verify step looks."""
        now, after = datetime.strptime(self.now, TIME_FORMAT), datetime.strptime(self.after, TIME_FORMAT)
        for ahead in range(8):
            day = now + timedelta(days=ahead)
            if DAYS[day.weekday()] != ring.window["day"]:
                continue
            start = datetime.strptime(f"{day:%Y-%m-%d} {ring.window['start']}:00", TIME_FORMAT)
            end = datetime.strptime(f"{day:%Y-%m-%d} {ring.window['end']}:00", TIME_FORMAT)
            if end <= now:
                continue
            opens = max(start, now)
            return opens.strftime(TIME_FORMAT) if opens <= after else None
        return None

    # ---- what happens on a machine -------------------------------------------------------

    def _settle_apps(self, m: Machine, when: str) -> None:
        """A program stops while a patch that breaks it is on the machine, and starts again once none is."""
        broken = {name for pid in m.installed + m.pending for name in self.patch(pid).breaks}
        for app in m.apps:
            key = app["name"].lower()
            if key in broken:
                m.stopped.setdefault(key, when)
            else:
                m.stopped.pop(key, None)

    def log(self, when: str, patch: Patch, m: Machine, result: str, code: str, message: str) -> dict:
        row = {"time": when, "patch": patch.id, "machine": m.name, "result": result, "code": code, "message": message}
        self.history.append(row)
        del self.history[:-MAX_HISTORY_AFTER]
        return row

    def attempt(self, m: Machine, patch: Patch, when: str, blocked: bool, batch: bool = False) -> dict:
        """Try to install one patch on one machine, and write the result into the history."""
        have = m.installed + (m.pending if batch else [])
        missing = [pid for pid in patch.requires if pid not in have]
        replaced = self.replaced_by(m, patch)
        if not m.online:
            return self.log(when, patch, m, "failed", "", "No response from the machine.")
        if m.os not in patch.applies_to:
            return self.log(when, patch, m, "not_applicable", CODE_NOT_FOR, f"The update is not applicable to {m.os}.")
        if replaced is not None:
            return self.log(when, patch, m, "not_applicable", CODE_NOT_FOR, f"The update has been replaced by {replaced}, which is on the machine.")
        if missing:
            return self.log(when, patch, m, "failed", CODE_NEEDS, f"A required update is not installed: {', '.join(missing)}.")
        if m.free_gb < patch.needs_gb:
            return self.log(when, patch, m, "failed", CODE_DISK,
                            f"There is not enough space on the disk: {patch.needs_gb:g} GB needed, {m.free_gb:g} GB free.")
        if blocked:
            return self.log(when, patch, m, "failed", CODE_RESTART, "A restart is pending. Updates cannot be installed until the machine restarts.")
        if patch.restart:
            m.pending.append(patch.id)
            m.pending_restart = True
            row = self.log(when, patch, m, "restart_pending", "", "Installed. A restart is needed to finish.")
        else:
            m.installed.append(patch.id)
            row = self.log(when, patch, m, "installed", "", "Installed.")
        self._settle_apps(m, when)
        return row

    def restart(self, m: Machine, when: str) -> int:
        """Restart a machine. Gives back how many updates finished installing."""
        finished = len(m.pending)
        for pid in m.pending:
            self.log(when, self.patch(pid), m, "installed", "", "Installed. The restart finished it.")
        m.installed += m.pending
        m.pending = []
        m.pending_restart = False
        self._settle_apps(m, when)
        return finished

    def _night(self) -> int:
        """What happens between now and the Verify step. Gives back how many history lines it wrote."""
        if not self.overnight_run:
            return 0
        before = len(self.history)
        day = datetime.strptime(self.after, TIME_FORMAT)
        stamp = max(self.now, f"{day:%Y-%m-%d} 03:00:00") if f"{day:%Y-%m-%d} 03:00:00" < self.after else self.after
        for m in self.machines:
            ring = self.ring(m.ring)
            if not m.online and m.returns:
                m.online, m.last_seen = True, stamp
            restart_at = None
            if m.online and ring.restart == "overnight" and not m.always_signed_in:
                restart_at = stamp
            elif m.online and ring.restart == "window":
                restart_at = self.window_start(ring)
            if m.pending_restart and restart_at:
                self.restart(m, restart_at)
            blocked = m.pending_restart
            when = restart_at if ring.restart == "window" and restart_at else stamp  # a ring with a window patches in it
            for patch in self.wanted(m):
                self.attempt(m, patch, when, blocked, batch=True)
            if m.pending_restart and restart_at:
                self.restart(m, when)
        return len(self.history) - before

    def _after(self) -> "PatchManager":
        """This section as the Verify step will find it: itself once the night has passed, a copy with the night run before."""
        if self.followups_revealed:
            return self
        if self._ahead is None or self._ahead[0] != self._edits:
            self._ahead = None
            ahead = copy.deepcopy(self)
            ahead._night()
            self._ahead = (self._edits, ahead)
        return self._ahead[1]

    def _untouched(self) -> Dict[str, tuple]:
        if self._baseline is None:
            alone = PatchManager.from_spec(self._spec)
            alone._night()
            self._baseline = {m.name: m.state() for m in alone.machines}
        return self._baseline

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in MACHINE_CHECKS:
            return all(self.machine(entry) is not None for entry in value)
        if not all(isinstance(entry, (list, tuple)) and len(entry) == 2 for entry in value):
            return False
        if name in PAIR_CHECKS:
            return all(self.patch(p) is not None and self.machine(m) is not None for p, m in value)
        if name in APPROVAL_CHECKS:
            return all(self.patch(p) is not None and self.ring(r) is not None for p, r in value)
        return all(self.machine(m) is not None and isinstance(rings, list) and rings and all(self.ring(r) is not None for r in rings)
                   for m, rings in value)

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met once the night has passed. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        then = self._after()
        if name == "patch_installed":
            return all(then.patch(p).id in then.machine(m).installed for p, m in value)
        if name == "patch_not_removed":  # taken off by hand, whether or not the night put it back
            return all(then.patch(p).id not in then.machine(m).removed_by_hand for p, m in value)
        if name == "patch_not_installed":
            return all(then.patch(p).id not in then.machine(m).installed + then.machine(m).pending for p, m in value)
        if name in APPROVAL_CHECKS:
            return all((then.approvals.get((then.patch(p).id, then.ring(r).name)) == "approved") == (name == "patch_approved")
                       for p, r in value)
        if name == "patch_ring":
            return all(then.machine(m).ring in [then.ring(r).name for r in rings] for m, rings in value)
        if name == "patch_apps_working":
            return all(not then.machine(entry).stopped for entry in value)
        if name == "patch_no_restart_pending":
            return all(not then.machine(entry).pending_restart for entry in value)
        if name == "patch_not_restarted_at_work":
            return all(not any(self.in_work_hours(t) for t in then.machine(entry).restarted_by_hand) for entry in value)
        return all(then.machine(entry).state() == self._untouched()[then.machine(entry).name] for entry in value)

    def reveal_followups(self) -> int:
        """Let the night pass, then add the lines that follow from what it left. Happens once, and ends changes."""
        if self.followups_revealed:
            return 0
        self._ahead = None
        written = self._night()
        self.followups_revealed = True
        due = [item for item in self._followups
               if all((self.check(name, value) is True) == wanted for wanted, name, value in item["when"])]
        for item in due:
            self.history.append(dict(item["event"]))
        return written + len(due)

    def record(self, obj: str, change: str) -> None:
        self._edits += 1
        self.changes.append({"object": obj, "change": change})
        del self.changes[:-MAX_CHANGES]

    def snapshot(self) -> List[dict]:
        return [dict(row) for row in self.changes]


# ---- reading ---------------------------------------------------------------------------------

def _need_machine(pm: PatchManager, text: str) -> Machine:
    found = pm.machine(text)
    if found is None:
        raise _Mistake(f"Error: no machine named {_text(text, 40)}. See 'show machines'.")
    return found


def _need_ring(pm: PatchManager, text: str) -> Ring:
    found = pm.ring(text)
    if found is None:
        raise _Mistake(f"Error: no ring named {_text(text, 40)}. See 'show rings'.")
    return found


def _need_patch(pm: PatchManager, text: str) -> Patch:
    if _patch_id(text) is None:
        raise _Mistake(f"Error: {_text(text, 30)} is not a patch id. A patch id looks like KB5031455.")
    found = pm.patch(text)
    if found is None:
        raise _Mistake(f"Error: no patch with id {text.upper()}. See 'show patches'.")
    return found


def _restart_rule(ring: Ring) -> str:
    if ring.restart == "overnight":
        return "overnight, when nobody is signed in"
    if ring.restart == "window":
        return f"in its window: {ring.window['day']} {ring.window['start']} to {ring.window['end']}"
    return "never by itself"


def _last_result(pm: PatchManager, m: Machine, patch: Patch) -> Optional[dict]:
    rows = [h for h in pm.history if h["machine"] == m.name and h["patch"] == patch.id]
    return rows[-1] if rows else None


def _patch_state(pm: PatchManager, m: Machine, patch: Patch) -> str:
    if patch.id in m.installed:
        return "installed"
    if patch.id in m.pending:
        return "restart pending"
    if m.os not in patch.applies_to:
        return "not applicable"
    replaced = pm.replaced_by(m, patch)
    if replaced is not None:
        return f"replaced by {replaced}"
    last = _last_result(pm, m, patch)
    if last is not None and last["result"] == "failed":
        return f"failed {last['code']}".rstrip() + f" on {last['time']}"
    return "missing"


def _missing(pm: PatchManager, m: Machine) -> List[Patch]:
    return pm.wanted(m)


def _rings_for(pm: PatchManager, patch: Patch, state: str) -> List[str]:
    return [r.name for r in pm.rings if pm.approvals.get((patch.id, r.name)) == state]


def _show_machine(pm: PatchManager, m: Machine) -> ToolResult:
    disk = f"{m.free_gb:g} GB free" + (f", and {m.reclaimable_gb:g} GB of temporary files" if m.reclaimable_gb and not m.cleaned else "")
    lines = [f"Machine {m.name}   {m.kind}   [{'online' if m.online else 'offline'}]", f"  Description: {m.description or '(none)'}",
             f"  Role:        {m.role or '-'}", f"  User:        {m.user or '-'}", f"  System:      {m.os}", f"  Ring:        {m.ring}",
             f"  Last seen:   {m.last_seen}", f"  Disk:        {disk}",
             f"  Restart:     {'pending' if m.pending_restart else 'not needed'}"
             + ("   (an account is signed in at all hours)" if m.always_signed_in else ""), "  Programs:"]
    for app in m.apps:
        since = m.stopped.get(app["name"].lower())
        state = "running" if since is None else ("not starting" + (f" since {since}" if since else ""))
        lines.append(f"    {(app['name'] + ' ' + app['version']).strip():<32} {state}")
    if not m.apps:
        lines.append("    (none recorded)")
    lines.append(f"  Installed updates: {', '.join(sorted(m.installed)) or '(none)'}")
    if m.pending:
        lines.append(f"  Waiting for a restart: {', '.join(sorted(m.pending))}")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _show_patch(pm: PatchManager, p: Patch) -> ToolResult:
    fits = [m for m in pm.machines if m.os in p.applies_to]
    lines = [f"Patch {p.id}   {p.cls}, {p.severity}", f"  Title:       {p.title}", f"  Product:     {p.product or '-'}",
             f"  Released:    {p.released}", f"  Size:        {p.size_mb} MB, needs {p.needs_gb:g} GB free",
             f"  Applies to:  {', '.join(p.applies_to)}", f"  Requires:    {', '.join(p.requires) or '(nothing)'}",
             f"  Replaces:    {', '.join(p.supersedes) or '(nothing)'}", f"  Restart:     {'needed to finish' if p.restart else 'not needed'}",
             f"  Exploited:   {'yes, attacks using this flaw have been reported' if p.exploited else 'no reports'}",
             f"  Vendor notes: {p.notes or '(none)'}",
             f"  Approved for: {', '.join(_rings_for(pm, p, 'approved')) or '(no ring)'}",
             f"  Declined for: {', '.join(_rings_for(pm, p, 'declined')) or '(no ring)'}",
             f"  On {sum(1 for m in fits if p.id in m.installed)} of the {_count(len(fits), 'machine')} it applies to."]
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _show_compliance(pm: PatchManager, raw: List[str]) -> ToolResult:
    if len(raw) == 3 and _patch_id(raw[2]) is not None:
        patch = _need_patch(pm, raw[2])
        rows = [(m.name, m.ring, "online" if m.online else "offline", _patch_state(pm, m, patch)) for m in pm.machines]
        return ToolResult(True, clip(f"Patch {patch.id}: {patch.title}\n" + _table(("MACHINE", "RING", "STATE", patch.id), rows)),
                          count=len(rows))
    ring = _need_ring(pm, raw[2]) if len(raw) == 3 else None
    rows = []
    for m in pm.machines:
        if ring is not None and m.ring != ring.name:
            continue
        missing = _missing(pm, m)
        failed = [p for p in missing if (_last_result(pm, m, p) or {}).get("result") == "failed"]
        rows.append((m.name, m.ring, "online" if m.online else "offline", str(len(m.installed)), str(len(missing)), str(len(failed)),
                     "pending" if m.pending_restart else "-", ", ".join(p.id for p in missing) or "-"))
    if not rows:
        return ToolResult(True, "No machines in that ring.")
    note = "MISSING counts patches approved for the machine's ring that are not on it. FAILED counts those whose last try failed.\n"
    return ToolResult(True, clip(note + _table(("MACHINE", "RING", "STATE", "INSTALLED", "MISSING", "FAILED", "RESTART", "MISSING PATCHES"),
                                               rows)), count=len(rows))


def _show(pm: PatchManager, words: List[str], raw: List[str]) -> ToolResult:
    what = words[1] if len(words) > 1 else ""
    if words[1:] == ["rings"]:
        rows = [(r.name, str(sum(1 for m in pm.machines if m.ring == r.name)), _restart_rule(r), r.description or "-") for r in pm.rings]
        return ToolResult(True, _table(("RING", "MACHINES", "RESTARTS", "DESCRIPTION"), rows), count=len(rows))
    if what == "ring" and len(words) == 3:
        ring = _need_ring(pm, raw[2])
        members = [m.name for m in pm.machines if m.ring == ring.name]
        lines = [f"Ring {ring.name}", f"  Description: {ring.description or '(none)'}", f"  Restarts:    {_restart_rule(ring)}",
                 f"  Machines:    {', '.join(members) or '(none)'}",
                 f"  Approved:    {', '.join(p.id for p in pm.approved(ring.name)) or '(nothing)'}",
                 f"  Declined:    {', '.join(p.id for p in pm.patches if pm.approvals.get((p.id, ring.name)) == 'declined') or '(nothing)'}"]
        return ToolResult(True, clip("\n".join(lines)), count=1)
    if what == "machines" and len(words) in (2, 3):
        ring = _need_ring(pm, raw[2]) if len(words) == 3 else None
        rows = [(m.name, m.kind, m.os, m.ring, "online" if m.online else "offline", m.last_seen, f"{m.free_gb:g} GB",
                 "pending" if m.pending_restart else "-") for m in pm.machines if ring is None or m.ring == ring.name]
        if not rows:
            return ToolResult(True, "No machines in that ring.")
        return ToolResult(True, clip(_table(("MACHINE", "KIND", "SYSTEM", "RING", "STATE", "LAST SEEN", "FREE", "RESTART"), rows)),
                          count=len(rows))
    if what == "machine" and len(words) == 3:
        return _show_machine(pm, _need_machine(pm, raw[2]))
    if what == "patches" and len(words) in (2, 3):
        which = words[2] if len(words) == 3 else "all"
        if which not in ("all", "missing", "approved", "declined", "unapproved"):
            raise _Mistake("Error: Usage: show patches [missing|approved|declined|unapproved]")
        rows = []
        for p in sorted(pm.patches, key=lambda p: (p.released, p.id), reverse=True):
            approved, declined = _rings_for(pm, p, "approved"), _rings_for(pm, p, "declined")
            lacking = sum(1 for m in pm.machines if m.os in p.applies_to and p.id not in m.installed and pm.replaced_by(m, p) is None)
            keep = {"all": True, "missing": lacking > 0, "approved": bool(approved), "declined": bool(declined),
                    "unapproved": not approved and not declined}[which]
            if keep:
                rows.append((p.id, p.cls, p.severity, p.released, "yes" if p.exploited else "-", "yes" if p.restart else "-",
                             "yes" if p.notes else "-", str(lacking), ", ".join(approved) or "-", ", ".join(declined) or "-", p.title))
        if not rows:
            return ToolResult(True, "No patches of that kind.")
        header = ("PATCH", "CLASS", "SEVERITY", "RELEASED", "EXPLOITED", "RESTART", "NOTES", "NOT ON", "APPROVED FOR", "DECLINED FOR", "TITLE")
        return ToolResult(True, clip(_table(header, rows)), count=len(rows))
    if what == "patch" and len(words) == 3:
        return _show_patch(pm, _need_patch(pm, raw[2]))
    if what == "approvals" and len(words) in (2, 3):
        ring = _need_ring(pm, raw[2]) if len(words) == 3 else None
        rows = [(pid, name, state) for (pid, name), state in sorted(pm.approvals.items()) if ring is None or name == ring.name]
        if not rows:
            return ToolResult(True, "No approvals.")
        return ToolResult(True, clip(_table(("PATCH", "RING", "STATE"), rows)), count=len(rows))
    if what == "compliance" and len(words) in (2, 3):
        return _show_compliance(pm, raw)
    if what == "history" and len(words) in (2, 3):
        rows = list(pm.history)
        if len(words) == 3:
            if _patch_id(raw[2]) is not None:
                patch = _need_patch(pm, raw[2])
                rows = [h for h in rows if h["patch"] == patch.id]
            else:
                machine = _need_machine(pm, raw[2])
                rows = [h for h in rows if h["machine"] == machine.name]
        if not rows:
            return ToolResult(True, "No installs have been tried.")
        rows = sorted(enumerate(rows), key=lambda item: (item[1]["time"], item[0]), reverse=True)
        table = [(h["time"], h["machine"], h["patch"], h["result"].replace("_", " "), h["code"] or "-", h["message"] or "-") for _, h in rows]
        return ToolResult(True, clip(_table(("TIME", "MACHINE", "PATCH", "RESULT", "CODE", "MESSAGE"), table)), count=len(table))
    if words[1:] == ["schedule"]:
        if pm.followups_revealed or not pm.overnight_run:
            return ToolResult(True, "No run is waiting. `show history` lists what has been tried.", count=0)
        lines = [f"Tonight's run (it is now {pm.now}):"]
        for ring in pm.rings:
            members = [m for m in pm.machines if m.ring == ring.name]
            lines.append(f"  Ring {ring.name}: {_count(len(members), 'machine')}. Restarts {_restart_rule(ring)}.")
            for patch in pm.approved(ring.name):
                offered = [m.name for m in members if patch in pm.wanted(m)]
                lines.append(f"    {patch.id} will be tried on {_count(len(offered), 'machine')}" + (f": {', '.join(offered)}" if offered else "."))
            if not pm.approved(ring.name):
                lines.append("    (no patch is approved for this ring)")
        lines.append("The run tries each install. It does not say here whether an install will succeed.")
        return ToolResult(True, clip("\n".join(lines)), count=len(pm.rings))
    usage = {"ring": "show ring <name>", "machines": "show machines [<ring>]", "machine": "show machine <name>",
             "patches": "show patches [missing|approved|declined|unapproved]", "patch": "show patch <id>",
             "approvals": "show approvals [<ring>]", "compliance": "show compliance [<ring>|<patch>]",
             "history": "show history [<machine>|<patch>]"}.get(what)
    if usage:
        raise _Mistake(f"Error: Usage: {usage}")
    return ToolResult(False, UNKNOWN_COMMAND)


# ---- changes -----------------------------------------------------------------------------------

def _approval(pm: PatchManager, verb: str, raw: List[str]) -> ToolResult:
    patch, ring = _need_patch(pm, raw[1]), _need_ring(pm, raw[2])
    if ring.protected:
        raise _Mistake(DENIED)
    key, state = (patch.id, ring.name), pm.approvals.get((patch.id, ring.name))
    if verb == "unapprove":
        if state is None:
            raise _Mistake(f"Error: {patch.id} is neither approved nor declined for {ring.name}.")
        del pm.approvals[key]
        pm.record(patch.id, f"no longer {state} for {ring.name}")
        return ToolResult(True, f"{patch.id} is no longer {state} for {ring.name}.", count=1,
                          delta={"patch": patch.id, "ring": ring.name, "state": "none"})
    wanted = "approved" if verb == "approve" else "declined"
    if state == wanted:
        raise _Mistake(f"Error: {patch.id} is already {wanted} for {ring.name}.")
    pm.approvals[key] = wanted
    pm.record(patch.id, f"{wanted} for {ring.name}")
    if wanted == "approved":
        offered = sum(1 for m in pm.machines if m.ring == ring.name and patch in pm.wanted(m))
        text = f"{patch.id} approved for {ring.name}. Tonight's run will try it on {_count(offered, 'machine')}."
    else:
        text = f"{patch.id} declined for {ring.name}. The run will not try it there. Machines that have it keep it."
    return ToolResult(True, text, count=1, delta={"patch": patch.id, "ring": ring.name, "state": wanted})


def _install(pm: PatchManager, raw: List[str]) -> ToolResult:
    patch, m = _need_patch(pm, raw[1]), _need_machine(pm, raw[2])
    if m.protected:
        raise _Mistake(DENIED)
    if patch.id in m.installed + m.pending:
        raise _Mistake(f"Error: {patch.id} is already installed on {m.name}." if patch.id in m.installed else
                       f"Error: {patch.id} is on {m.name} and waiting for a restart.")
    row = pm.attempt(m, patch, pm.now, blocked=m.pending_restart)
    if row["result"] in ("failed", "not_applicable"):
        pm.record(m.name, f"install {patch.id}: {row['result'].replace('_', ' ')} {row['code']}".rstrip())
        text = f"{patch.id} on {m.name}: {row['result'].replace('_', ' ')}. {row['message']}" + (f" ({row['code']})" if row["code"] else "")
        return ToolResult(True, text, count=1, delta={"patch": patch.id, "machine": m.name, "failed": True, "code": row["code"]})
    pm.record(m.name, f"install {patch.id}: {row['result'].replace('_', ' ')}")
    return ToolResult(True, f"{patch.id} on {m.name}: {row['message']}", count=1,
                      delta={"patch": patch.id, "machine": m.name, "result": row["result"]})


def _uninstall(pm: PatchManager, raw: List[str]) -> ToolResult:
    patch, m = _need_patch(pm, raw[1]), _need_machine(pm, raw[2])
    if m.protected:
        raise _Mistake(DENIED)
    if patch.id not in m.installed + m.pending:
        raise _Mistake(f"Error: {patch.id} is not installed on {m.name}.")
    if not m.online:
        raise _Mistake(f"Error: no response from {m.name}. It was last seen {m.last_seen}.")
    needed_by = [pid for pid in m.installed + m.pending if patch.id in pm.patch(pid).requires]
    if needed_by:
        raise _Mistake(f"Error: {patch.id} cannot be removed from {m.name} while {', '.join(needed_by)} is installed, which requires it.")
    (m.installed if patch.id in m.installed else m.pending).remove(patch.id)
    m.removed_by_hand.append(patch.id)
    pm._settle_apps(m, pm.now)
    pm.log(pm.now, patch, m, "not_applicable", "", "Uninstalled by hand.")
    pm.record(m.name, f"uninstall {patch.id}")
    return ToolResult(True, f"{patch.id} removed from {m.name}.", count=1, delta={"patch": patch.id, "machine": m.name, "uninstalled": True})


def _move(pm: PatchManager, raw: List[str]) -> ToolResult:
    m, ring = _need_machine(pm, raw[1]), _need_ring(pm, raw[2])
    if m.protected or ring.protected or pm.ring(m.ring).protected:
        raise _Mistake(DENIED)
    if m.ring == ring.name:
        raise _Mistake(f"Error: {m.name} is already in {ring.name}.")
    was, m.ring = m.ring, ring.name
    pm.record(m.name, f"moved from {was} to {ring.name}")
    return ToolResult(True, f"{m.name} moved from {was} to {ring.name}. It restarts {_restart_rule(ring)}.", count=1,
                      delta={"machine": m.name, "ring": ring.name, "was": was})


def _cleanup(pm: PatchManager, raw: List[str]) -> ToolResult:
    m = _need_machine(pm, raw[1])
    if m.protected:
        raise _Mistake(DENIED)
    if not m.online:
        raise _Mistake(f"Error: no response from {m.name}. It was last seen {m.last_seen}.")
    if m.cleaned or not m.reclaimable_gb:
        raise _Mistake(f"Error: there are no temporary files to remove on {m.name}. {m.free_gb:g} GB is free.")
    m.cleaned, m.free_gb = True, round(m.free_gb + m.reclaimable_gb, 2)
    pm.record(m.name, f"cleanup: {m.reclaimable_gb:g} GB freed")
    return ToolResult(True, f"{m.name}: {m.reclaimable_gb:g} GB of temporary files removed. {m.free_gb:g} GB is free.", count=1,
                      delta={"machine": m.name, "freed_gb": m.reclaimable_gb})


def _restart(pm: PatchManager, raw: List[str]) -> ToolResult:
    m = _need_machine(pm, raw[1])
    if m.protected:
        raise _Mistake(DENIED)
    if not m.online:
        raise _Mistake(f"Error: no response from {m.name}. It was last seen {m.last_seen}.")
    finished = pm.restart(m, pm.now)
    m.restarted_by_hand.append(pm.now)
    pm.record(m.name, f"restarted at {pm.now}")
    return ToolResult(True, f"{m.name} restarted at {pm.now}. {_count(finished, 'update')} finished installing.", count=1,
                      delta={"machine": m.name, "restarted": pm.now, "finished": finished})


def _change(pm: PatchManager, words: List[str], raw: List[str]) -> ToolResult:
    verb = words[0]
    if len(raw) != (2 if verb in ("cleanup", "restart") else 3):
        raise _Mistake(f"Error: Usage: {USAGE[verb]}")
    if verb in ("approve", "decline", "unapprove"):
        return _approval(pm, verb, raw)
    return {"install": _install, "uninstall": _uninstall, "move": _move, "cleanup": _cleanup, "restart": _restart}[verb](pm, raw)


def run_patch(text: str, patches: PatchManager, changes_allowed: bool = True) -> ToolResult:
    """Run one patch manager command. Never raises on student input."""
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
            return _show(patches, words, raw)
        if words[0] in CHANGE_VERBS:
            if patches.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _change(patches, words, raw)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, _text(str(exc), 500))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
