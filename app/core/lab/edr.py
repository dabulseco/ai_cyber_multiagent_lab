"""A simulated endpoint detection and response (EDR) console.

The world file lists the machines that run the agent, the processes on each one
and the alerts the agent has raised. A student reads those, then isolates
machines and kills processes. The console reports what the agent saw and never
says what is malicious: the student works that out. Everything here is
deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional
import re

from core.lab.network import NAME_RE, ToolResult, _ip, _text, clip, digits

MAX_HOSTS = 100
MAX_PROCESSES = 200  # per machine
MAX_ALERTS = 300
MAX_FOLLOWUPS = 20
MAX_CONNECTIONS = 20  # per process
MAX_COMMAND_CHARS = 400
MAX_PID = 9_000_000  # in a world file; a restarted process gets a higher one, and seven digits can still be typed
SEVERITIES = ("critical", "high", "medium", "low", "info")
ALERT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,19}")
CHECKS = ("hosts_isolated", "hosts_kept_online", "processes_stopped")
CONDITIONS = ("host_online", "host_isolated", "process_running", "process_stopped")

HELP_TEXT = (
    "EDR console commands:\n"
    "  show hosts                    every machine that runs the agent, and its state\n"
    "  show alerts [<host>]          alerts, newest first\n"
    "  show alert <id>               one alert in full\n"
    "  show processes <host> [all]   what is running on a machine; 'all' adds processes that have exited\n"
    "  show process <host> <pid>     one process: its file, who signed it, its parents, its network use\n"
    "  show connections <host>       network connections on a machine, by process\n"
    "  isolate host <host>           cut a machine off the network (the agent keeps reporting)\n"
    "  release host <host>           put an isolated machine back on the network\n"
    "  kill process <host> <pid>     stop one process\n"
    "  help\n"
    "The console reports what the agent saw. Deciding what it means is your job."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: isolating, releasing and killing are locked until the Defend phase. You can use the show commands now."


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Process:
    pid: int
    ppid: int
    name: str
    user: str = ""
    started: str = ""
    path: str = ""
    signer: str = ""
    cmdline: str = ""
    sha256: str = ""
    connections: List[dict] = field(default_factory=list)
    files: str = ""
    running: bool = True
    ended: str = ""
    restarted_by: Optional[int] = None
    protected: bool = False
    needed: bool = False  # the service this machine exists to run

    def label(self) -> str:
        return f"{self.name} ({self.pid})"


@dataclass
class Machine:
    name: str
    ip: str
    os: str = ""
    role: str = ""
    user: str = ""
    isolated: bool = False
    processes: List[Process] = field(default_factory=list)
    killed: List[str] = field(default_factory=list)

    def process(self, pid: int) -> Optional[Process]:
        return next((p for p in self.processes if p.pid == pid), None)

    def runs(self, path: str) -> bool:
        return any(p.running and p.path.lower() == path.lower() for p in self.processes)


@dataclass
class Alert:
    id: str
    time: str
    host: str
    severity: str
    title: str
    detail: str = ""
    pid: Optional[int] = None


def _int(value, low: int = 0) -> bool:
    return type(value) is int and low <= value <= MAX_PID


class Endpoints:
    def __init__(self, now: str, hosts: List[Machine], alerts: List[Alert], followups: List[dict]):
        self.now = now
        self.hosts = hosts
        self.alerts = alerts
        self.followups_revealed = False
        self._followups = followups

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "Endpoints":
        if not isinstance(spec, dict):
            raise ValueError("the edr section must be a set of named parts")
        raw_hosts = spec.get("hosts")
        if not isinstance(raw_hosts, list) or not raw_hosts:
            raise ValueError("the edr section needs at least one machine")
        if len(raw_hosts) > MAX_HOSTS:
            raise ValueError(f"the edr section has too many machines (at most {MAX_HOSTS})")
        hosts: List[Machine] = []
        for raw in raw_hosts:
            hosts.append(cls._machine(raw, {h.name.lower() for h in hosts}))
        self = cls(_text(spec.get("now"), 30), hosts, [], [])
        raw_alerts = spec.get("alerts", [])
        if not isinstance(raw_alerts, list) or len(raw_alerts) > MAX_ALERTS:
            raise ValueError(f"the edr alerts must be a list of at most {MAX_ALERTS}")
        seen: set = set()
        self.alerts = [self._alert(raw, seen) for raw in raw_alerts]
        raw_followups = spec.get("followups", [])
        if not isinstance(raw_followups, list) or len(raw_followups) > MAX_FOLLOWUPS:
            raise ValueError(f"the edr follow-up list must hold at most {MAX_FOLLOWUPS} entries")
        for raw in raw_followups:
            when = raw.get("when") if isinstance(raw, dict) else None
            if not isinstance(when, dict) or not 1 <= len(when) <= len(CONDITIONS) \
                    or not all(self._condition_ok(kind, value) for kind, value in when.items()):
                raise ValueError("an edr follow-up needs conditions this section can check")
            self._followups.append({"when": dict(when), "alert": self._alert(raw.get("alert"), seen)})
        return self

    @staticmethod
    def _machine(raw, taken: set) -> Machine:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("every edr machine needs a name made of letters, digits, dots and dashes")
        name = raw["name"]
        if name.lower() in taken:
            raise ValueError(f"the edr machine name '{name}' is used more than once")
        if _ip(raw.get("ip")) is None:
            raise ValueError(f"edr machine '{name}' needs a valid address")
        raw_processes = raw.get("processes", [])
        if not isinstance(raw_processes, list):
            raise ValueError(f"edr machine '{name}': processes must be a list")
        if len(raw_processes) > MAX_PROCESSES:
            raise ValueError(f"edr machine '{name}' has too many processes (at most {MAX_PROCESSES})")
        processes: List[Process] = []
        for item in raw_processes:
            if not isinstance(item, dict) or not _int(item.get("pid"), 1) or not _int(item.get("ppid", 0)):
                raise ValueError(f"edr machine '{name}': every process needs a whole-number process id and parent id")
            if any(p.pid == item["pid"] for p in processes):
                raise ValueError(f"edr machine '{name}': process id {item['pid']} is used more than once")
            connections = item.get("connections", [])
            if not isinstance(connections, list) or len(connections) > MAX_CONNECTIONS:
                raise ValueError(f"edr machine '{name}': connections must be a list of at most {MAX_CONNECTIONS}")
            links = []
            for link in connections:
                if not isinstance(link, dict) or _ip(link.get("dst")) is None or not _int(link.get("port"), 1) \
                        or link["port"] > 65535:
                    raise ValueError(f"edr machine '{name}': every connection needs a destination address and a port")
                links.append({"dst": link["dst"], "port": link["port"], "sent": _text(link.get("sent"), 20),
                              "received": _text(link.get("received"), 20)})
            restarted_by = item.get("restarted_by")
            if restarted_by is not None and not _int(restarted_by, 1):
                raise ValueError(f"edr machine '{name}': restarted_by must be a process id on the same machine")
            processes.append(Process(
                pid=item["pid"], ppid=item.get("ppid", 0), name=_text(item.get("name"), 60) or "(unnamed)",
                user=_text(item.get("user"), 40), started=_text(item.get("started"), 30), path=_text(item.get("path"), 200),
                signer=_text(item.get("signer"), 80), cmdline=_text(item.get("cmdline"), 400),
                sha256=_text(item.get("sha256"), 64), connections=links, files=_text(item.get("files"), 400),
                running=item.get("running", True) is not False, ended=_text(item.get("ended"), 30),
                restarted_by=restarted_by, protected=item.get("protected") is True, needed=item.get("needed") is True,
            ))
        pids = {p.pid for p in processes}
        if any(p.restarted_by is not None and p.restarted_by not in pids for p in processes):
            raise ValueError(f"edr machine '{name}': restarted_by must be a process id on the same machine")
        return Machine(name=name, ip=raw["ip"], os=_text(raw.get("os"), 60), role=_text(raw.get("role"), 80),
                       user=_text(raw.get("user"), 40), isolated=raw.get("isolated") is True, processes=processes)

    def _alert(self, raw, seen: set) -> Alert:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not ALERT_ID_RE.fullmatch(raw["id"]):
            raise ValueError("every edr alert needs an id made of letters, digits and dashes")
        alert_id = raw["id"].upper()
        if alert_id in seen:
            raise ValueError(f"the edr alert id '{alert_id}' is used more than once")
        seen.add(alert_id)
        if not isinstance(raw.get("host"), str) or self.host(raw["host"]) is None:
            raise ValueError(f"edr alert '{alert_id}' names a machine that is not in the section")
        if raw.get("severity") not in SEVERITIES:
            raise ValueError(f"edr alert '{alert_id}': severity must be one of {', '.join(SEVERITIES)}")
        pid = raw.get("pid")
        return Alert(id=alert_id, time=_text(raw.get("time"), 30), host=self.host(raw["host"]).name, severity=raw["severity"],
                     title=_text(raw.get("title"), 100), detail=_text(raw.get("detail"), 600), pid=pid if _int(pid, 1) else None)

    # ---- lookups ----------------------------------------------------------------------

    def host(self, name) -> Optional[Machine]:
        if not isinstance(name, str):
            return None
        return next((h for h in self.hosts if h.name.lower() == name.lower()), None)

    def _condition_ok(self, kind, value) -> bool:
        if kind in ("host_online", "host_isolated"):  # one machine, or a list of machines that must all be so
            names = value if isinstance(value, list) else [value]
            return bool(names) and all(self.host(name) is not None for name in names)
        return kind in ("process_running", "process_stopped") and self._program_ok(value)

    def _holds(self, kind, value) -> bool:
        if kind in ("host_online", "host_isolated"):
            names = value if isinstance(value, list) else [value]
            return all(self.host(name).isolated == (kind == "host_isolated") for name in names)
        return self.host(value[0]).runs(value[1]) == (kind == "process_running")

    def _program_ok(self, entry) -> bool:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2 or not isinstance(entry[1], str):
            return False
        machine = self.host(entry[0])
        return machine is not None and any(p.path and p.path.lower() == entry[1].lower() for p in machine.processes)

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name: str, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name == "processes_stopped":
            return all(self._program_ok(entry) for entry in value)
        return all(self.host(entry) is not None for entry in value)

    def check(self, name: str, value) -> Optional[bool]:
        """Whether a containment check is met. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "hosts_isolated":
            return all(self.host(entry).isolated for entry in value)
        if name == "hosts_kept_online":  # on the network, and still running what the machine is there to run
            return not any(m.isolated or any(p.needed and not p.running for p in m.processes) for m in map(self.host, value))
        return not any(self.host(machine).runs(path) for machine, path in value)

    def reveal_followups(self) -> int:
        """Add the alerts that follow from the state the student left. Happens once."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        added = 0
        for item in self._followups:
            if all(self._holds(kind, value) for kind, value in item["when"].items()):
                self.alerts.append(item["alert"])
                added += 1
        return added

    def snapshot(self) -> List[dict]:
        return [{"host": h.name, "isolated": h.isolated, "killed": ", ".join(h.killed)} for h in self.hosts]


# ---- the console ---------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    """Columns padded to their widest cell. The last column is free text and is not padded."""
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _machine(endpoints: Endpoints, name: str) -> Machine:
    machine = endpoints.host(name)
    if machine is None:
        raise _Mistake(f"Error: no machine named '{name[:40]}'. Use a name from 'show hosts'.")
    return machine


def _process(machine: Machine, text: str) -> Process:
    if not digits(text) or len(text) > 7:
        raise _Mistake(f"Error: '{text[:20]}' is not a process id. Use the number in the PID column of 'show processes'.")
    process = machine.process(int(text))
    if process is None:
        raise _Mistake(f"Error: no process {int(text)} on {machine.name}")
    return process


def _show_hosts(endpoints: Endpoints) -> ToolResult:
    counts = {h.name: sum(1 for a in endpoints.alerts if a.host == h.name) for h in endpoints.hosts}
    rows = [
        (h.name, h.ip, "isolated" if h.isolated else "online", str(counts[h.name]), h.user or "-", h.os or "-", h.role)
        for h in endpoints.hosts
    ]
    text = _table(("HOST", "ADDRESS", "STATE", "ALERTS", "USER", "SYSTEM", "ROLE"), rows)
    return ToolResult(True, clip(text), count=len(rows))


def _show_alerts(endpoints: Endpoints, machine: Optional[Machine]) -> ToolResult:
    alerts = [a for a in endpoints.alerts if machine is None or a.host == machine.name]
    if not alerts:
        return ToolResult(True, "No alerts" + (f" on {machine.name}." if machine else "."))
    alerts.sort(key=lambda a: a.time, reverse=True)
    rows = [(a.id, a.time, a.severity, a.host, a.title) for a in alerts]
    return ToolResult(True, clip(_table(("ID", "TIME", "SEVERITY", "HOST", "TITLE"), rows)), count=len(rows))


def _show_alert(endpoints: Endpoints, text: str) -> ToolResult:
    alert = next((a for a in endpoints.alerts if a.id == text.upper()), None)
    if alert is None:
        raise _Mistake(f"Error: no alert with id {text[:20]}")
    lines = [f"Alert {alert.id} ({alert.severity})", f"  Time:     {alert.time}", f"  Machine:  {alert.host}",
             f"  Title:    {alert.title}"]
    if alert.pid is not None:
        process = endpoints.host(alert.host).process(alert.pid)
        lines.append(f"  Process:  process {alert.pid}" + (f" ({process.name})" if process else ""))
    lines.append(f"  Detail:   {alert.detail or '(none)'}")
    return ToolResult(True, "\n".join(lines), count=1)


def _show_processes(machine: Machine, everything: bool) -> ToolResult:
    processes = sorted((p for p in machine.processes if everything or p.running), key=lambda p: p.pid)
    if not processes:
        return ToolResult(True, f"No processes recorded on {machine.name}.")
    rows = [(str(p.pid), str(p.ppid), p.user or "-", p.started or "-", "running" if p.running else "exited", p.name)
            for p in processes]
    return ToolResult(True, clip(_table(("PID", "PPID", "USER", "STARTED", "STATE", "NAME"), rows)), count=len(rows))


def _parents(machine: Machine, process: Process) -> str:
    chain, seen, current = [], {process.pid}, process
    while current.ppid and len(chain) < 20:
        parent = machine.process(current.ppid)
        if parent is None:
            chain.append(f"({current.ppid}: not recorded)")
            break
        if parent.pid in seen:
            break
        seen.add(parent.pid)
        chain.append(parent.label() + ("" if parent.running else ", exited"))
        current = parent
    return " < ".join(chain) or "(none)"


def _show_process(machine: Machine, process: Process) -> ToolResult:
    state = "running" if process.running else "exited" + (f" at {process.ended}" if process.ended else "")
    lines = [
        f"Process {process.pid} on {machine.name}: {process.name} ({state})",
        f"  File:        {process.path or '(none)'}",
        f"  Signed by:   {process.signer or '(not signed)'}",
        f"  SHA-256:     {process.sha256 or '(not recorded)'}",
        f"  User:        {process.user or '-'}",
        f"  Started:     {process.started or '-'}",
        f"  Command:     {process.cmdline or '(none)'}",
        f"  Parents:     {_parents(machine, process)}",
    ]
    if process.connections:
        lines.append("  Network:" + ("     (blocked by isolation)" if machine.isolated else ""))
        lines.extend(f"    {_link(link)}" for link in process.connections)
    else:
        lines.append("  Network:     (no connections recorded)")
    lines.append(f"  Files:       {process.files or '(no file activity recorded)'}")
    return ToolResult(True, "\n".join(lines), count=1)


def _link(link: dict) -> str:
    amounts = ", ".join(f"{label} {link[label]}" for label in ("sent", "received") if link.get(label))
    return f"{link['dst']}:{link['port']}" + (f"   {amounts}" if amounts else "")


def _show_connections(machine: Machine) -> ToolResult:
    rows = [
        (str(p.pid), p.name, f"{link['dst']}:{link['port']}", link.get("sent") or "-", link.get("received") or "-",
         "blocked by isolation" if machine.isolated else "")
        for p in sorted(machine.processes, key=lambda p: p.pid) if p.running for link in p.connections
    ]
    if not rows:
        return ToolResult(True, f"No network connections recorded on {machine.name}.")
    text = _table(("PID", "NAME", "DESTINATION", "SENT", "RECEIVED", ""), rows)
    return ToolResult(True, clip(text), count=len(rows))


def _kill(endpoints: Endpoints, machine: Machine, process: Process) -> ToolResult:
    if not process.running:
        raise _Mistake(f"Error: process {process.pid} ({process.name}) is not running")
    if process.protected:
        raise _Mistake(f"Error: access denied. {process.label()} is a protected system process.")
    process.running = False
    process.ended = endpoints.now
    machine.killed.append(process.label())
    launcher = machine.process(process.restarted_by) if process.restarted_by is not None else None
    if launcher is not None and launcher.running:
        # The launcher starts it again. Nothing on the screen says so: the student finds out by looking.
        machine.processes.append(replace(
            process, pid=max(p.pid for p in machine.processes) + 4, ppid=launcher.pid, started=endpoints.now,
            running=True, ended="", connections=[dict(link) for link in process.connections],
        ))
    return ToolResult(True, f"Process {process.pid} ({process.name}) on {machine.name} was terminated.", count=1,
                      delta={"killed_process": f"{machine.name}:{process.pid} {process.name}"})


def _isolate(machine: Machine, isolate: bool) -> ToolResult:
    if machine.isolated == isolate:
        raise _Mistake(f"Error: {machine.name} is {'already isolated' if isolate else 'not isolated'}")
    machine.isolated = isolate
    if isolate:
        return ToolResult(True, f"{machine.name} is isolated from the network. The agent is still connected to this console.",
                          count=1, delta={"isolated_host": machine.name})
    return ToolResult(True, f"{machine.name} is back on the network.", count=1, delta={"released_host": machine.name})


def run_edr(text: str, endpoints: Endpoints, changes_allowed: bool) -> ToolResult:
    """Run one EDR console command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        head = tuple(words[:2])
        if head == ("show", "hosts") and len(words) == 2:
            return _show_hosts(endpoints)
        if head == ("show", "alerts") and len(words) in (2, 3):
            return _show_alerts(endpoints, _machine(endpoints, parts[2]) if len(words) == 3 else None)
        if head == ("show", "alert"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show alert <id>")
            return _show_alert(endpoints, parts[2])
        if head == ("show", "processes"):
            if len(words) not in (3, 4) or (len(words) == 4 and words[3] != "all"):
                raise _Mistake("Error: Usage: show processes <host> [all]")
            return _show_processes(_machine(endpoints, parts[2]), len(words) == 4)
        if head == ("show", "process"):
            if len(words) != 4:
                raise _Mistake("Error: Usage: show process <host> <pid>")
            machine = _machine(endpoints, parts[2])
            return _show_process(machine, _process(machine, parts[3]))
        if head == ("show", "connections"):
            if len(words) != 3:
                raise _Mistake("Error: Usage: show connections <host>")
            return _show_connections(_machine(endpoints, parts[2]))
        if head in (("isolate", "host"), ("release", "host")):
            if len(words) != 3:
                raise _Mistake(f"Error: Usage: {words[0]} host <host>")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _isolate(_machine(endpoints, parts[2]), words[0] == "isolate")
        if head == ("kill", "process"):
            if len(words) != 4:
                raise _Mistake("Error: Usage: kill process <host> <pid>")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            machine = _machine(endpoints, parts[2])
            return _kill(endpoints, machine, _process(machine, parts[3]))
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
