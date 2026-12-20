"""World state for a simulated exercise.

Holds the events the simulated tools read, plus the things a student can change
(blocked IPs, account status, active sessions). Everything here is deterministic:
the same actions always produce the same result, so sessions can be compared fairly.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import csv
import ipaddress
import json

from core.lab.agent import CHECKS as AGENT_CHECKS
from core.lab.agent import AgentConsole
from core.lab.alerts import CHECKS as ALERT_CHECKS
from core.lab.alerts import TUNING_CHECKS
from core.lab.alerts import AlertQueue
from core.lab.apps import CHECKS as APPS_CHECKS
from core.lab.apps import AppsConsole
from core.lab.attack import CHECKS as ATTACK_CHECKS
from core.lab.attack import AttackBoard
from core.lab.backup import CHECKS as BACKUP_CHECKS
from core.lab.backup import Backups
from core.lab.directory import CHECKS as DIRECTORY_CHECKS
from core.lab.directory import Directory
from core.lab.edr import CHECKS as EDR_CHECKS
from core.lab.edr import Endpoints
from core.lab.mail import CHECKS as MAIL_CHECKS
from core.lab.mail import Mailbox
from core.lab.mdm import CHECKS as MDM_CHECKS
from core.lab.mdm import DeviceManager
from core.lab.netconfig import CHECKS as NETCONFIG_CHECKS
from core.lab.netconfig import NetConfig
from core.lab.network import Network, _net, port_range
from core.lab.patch import CHECKS as PATCH_CHECKS
from core.lab.patch import PatchManager
from core.lab.payments import CHECKS as PAYMENTS_CHECKS
from core.lab.payments import PaymentsConsole
from core.lab.pcap import Capture
from core.lab.tickets import CHECKS as TICKET_CHECKS
from core.lab.tickets import TicketQueue
from core.lab.timeline import CHECKS as TIMELINE_CHECKS
from core.lab.timeline import Timeline
from core.lab.vuln import CHECKS as VULN_CHECKS
from core.lab.vuln import VulnReport

LEGACY_CHECKS = ("blocked_ips_include", "accounts_disabled", "sessions_killed")  # the response console's
FLOW_CHECKS = ("exposure_closed", "needed_connections_kept")

EVENT_COLUMNS = ["timestamp", "index", "src_ip", "user", "host", "uri", "action", "status", "bytes", "user_agent"]

HELP_TEXT = (
    "Available commands:\n"
    "  block ip <address>      unblock ip <address>\n"
    "  disable user <name>     enable user <name>\n"
    "  kill sessions <name>\n"
    "  show blocked            show user <name>        show sessions\n"
    "  help"
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."


@dataclass
class ActionResult:
    ok: bool
    message: str
    delta: Dict[str, Any] = field(default_factory=dict)


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def valid_flow(flow) -> bool:
    """Connections to check: [protocol, source, destination, port].

    The protocol is tcp, udp or any. Source and destination are an address, a network or any.
    The port is a number, a range such as "8000-8100", or any.
    """
    if not isinstance(flow, (list, tuple)) or len(flow) != 4 or flow[0] not in ("tcp", "udp", "any"):
        return False
    port = flow[3]
    if type(port) is int:
        port = str(port)
    return (
        isinstance(flow[1], str) and _net(flow[1]) is not None and isinstance(flow[2], str) and _net(flow[2]) is not None
        and isinstance(port, str) and port_range(port) is not None
    )


class World:
    def __init__(self, events, accounts, sessions, blocked_ips, followups, network: Optional[Network] = None,
                 edr: Optional[Endpoints] = None, mail: Optional[Mailbox] = None,
                 capture: Optional[Capture] = None, vulns: Optional[VulnReport] = None,
                 attack: Optional[AttackBoard] = None, timeline: Optional[Timeline] = None,
                 directory: Optional[Directory] = None, tickets: Optional[TicketQueue] = None,
                 netconfig: Optional[NetConfig] = None, backup: Optional[Backups] = None,
                 patch: Optional[PatchManager] = None, mdm: Optional[DeviceManager] = None,
                 alerts: Optional[AlertQueue] = None, agents: Optional[AgentConsole] = None,
                 apps: Optional[AppsConsole] = None, payments: Optional[PaymentsConsole] = None):
        self.payments = payments  # only worlds for the payments console have one
        self.apps = apps  # only worlds for the connected apps console have one
        self.alerts = alerts  # only worlds for the alert queue have one
        self.agents = agents  # only worlds for the AI agent console have one
        self.patch = patch  # only worlds for the patch manager have one
        self.mdm = mdm  # only worlds for the MDM console have one
        self.netconfig = netconfig  # only worlds for the network configuration console have one
        self.backup = backup  # only worlds for the backup console have one
        self.directory = directory  # only worlds for the directory console have one
        self.tickets = tickets  # only worlds for the ticket queue have one
        self.attack = attack  # only worlds for the ATT&CK mapping board have one
        self.timeline = timeline  # only worlds for the timeline builder have one
        self.capture = capture  # only worlds for the packet viewer have one
        self.vulns = vulns  # only worlds for the vulnerability report have one
        self.network = network  # only worlds for the scanner and the firewall console have one
        self.edr = edr  # only worlds for the EDR console have one
        self.mail = mail  # only worlds for the mail console have one
        self.events: List[Dict[str, str]] = events
        self.accounts: Dict[str, Dict[str, bool]] = accounts
        self.sessions: List[Dict[str, Any]] = sessions
        self.blocked_ips: Set[str] = set(blocked_ips)
        self.followups_revealed: bool = False
        self._followups: List[Dict[str, str]] = followups

    @classmethod
    def load(cls, world_dir: Path) -> "World":
        world_dir = Path(world_dir)
        spec = json.loads((world_dir / "world.json").read_text(encoding="utf-8"))
        with (world_dir / spec["events_file"]).open(newline="", encoding="utf-8") as f:
            events = [{col: str(row.get(col, "") or "") for col in EVENT_COLUMNS} for row in csv.DictReader(f)]
        events.sort(key=lambda e: e["timestamp"])
        world = cls(
            events=events,
            accounts={name: dict(info) for name, info in spec.get("accounts", {}).items()},
            sessions=[dict(s) for s in spec.get("sessions", [])],
            blocked_ips=spec.get("blocked_ips", []),
            followups=[dict(e) for e in spec.get("followups", [])],
            network=Network.from_spec(spec["network"]) if "network" in spec else None,
            edr=Endpoints.from_spec(spec["edr"]) if "edr" in spec else None,
            mail=Mailbox.from_spec(spec["mail"]) if "mail" in spec else None,
            capture=Capture.from_spec(spec["capture"]) if "capture" in spec else None,
            vulns=VulnReport.from_spec(spec["vulns"]) if "vulns" in spec else None,
            attack=AttackBoard.from_spec(spec["attack"]) if "attack" in spec else None,
            timeline=Timeline.from_spec(spec["timeline"]) if "timeline" in spec else None,
            directory=Directory.from_spec(spec["directory"]) if "directory" in spec else None,
            tickets=TicketQueue.from_spec(spec["tickets"]) if "tickets" in spec else None,
            netconfig=NetConfig.from_spec(spec["netconfig"]) if "netconfig" in spec else None,
            backup=Backups.from_spec(spec["backup"]) if "backup" in spec else None,
            patch=PatchManager.from_spec(spec["patch"]) if "patch" in spec else None,
            mdm=DeviceManager.from_spec(spec["mdm"]) if "mdm" in spec else None,
            alerts=AlertQueue.from_spec(spec["alerts"]) if "alerts" in spec else None,
            agents=AgentConsole.from_spec(spec["agents"]) if "agents" in spec else None,
            apps=AppsConsole.from_spec(spec["apps"]) if "apps" in spec else None,
            payments=PaymentsConsole.from_spec(spec["payments"]) if "payments" in spec else None,
        )
        # A reply on a ticket can depend on any tool's state, so the whole world has to be able to read its conditions.
        for name, value in (world.tickets.conditions() if world.tickets is not None else []):
            if not world.can_check(name, value):
                raise ValueError(f"tickets: a follow-up depends on the check '{name[:40]}', which this world cannot read")
        for name, value in (world.alerts.conditions() if world.alerts is not None else []):
            if not world.can_check(name, value):
                raise ValueError(f"alerts: a follow-up depends on the check '{name[:40]}', which this world cannot read")
        for name, value in (world.apps.conditions() if world.apps is not None else []):
            if not world.can_check(name, value):
                raise ValueError(f"apps: a follow-up depends on the check '{name[:40]}', which this world cannot read")
        for name, value in (world.payments.conditions() if world.payments is not None else []):
            if not world.can_check(name, value):
                raise ValueError(f"payments: a follow-up depends on the check '{name[:40]}', which this world cannot read")
        return world

    # ---- response actions -------------------------------------------------

    def run_action(self, command: str) -> ActionResult:
        parts = (command or "").strip().split()
        words = [p.lower() for p in parts]
        if not words:
            return ActionResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ActionResult(True, HELP_TEXT)
        if words == ["show", "blocked"]:
            listing = ", ".join(sorted(self.blocked_ips)) or "(none)"
            return ActionResult(True, f"Blocked addresses: {listing}")
        if words == ["show", "sessions"]:
            active = [f"{s['user']} from {s['src_ip']}" for s in self.sessions if s.get("active")]
            return ActionResult(True, "Active sessions: " + (", ".join(active) or "(none)"))
        if len(parts) != 3:
            return ActionResult(False, UNKNOWN_COMMAND)

        verb, noun, target = words[0], words[1], parts[2]
        if (verb, noun) == ("block", "ip"):
            if not _is_ipv4(target):
                return ActionResult(False, f"Error: '{target}' is not a valid IPv4 address")
            self.blocked_ips.add(target)
            return ActionResult(True, f"Blocked {target} at the perimeter.", {"blocked_ip": target})
        if (verb, noun) == ("unblock", "ip"):
            if target not in self.blocked_ips:
                return ActionResult(False, f"Error: {target} is not blocked")
            self.blocked_ips.discard(target)
            return ActionResult(True, f"Unblocked {target}.", {"unblocked_ip": target})

        user_commands = {("disable", "user"), ("enable", "user"), ("kill", "sessions"), ("show", "user")}
        if (verb, noun) not in user_commands:
            return ActionResult(False, UNKNOWN_COMMAND)
        user = target.lower()
        if user not in self.accounts:
            return ActionResult(False, f"Error: no such user '{target}'")
        if (verb, noun) == ("disable", "user"):
            self.accounts[user]["enabled"] = False
            return ActionResult(True, f"Account {user} disabled.", {"disabled_user": user})
        if (verb, noun) == ("enable", "user"):
            self.accounts[user]["enabled"] = True
            return ActionResult(True, f"Account {user} enabled.", {"enabled_user": user})
        if (verb, noun) == ("kill", "sessions"):
            killed = 0
            for s in self.sessions:
                if s["user"] == user and s.get("active"):
                    s["active"] = False
                    killed += 1
            return ActionResult(True, f"Terminated {killed} active session(s) for {user}.", {"killed_sessions": user, "count": killed})
        info = self.accounts[user]
        active = sum(1 for s in self.sessions if s["user"] == user and s.get("active"))
        return ActionResult(
            True,
            f"User {user}: {'enabled' if info.get('enabled') else 'disabled'}, "
            f"MFA {'on' if info.get('mfa') else 'off'}, {active} active session(s)",
        )

    # ---- what happens after the student's containment ----------------------

    def reveal_followups(self) -> int:
        """Append the attacker's next moves once. Their outcome depends on the current state."""
        # Replies on tickets are decided first, on the state the student left, before any other tool moves on.
        extra = self.tickets.reveal_followups(self._holds) if self.tickets is not None else 0
        extra += self.alerts.reveal_followups(self._holds) if self.alerts is not None else 0
        extra += self.apps.reveal_followups(self._holds) if self.apps is not None else 0
        extra += self.payments.reveal_followups(self._holds) if self.payments is not None else 0
        extra += sum(section.reveal_followups()
                     for section in (self.edr, self.mail, self.vulns, self.attack, self.timeline, self.directory,
                                     self.netconfig, self.backup, self.patch, self.mdm, self.agents)
                     if section is not None)
        if self.followups_revealed:
            return extra
        self.followups_revealed = True
        for template in self._followups:
            event = {col: str(template.get(col, "")) for col in EVENT_COLUMNS}
            if event["src_ip"] in self.blocked_ips:
                event["status"] = "blocked"
            elif not self.accounts.get(event["user"], {}).get("enabled", True):
                event["status"] = "denied"
            else:
                event["status"] = "success"
            self.events.append(event)
        return len(self._followups) + extra

    # ---- evidence for the instructor ---------------------------------------

    def _has_active_session(self, user: str) -> bool:
        return any(s["user"] == user and s.get("active") for s in self.sessions)

    def _sections(self):
        return ((EDR_CHECKS, self.edr), (MAIL_CHECKS, self.mail), (VULN_CHECKS, self.vulns), (ATTACK_CHECKS, self.attack),
                (TIMELINE_CHECKS, self.timeline), (DIRECTORY_CHECKS, self.directory), (TICKET_CHECKS, self.tickets),
                (NETCONFIG_CHECKS, self.netconfig), (BACKUP_CHECKS, self.backup), (PATCH_CHECKS, self.patch),
                (MDM_CHECKS, self.mdm), (ALERT_CHECKS + TUNING_CHECKS, self.alerts), (AGENT_CHECKS, self.agents),
                (APPS_CHECKS, self.apps), (PAYMENTS_CHECKS, self.payments))

    def can_check(self, name, value) -> bool:
        """Whether this world can read the check: it knows the name, and the value names only things the world has."""
        if name in LEGACY_CHECKS:
            return isinstance(value, list) and bool(value) and all(isinstance(entry, str) for entry in value)
        if name in FLOW_CHECKS:
            return self.network is not None and isinstance(value, list) and bool(value) and all(valid_flow(f) for f in value)
        return any(name in names and section is not None and section.valid_check(name, value) for names, section in self._sections())

    def _holds(self, name, value) -> bool:
        return self.check_state({name: value}).get(name) is True

    def check_state(self, check: Dict[str, List[str]] | None) -> Dict[str, bool]:
        check = check or {}
        result: Dict[str, bool] = {}
        if "blocked_ips_include" in check:
            result["blocked_ips_include"] = all(ip in self.blocked_ips for ip in check["blocked_ips_include"])
        if "accounts_disabled" in check:
            result["accounts_disabled"] = all(
                not self.accounts.get(u, {}).get("enabled", True) for u in check["accounts_disabled"]
            )
        if "sessions_killed" in check:
            result["sessions_killed"] = all(not self._has_active_session(u) for u in check["sessions_killed"])
        # Firewall exercises: each entry is [protocol, source, destination, port]. "Closed" means nothing in the
        # entry gets through, so an entry can name a whole network. "Kept" entries name single connections.
        if "exposure_closed" in check:
            result["exposure_closed"] = all(self._flow_allowed(f) is False for f in check["exposure_closed"])
        if "needed_connections_kept" in check:
            result["needed_connections_kept"] = all(self._flow_allowed(f) is True for f in check["needed_connections_kept"])
        # EDR and mail exercises: the section that holds the state answers. A check it cannot read is not met.
        for names, section in self._sections():
            for name in names:
                if name in check:
                    result[name] = section is not None and section.check(name, check[name]) is True
        return result

    def _flow_allowed(self, flow) -> Optional[bool]:
        """Whether the firewall lets any of these connections through. None when the entry cannot be read."""
        if self.network is None or not valid_flow(flow):
            return None
        proto, src, dst, port = flow
        return self.network.any_allowed(proto, src, dst, str(port))

    def snapshot(self) -> Dict[str, Any]:
        snap = {
            "blocked_ips": sorted(self.blocked_ips),
            "disabled_accounts": sorted(u for u, info in self.accounts.items() if not info.get("enabled", True)),
            "active_sessions": [
                {"user": s["user"], "src_ip": s["src_ip"]} for s in self.sessions if s.get("active")
            ],
        }
        if self.network is not None:
            snap["firewall_rules"] = self.network.snapshot()
        if self.edr is not None:
            snap["edr_hosts"] = self.edr.snapshot()
        if self.mail is not None:
            snap["mail_state"] = self.mail.snapshot()
        if self.vulns is not None:
            snap["vuln_triage"] = self.vulns.snapshot()
        if self.attack is not None:
            snap["attack_map"] = self.attack.snapshot()
        if self.timeline is not None:
            built = self.timeline.snapshot()
            snap["timeline_entries"], snap["timeline_clocks"] = built["entries"], built["clocks"]
        if self.directory is not None:
            snap["directory_changes"] = self.directory.snapshot()
        if self.tickets is not None:
            snap["ticket_state"] = self.tickets.snapshot()
        if self.netconfig is not None:
            snap["network_changes"] = self.netconfig.snapshot()
        if self.backup is not None:
            snap["backup_changes"] = self.backup.snapshot()
        if self.patch is not None:
            snap["patch_changes"] = self.patch.snapshot()
        if self.mdm is not None:
            snap["device_changes"] = self.mdm.snapshot()
        if self.alerts is not None:
            snap["alert_decisions"] = self.alerts.snapshot()
            if self.alerts.tuning:  # only a world that says which rules can be tuned has these
                built = self.alerts.tuning_snapshot()
                snap["rule_settings"], snap["rule_trials"] = built["settings"], built["trials"]
        if self.agents is not None:
            built = self.agents.snapshot()
            snap["agent_marks"], snap["agent_settings"] = built["marks"], built["settings"]
            snap["agent_keys"], snap["agent_preserved"] = built["keys"], built["preserved"]
        if self.apps is not None:
            built = self.apps.snapshot()
            snap["app_marks"], snap["app_settings"], snap["app_preserved"] = built["marks"], built["settings"], built["preserved"]
        if self.payments is not None:
            built = self.payments.snapshot()
            snap["payment_groups"], snap["payment_holds"], snap["payee_changes"] = built["groups"], built["holds"], built["payees"]
        return snap
