"""A simulated network with one firewall, and the firewall console students use.

The network is plain data from the world file: zones, hosts with the services
they listen on, and an ordered list of firewall rules. Rules are checked top to
bottom and the first enabled match decides; traffic that matches nothing is
denied. Traffic between two addresses in the same zone never reaches the
firewall. Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import re

MAX_RULES = 50
MAX_ZONES = 20
MAX_HOSTS = 300
MAX_SERVICES = 60  # per host
MAX_SOURCES = 20  # per rule
MAX_OUTPUT_CHARS = 20000
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")  # host, zone and scanner names
MAX_COMMENT = 80
MAX_COMMAND_CHARS = 400
PROTOS = ("tcp", "udp")
PORT_HELP = "a port must be a number from 1 to 65535, a range such as 8000-8100, or any"

HELP_TEXT = (
    "Firewall console commands:\n"
    "  show rules                 every rule, in the order it is checked\n"
    "  show rule <id>             who added a rule, when, and what has used it\n"
    "  show zones                 the networks this firewall separates\n"
    "  test <tcp|udp> from <ip> to <ip> port <n>\n"
    "                             which rule decides one connection\n"
    "  add rule <allow|deny> <tcp|udp|any> from <src> to <dst> port <n|a-b|any>\n"
    "           [before <id>] [comment <text>]\n"
    "  delete rule <id>           disable rule <id>           enable rule <id>\n"
    "  help\n"
    "<src> and <dst> are an address (10.1.2.3), a network (10.1.0.0/16) or any.\n"
    "Rules are checked top to bottom. The first match wins."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = "Error: the rules are read-only until the Defend phase. You can use show and test now."
USAGE_ADD = (
    "Usage: add rule <allow|deny> <tcp|udp|any> from <src> to <dst> port <n|a-b|any> [before <id>] [comment <text>]"
)
USAGE_TEST = "Usage: test <tcp|udp> from <ip> to <ip> port <n>"


@dataclass
class ToolResult:
    """What a simulated tool gives back: the text for the screen, and what changed."""
    ok: bool
    text: str
    count: int = 0
    delta: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Rule:
    id: int
    action: str  # "allow" | "deny"
    proto: str  # "tcp" | "udp" | "any"
    src: str  # "any", an address or a network
    dst: str
    port: str  # "any", "443" or "8000-8100"
    enabled: bool = True
    comment: str = ""
    added: str = ""
    added_by: str = ""
    hits: int = 0
    last_hit: str = ""
    top_sources: List[dict] = field(default_factory=list)

    def text(self) -> str:
        return f"{self.action} {self.proto} from {self.src} to {self.dst} port {self.port}"


@dataclass
class Host:
    name: str
    ip: str
    services: List[dict] = field(default_factory=list)  # {"port", "service", "version"}


@dataclass
class Decision:
    allowed: bool
    rule: Optional[Rule]
    reason: str


class _Mistake(Exception):
    """A mistake in what the student typed. The message is shown as-is."""


# ---- small parsers ---------------------------------------------------------------------------

def _ip(text) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(text) if isinstance(text, str) else None
    except ValueError:
        return None


def _net(text) -> Optional[ipaddress.IPv4Network]:
    """'any', one address or a network, as a network. None when it is none of these."""
    if not isinstance(text, str):
        return None
    if text == "any":
        return ipaddress.IPv4Network("0.0.0.0/0")
    try:
        return ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        return None


def digits(text: str) -> bool:
    """Plain digits 0 to 9 only. str.isdigit also accepts characters such as superscripts."""
    return text.isascii() and text.isdigit()


def port_text(text: str) -> str:
    """A valid port or range as it is stored and shown: no leading zeros."""
    if text == "any":
        return text
    low, high = port_range(text)
    return str(low) if low == high else f"{low}-{high}"


def clip(text: str) -> str:
    """Keep tool output to a size a page can show."""
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    note = "\n... output cut short. Narrow the command to see the rest."
    return text[: MAX_OUTPUT_CHARS - len(note)].rsplit("\n", 1)[0] + note


def port_range(text) -> Optional[Tuple[int, int]]:
    """'any', '443' or '8000-8100' as (low, high). None when it is none of these."""
    if not isinstance(text, str):
        return None
    if text == "any":
        return 1, 65535
    low, dash, high = text.partition("-")
    if not digits(low) or (dash and not digits(high)) or len(text) > 11:
        return None
    a, b = int(low), int(high) if dash else int(low)
    return (a, b) if 1 <= a <= b <= 65535 else None


def _normal_address(text: str) -> Optional[str]:
    """The address as it will be stored and shown, or None when it is not valid."""
    text = text.lower()
    if text == "any":
        return text
    if _ip(text) is not None:
        return text
    if "/" in text and _net(text) is not None:
        return str(_net(text))
    return None


def _text(value, limit: int = 200) -> str:
    """Text that is safe to print in a console: no control or direction-changing characters."""
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value[: limit * 4] if ch.isprintable())[:limit]


def _name(value) -> bool:
    return isinstance(value, str) and NAME_RE.fullmatch(value) is not None


# ---- the network -----------------------------------------------------------------------------

class Network:
    def __init__(self, scanner: dict, zones: Dict[str, str], hosts: List[Host], rules: List[Rule]):
        self.scanner = scanner
        self.zones = zones
        self.hosts = hosts
        self.rules = rules
        self._zone_nets = {name: ipaddress.IPv4Network(cidr) for name, cidr in zones.items()}
        self._last_id = max((r.id for r in rules), default=0)  # a deleted rule's id is never reused
        self._match_cache: Dict[tuple, tuple] = {}

    @classmethod
    def from_spec(cls, spec) -> "Network":
        if not isinstance(spec, dict):
            raise ValueError("the network section must hold scanner, zones, hosts and rules")
        scanner = spec.get("scanner")
        if not isinstance(scanner, dict) or not _name(scanner.get("name")) or _ip(scanner.get("ip")) is None:
            raise ValueError("network: the scanner needs a plain name and a valid ip")
        zones = spec.get("zones", {})
        if not isinstance(zones, dict) or not 1 <= len(zones) <= MAX_ZONES:
            raise ValueError(f"network: between 1 and {MAX_ZONES} zones are needed, as name: network")
        nets = []
        for name, cidr in zones.items():
            if (not _name(name) or not isinstance(cidr, str) or "/" not in cidr or _net(cidr) is None
                    or _net(cidr).prefixlen < 8):
                raise ValueError(f"network: zone '{_text(name, 40)}' needs a plain name and a network such as 10.1.0.0/16")
            if any(_net(cidr).overlaps(other) for other in nets):
                raise ValueError(f"network: zone '{name}' overlaps another zone")
            nets.append(_net(cidr))
        if not any(_ip(scanner["ip"]) in net for net in nets):
            raise ValueError("network: the scanner must sit inside one of the zones")
        hosts = cls._hosts(spec.get("hosts", []))
        rules = cls._rules(spec.get("rules", []))
        return cls({"name": scanner["name"], "ip": scanner["ip"]},
                   {name: str(_net(cidr)) for name, cidr in zones.items()}, hosts, rules)

    @staticmethod
    def _hosts(raw) -> List[Host]:
        if not isinstance(raw, list) or len(raw) > MAX_HOSTS:
            raise ValueError(f"network: hosts must be a list of at most {MAX_HOSTS}")
        hosts, seen = [], set()
        for item in raw:
            name = item.get("name") if isinstance(item, dict) else None
            if not _name(name) or _ip(item.get("ip")) is None:
                raise ValueError(f"network: host '{_text(name, 40)}' needs a plain name and a valid ip")
            if item["ip"] in seen or name.lower() in seen:
                raise ValueError(f"network: host '{name}' or its address is listed twice")
            seen.update((item["ip"], name.lower()))
            services = item.get("services", [])
            if not isinstance(services, list) or len(services) > MAX_SERVICES:
                raise ValueError(f"network: host '{name}' needs a list of at most {MAX_SERVICES} services")
            clean = []
            for service in services:
                port = service.get("port") if isinstance(service, dict) else None
                if type(port) is not int or not 1 <= port <= 65535 or not _name(service.get("service")):
                    raise ValueError(f"network: host '{name}' has a service without a valid port and name")
                clean.append({"port": port, "service": service["service"][:30], "version": _text(service.get("version"), 60)})
            hosts.append(Host(name, item["ip"], sorted(clean, key=lambda s: s["port"])))
        return hosts

    @staticmethod
    def _rules(raw) -> List[Rule]:
        if not isinstance(raw, list) or len(raw) > MAX_RULES:
            raise ValueError(f"network: rules must be a list of at most {MAX_RULES}")
        rules, seen = [], set()
        for item in raw:
            rule_id = item.get("id") if isinstance(item, dict) else None
            if type(rule_id) is not int or not 1 <= rule_id <= 99999:
                raise ValueError("network: every rule needs a whole-number id")
            if rule_id in seen:
                raise ValueError(f"network: rule id {rule_id} is used twice")
            seen.add(rule_id)
            src, dst = item.get("src"), item.get("dst")
            sources = item.get("top_sources", [])
            good_sources = isinstance(sources, list) and len(sources) <= MAX_SOURCES and all(
                isinstance(s, dict) and _ip(s.get("src")) is not None and type(s.get("hits")) is int for s in sources)
            if (item.get("action") not in ("allow", "deny") or item.get("proto") not in PROTOS + ("any",)
                    or not isinstance(src, str) or _normal_address(src) is None
                    or not isinstance(dst, str) or _normal_address(dst) is None
                    or port_range(item.get("port")) is None or not isinstance(item.get("enabled", True), bool)
                    or type(item.get("hits", 0)) is not int or not good_sources):
                raise ValueError(f"network: rule {rule_id} is not valid")
            rules.append(Rule(
                id=rule_id, action=item["action"], proto=item["proto"], src=_normal_address(src),
                dst=_normal_address(dst), port=port_text(item["port"]), enabled=item.get("enabled", True),
                comment=_text(item.get("comment"), MAX_COMMENT), added=_text(item.get("added"), 40),
                added_by=_text(item.get("added_by"), 60), hits=item.get("hits", 0), last_hit=_text(item.get("last_hit"), 40),
                top_sources=[{"src": s["src"], "hits": s["hits"], "first": _text(s.get("first"), 40),
                              "last": _text(s.get("last"), 40)} for s in sources],
            ))
        return rules

    # ---- lookups -----------------------------------------------------------------------------

    def zone_of(self, ip: str) -> Optional[str]:
        address = _ip(ip)
        if address is None:
            return None
        for name, network in self._zone_nets.items():
            if address in network:
                return name
        return None

    def host(self, target: str) -> Optional[Host]:
        target = (target or "").lower()
        for host in self.hosts:
            if target in (host.ip, host.name.lower(), host.name.lower().split(".")[0]):
                return host
        return None

    def rule(self, rule_id: int) -> Optional[Rule]:
        return next((r for r in self.rules if r.id == rule_id), None)

    def _parts(self, rule: Rule) -> tuple:
        """The rule's networks and port range, parsed once per rule."""
        key = (rule.src, rule.dst, rule.port)
        if key not in self._match_cache:
            self._match_cache[key] = (_net(rule.src), _net(rule.dst), port_range(rule.port))
        return self._match_cache[key]

    def crosses_firewall(self, src: str, dst: str) -> bool:
        zone = self.zone_of(src)
        return zone is None or zone != self.zone_of(dst)

    def decide(self, proto: str, src: str, dst: str, port: int) -> Decision:
        """Whether one connection is allowed, and the rule that decided."""
        if not self.crosses_firewall(src, dst):
            return Decision(True, None, "both addresses are on the same network, so the firewall is not in the path")
        source, target = _ip(src), _ip(dst)
        for rule in self.rules:
            if not rule.enabled or rule.proto not in ("any", proto):
                continue
            src_net, dst_net, (low, high) = self._parts(rule)
            if source in src_net and target in dst_net and low <= port <= high:
                return Decision(rule.action == "allow", rule, f"rule {rule.id}")
        return Decision(False, None, "no rule matched, so the default deny applies")

    def any_allowed(self, proto: str, src: str, dst: str, port: str) -> bool:
        """Whether ANY connection from src to dst on the given ports gets through.

        src and dst are an address, a network or any; port is a number, a range or any;
        proto is tcp, udp or any. Used to check a student's fix against a whole network,
        so denying a couple of addresses does not pass for closing a path.
        """
        low, high = port_range(str(port))
        protos = PROTOS if proto == "any" else (proto,)
        targets = self._edges(_net(dst), 1)
        for source in self._edges(_net(src), 0):
            for target in targets:
                if not self.crosses_firewall(str(source), str(target)):
                    return True
                if any(self._pair_allows(p, source, target, low, high) for p in protos):
                    return True
        return False

    def _edges(self, box, side: int) -> list:
        """One address for every stretch of the box that the rules and zones treat alike."""
        first, last = int(box.network_address), int(box.broadcast_address)
        nets = [self._parts(r)[side] for r in self.rules if r.enabled] + list(self._zone_nets.values())
        points = {first}
        for net in nets:
            for value in (int(net.network_address), int(net.broadcast_address) + 1):
                if first <= value <= last:
                    points.add(value)
        return [ipaddress.IPv4Address(value) for value in sorted(points)]

    def _pair_allows(self, proto: str, source, target, low: int, high: int) -> bool:
        """Whether any port in low..high is allowed between two addresses, rule by rule in order."""
        open_ports = [(low, high)]  # ports no earlier rule has decided yet
        for rule in self.rules:
            if not rule.enabled or rule.proto not in ("any", proto):
                continue
            src_net, dst_net, (a, b) = self._parts(rule)
            if source not in src_net or target not in dst_net:
                continue
            if not any(x <= b and a <= y for x, y in open_ports):
                continue
            if rule.action == "allow":
                return True
            left = []
            for x, y in open_ports:
                if x < a:
                    left.append((x, min(y, a - 1)))
                if y > b:
                    left.append((max(x, b + 1), y))
            open_ports = left
            if not open_ports:
                return False
        return False

    def port_breaks(self) -> List[int]:
        """Ports where a rule's reach starts or stops. Between two of them every port is treated alike."""
        breaks = set()
        for rule in self.rules:
            low, high = self._parts(rule)[2]
            breaks.update((low, high + 1))
        return sorted(breaks)

    def snapshot(self) -> List[dict]:
        return [
            {"id": r.id, "enabled": r.enabled, "action": r.action, "proto": r.proto, "src": r.src, "dst": r.dst,
             "port": r.port, "comment": r.comment}
            for r in self.rules
        ]


# ---- the firewall console --------------------------------------------------------------------

def _rule_id(text: str, network: Network) -> Rule:
    if not digits(text) or len(text) > 6:
        raise _Mistake(f"Error: '{text[:20]}' is not a rule id. Use the number in the ID column of 'show rules'.")
    rule = network.rule(int(text))
    if rule is None:
        raise _Mistake(f"Error: no rule with id {int(text)}")
    return rule


def _show_rules(network: Network) -> ToolResult:
    header = ("ID", "STATE", "ACTION", "PROTO", "SOURCE", "DESTINATION", "PORT", "HITS", "COMMENT")
    rows = [
        (str(r.id), "enabled" if r.enabled else "disabled", r.action, r.proto, r.src, r.dst, r.port, str(r.hits), r.comment)
        for r in network.rules
    ]
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    lines.append("--    default  deny    any    any  any  any  (traffic that matches no rule above)")
    lines.append("Rules are checked top to bottom. The first match wins. Disabled rules are skipped.")
    return ToolResult(True, "\n".join(line.rstrip() for line in lines), count=len(rows))


def _show_rule(rule: Rule) -> ToolResult:
    lines = [
        f"Rule {rule.id} ({'enabled' if rule.enabled else 'disabled'})",
        f"  {rule.text()}",
        f"  Comment:   {rule.comment or '(none)'}",
        f"  Added:     {rule.added or '(not recorded)'}" + (f" by {rule.added_by}" if rule.added_by else ""),
    ]
    if not rule.hits:
        lines.append("  Hits:      0 (no hits recorded)")
    else:
        lines.append(f"  Hits:      {rule.hits}" + (f", last at {rule.last_hit}" if rule.last_hit else ""))
        if rule.top_sources:
            lines.append("  Sources that matched this rule:")
            for source in rule.top_sources:
                seen = ", ".join(f"{label} {source[label]}" for label in ("first", "last") if source.get(label))
                lines.append(f"    {source['src']:<16} {source['hits']} hits" + (f"  ({seen})" if seen else ""))
    return ToolResult(True, "\n".join(lines), count=1)


def _show_zones(network: Network) -> ToolResult:
    lines = []
    home = {h.ip: network.zone_of(h.ip) for h in network.hosts}
    for name, cidr in network.zones.items():
        lines.append(f"{name}  {cidr}")
        members = [f"{h.name} ({h.ip})" for h in network.hosts if home[h.ip] == name]
        if network.zone_of(network.scanner["ip"]) == name:
            members.append(f"{network.scanner['name']} ({network.scanner['ip']}) - you are here")
        lines.extend(f"    {member}" for member in members or ["(no known hosts)"])
    lines.append("Traffic between two addresses in the same zone does not pass through this firewall.")
    return ToolResult(True, clip("\n".join(lines)), count=len(network.zones))


def _test(words: List[str], network: Network) -> ToolResult:
    if len(words) != 8 or (words[2], words[4], words[6]) != ("from", "to", "port"):
        raise _Mistake(f"Error: {USAGE_TEST}")
    proto, src, dst, port = words[1], words[3], words[5], words[7]
    if proto not in PROTOS:
        raise _Mistake("Error: the protocol must be tcp or udp")
    if _ip(src) is None or _ip(dst) is None:
        raise _Mistake("Error: test needs a single address on each side, such as 10.1.2.3, not a network or any")
    if not digits(port) or len(port) > 5 or not 1 <= int(port) <= 65535:
        raise _Mistake("Error: the port must be a number from 1 to 65535")
    decision = network.decide(proto, src, dst, int(port))
    verdict = "ALLOW" if decision.allowed else "DENY"
    lines = [f"{proto} {src} -> {dst} port {port}", f"Result: {verdict}"]
    if decision.rule is not None:
        lines.append(f"Decided by rule {decision.rule.id}: {decision.rule.text()}")
        if decision.rule.comment:
            lines.append(f"Comment: {decision.rule.comment}")
    elif decision.allowed:
        lines.append("Both addresses are on the same network, so the firewall is not in the path.")
    else:
        lines.append("No rule matched: the default deny applies.")
    return ToolResult(True, "\n".join(lines), count=1)


def _add(parts: List[str], network: Network) -> ToolResult:
    words = [p.lower() for p in parts]
    if len(words) < 10 or (words[4], words[6], words[8]) != ("from", "to", "port"):
        raise _Mistake(f"Error: {USAGE_ADD}")
    action, proto, src, dst, port = words[2], words[3], words[5], words[7], words[9]
    if action not in ("allow", "deny"):
        raise _Mistake("Error: the action must be allow or deny")
    if proto not in PROTOS + ("any",):
        raise _Mistake("Error: the protocol must be tcp, udp or any")
    for address in (src, dst):
        if _normal_address(address) is None:
            raise _Mistake(
                f"Error: '{address[:40]}' is not a valid address. Use an address, a network such as 10.1.0.0/16, or any")
    if port_range(port) is None:
        raise _Mistake(f"Error: {PORT_HELP}. The valid range is 1 to 65535")
    before, comment, rest = None, "", 10
    if len(words) > rest and words[rest] == "before":
        if len(words) == rest + 1:
            raise _Mistake(f"Error: {USAGE_ADD}")
        before = _rule_id(words[rest + 1], network)
        rest += 2
    if len(words) > rest:
        if words[rest] != "comment" or len(words) == rest + 1:
            raise _Mistake(f"Error: {USAGE_ADD}")
        comment = _text(" ".join(parts[rest + 1:]), MAX_COMMENT)
    if len(network.rules) >= MAX_RULES:
        raise _Mistake(f"Error: the rule table is full ({MAX_RULES} rules). Delete a rule first.")
    network._last_id += 10
    rule = Rule(id=network._last_id, action=action, proto=proto,
                src=_normal_address(src), dst=_normal_address(dst), port=port_text(port), comment=comment)
    if before is None:
        network.rules.append(rule)
        place = "It is the last rule, checked after every rule above it."
    else:
        network.rules.insert(network.rules.index(before), rule)
        place = f"It is checked before rule {before.id}."
    return ToolResult(True, f"Added rule {rule.id}: {rule.text()}\n{place}", count=1,
                      delta={"added_rule": rule.id, "rule": rule.text(), "before": before.id if before else None})


def run_firewall(text: str, network: Network, changes_allowed: bool) -> ToolResult:
    """Run one firewall console command. Never raises on student input."""
    try:
        if len(text or "") > MAX_COMMAND_CHARS:
            return ToolResult(False, UNKNOWN_COMMAND)
        parts = (text or "").split()
        words = [p.lower() for p in parts]
        if not words:
            return ToolResult(False, UNKNOWN_COMMAND)
        if words == ["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if words == ["show", "rules"]:
            return _show_rules(network)
        if words == ["show", "zones"]:
            return _show_zones(network)
        if words[:2] == ["show", "rule"]:
            if len(words) != 3:
                raise _Mistake("Error: Usage: show rule <id>")
            return _show_rule(_rule_id(words[2], network))
        if words[0] == "test":
            return _test(words, network)
        if words[:2] == ["add", "rule"]:
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _add(parts, network)
        if len(words) >= 2 and words[1] == "rule" and words[0] in ("delete", "disable", "enable"):
            verb = words[0]
            if len(words) != 3:
                raise _Mistake(f"Error: Usage: {verb} rule <id>")
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            rule = _rule_id(words[2], network)
            if verb == "delete":
                network.rules.remove(rule)
                return ToolResult(True, f"Deleted rule {rule.id}: {rule.text()}", count=1, delta={"deleted_rule": rule.id})
            rule.enabled = verb == "enable"
            return ToolResult(True, f"Rule {rule.id} {verb}d: {rule.text()}", count=1, delta={f"{verb}d_rule": rule.id})
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
