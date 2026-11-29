"""A simulated network configuration console.

The world file describes an organisation's networks, the machines on them, the DHCP
scopes and the DNS records. A student reads those, runs the Windows network tools on a
machine (ipconfig, ping, tracert, nslookup, arp) and, once fixing, changes a scope, a
record or a machine's settings. The console reports what the network does and never
says what is wrong with it. Everything here is deterministic, and student input never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import copy
import ipaddress
import re

from core.lab.attack import load_followups
from core.lab.network import NAME_RE, ToolResult, _text, clip

MAX_HOSTS = 200
MAX_SEGMENTS = 20
MAX_SCOPES = 20
MAX_LEASES = 600
MAX_ZONES = 20
MAX_RECORDS = 500
MAX_INTERNET = 100
MAX_LOG = 300
MAX_CHANGES = 100  # the newest are kept
MAX_COMMAND_CHARS = 400
MAX_LEASE_HOURS = 8760
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
KINDS = ("workstation", "server", "printer", "phone", "device")
LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
HOST_CHECKS = ("net_addressed", "net_unchanged")
CHECKS = ("net_reaches", "net_resolves", "net_addressed", "net_keeps_address", "net_no_conflicts", "net_unchanged")
APIPA = ipaddress.ip_network("169.254.0.0/16")
ROUTER = "router"  # stands for the router wherever a machine would

HELP_TEXT = (
    "Network configuration console commands:\n"
    "  show hosts               show host <name>      the machines, and one machine's settings\n"
    "  show segments                                  the networks and the router's address on each\n"
    "  show dhcp                show scope <name>     show leases <scope>\n"
    "  show dns                 show zone <name>\n"
    "  show log [dhcp|dns]                            what the DHCP and DNS servers recorded\n"
    "Run a Windows tool on a machine:\n"
    "  on <host> ipconfig [/all | /renew | /release | /flushdns]\n"
    "  on <host> ping <name or address>\n"
    "  on <host> tracert <name or address>\n"
    "  on <host> nslookup <name> [<DNS server address>]\n"
    "  on <host> arp -a\n"
    "Changes:\n"
    "  set scope <name> range <first> <last>          set scope <name> router <address>\n"
    "  set scope <name> dns <address>[,<address>]     set scope <name> lease <hours>h | <days>d\n"
    "  enable scope <name>      disable scope <name>\n"
    "  add exclusion <scope> <first> [<last>]         remove exclusion <scope> <first> [<last>]\n"
    "  add reservation <scope> <mac> <address>        remove reservation <scope> <address>\n"
    "  remove lease <scope> <address>\n"
    "  add record <zone> <name> A <address>           add record <zone> <name> CNAME <target>\n"
    "  remove record <zone> <name> [<value>]\n"
    "  set host <name> ip dhcp                        set host <name> ip static <address> <mask or /prefix> [<gateway>]\n"
    "  set host <name> gateway <address> | none       set host <name> dns dhcp | <address>[,<address>]\n"
    "  help\n"
    "A machine set to DHCP takes a changed scope setting the next time it renews its address.\n"
    "Giving an address back with ipconfig /release counts as a change.\n"
    "The console shows what the network does. What is wrong, and what to change, is your decision."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."
LOCKED = ("Error: changes to DHCP, DNS and machine settings are locked until the Fix phase. "
          "You can read everything and run the tools on a machine now, except ipconfig /release.")
ACTED_ON = "Error: these settings can no longer be changed. The Verify step looks at the network as you left it."
DENIED = "Access is denied."
CHANGE_VERBS = ("set", "add", "remove", "enable", "disable")


class _Mistake(Exception):
    """A student mistake: the message is what the console prints."""


@dataclass
class Host:
    name: str
    kind: str
    segment: str
    mac: str
    mode: str  # "dhcp" | "static"
    address: str = ""
    prefix: int = 24
    gateway: str = ""
    dns: List[str] = field(default_factory=list)
    dns_mode: str = "static"
    link: bool = True
    shell: bool = True
    protected: bool = False
    location: str = ""
    description: str = ""

    def settings(self) -> tuple:
        return (self.mode, self.address, self.prefix, self.gateway, tuple(self.dns), self.dns_mode)


@dataclass
class Scope:
    name: str
    segment: str
    first: str
    last: str
    router: str
    dns: List[str]
    lease_hours: int
    enabled: bool = True
    protected: bool = False
    exclusions: List[Tuple[str, str]] = field(default_factory=list)
    reservations: List[dict] = field(default_factory=list)  # {"mac", "address", "name"}
    leases: List[dict] = field(default_factory=list)  # {"address", "mac", "name", "expires"}


# ---- small readers ---------------------------------------------------------------------------

def _ip(value) -> Optional[str]:
    """A plain IPv4 address as text, or None."""
    if not isinstance(value, str) or len(value) > 15 or not value.isascii():
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _n(address: str) -> int:
    return int(ipaddress.IPv4Address(address))


def _mac(value) -> Optional[str]:
    """A MAC address in the form 00-11-22-AA-BB-CC, from any of the usual ways of writing one."""
    if not isinstance(value, str) or len(value) > 20:
        return None
    digits = re.sub(r"[-:.]", "", value)
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", digits):
        return None
    return "-".join(digits[i:i + 2] for i in range(0, 12, 2)).upper()


def _time(value, label: str) -> str:
    try:
        if datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) != value:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(f"netconfig: {label} must look like 2026-12-08 09:00:00") from None
    return value


def _later(time: str, hours: int) -> str:
    return (datetime.strptime(time, TIME_FORMAT) + timedelta(hours=hours)).strftime(TIME_FORMAT)


def _mask(prefix: int) -> str:
    return str(ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask)


def _prefix(text: str) -> Optional[int]:
    """A prefix length from '/24' or '255.255.255.0'. None when it is neither, or no network a machine could sit on."""
    if text.startswith("/") and text[1:].isascii() and text[1:].isdigit() and len(text) <= 3:
        length = int(text[1:])
    else:
        if _ip(text) is None:
            return None
        bits = f"{_n(text):032b}"
        if "01" in bits:
            return None
        length = bits.count("1")
    return length if 1 <= length <= 30 else None


def _addresses(text: str) -> Optional[List[str]]:
    """One or more addresses separated by commas or spaces, each once."""
    parts = [part for part in re.split(r"[,\s]+", text) if part]
    found = [_ip(part) for part in parts]
    if not found or None in found or len(set(found)) != len(found) or len(found) > 4:
        return None
    return found


def _hours(hours: int) -> str:
    if hours % 24 == 0:
        return f"{hours // 24} day" + ("" if hours == 24 else "s")
    return f"{hours} hour" + ("" if hours == 1 else "s")


def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(str(row[i])) for row in [header] + rows) for i in range(len(header))]
    return "\n".join("  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in [header] + rows)


class NetConfig:
    def __init__(self):
        self.now = ""
        self.after = ""
        self.domain = ""
        self.router = {"name": "router", "wan_up": True, "hops": []}
        self.internet: List[dict] = []
        self.resolvers: List[str] = []
        self.segments: List[dict] = []
        self.hosts: List[Host] = []
        self.dhcp_server = ""
        self.scopes: List[Scope] = []
        self.dns_server = ""
        self.forwarders: List[str] = []
        self.zones: List[dict] = []  # {"name", "protected", "records": [{"name", "type", "value"}]}
        self.log: List[dict] = []
        self.changes: List[dict] = []
        self.followups_revealed = False
        self._followups: List[dict] = []
        self._loaded: Dict[str, tuple] = {}

    # ---- loading ----------------------------------------------------------------------

    @classmethod
    def from_spec(cls, spec) -> "NetConfig":
        if not isinstance(spec, dict):
            raise ValueError("the netconfig section must be a set of named parts")
        self = cls()
        self.now, self.after = _time(spec.get("now"), "now"), _time(spec.get("after"), "after")
        if self.after <= self.now:
            raise ValueError("netconfig: 'after' must be later than 'now'")
        self.domain = self._zone_name(spec.get("domain"), "the domain")
        self._load_outside(spec)
        raw_segments = spec.get("segments")
        if not isinstance(raw_segments, list) or not 1 <= len(raw_segments) <= MAX_SEGMENTS:
            raise ValueError(f"the netconfig section needs one to {MAX_SEGMENTS} segments")
        for raw in raw_segments:
            self.segments.append(self._segment(raw))
        raw_hosts = spec.get("hosts")
        if not isinstance(raw_hosts, list) or not 1 <= len(raw_hosts) <= MAX_HOSTS:
            raise ValueError(f"the netconfig section needs one to {MAX_HOSTS} hosts")
        for raw in raw_hosts:
            self.hosts.append(self._host(raw))
        self._load_dhcp(spec.get("dhcp"))
        self._load_dns(spec.get("dns"))
        for h in self.hosts:
            if h.mode == "dhcp" and h.address and ipaddress.ip_address(h.address) not in APIPA and self._lease_of(h) is None:
                raise ValueError(f"netconfig: host '{h.name}' is set to DHCP and holds {h.address}, but no scope has that lease")
        raw_log = spec.get("log", [])
        if not isinstance(raw_log, list) or len(raw_log) > MAX_LOG:
            raise ValueError(f"netconfig: the log must be a list of at most {MAX_LOG} lines")
        self.log = [self._log_line(raw) for raw in raw_log]
        raw_followups = spec.get("followups", [])
        for item, raw in zip(load_followups(raw_followups, self, "netconfig"), raw_followups):
            self._followups.append({"when": item["when"], "event": self._log_line(raw["event"])})
        self._loaded = {h.name: h.settings() for h in self.hosts}
        return self

    def _zone_name(self, value, label: str) -> str:
        if (not isinstance(value, str) or len(value) > 120 or not value
                or not all(LABEL_RE.fullmatch(part) for part in value.lower().split("."))):
            raise ValueError(f"netconfig: {label} must be a DNS name such as office.example")
        return value.lower()

    def _load_outside(self, spec: dict) -> None:
        router = spec.get("router")
        if not isinstance(router, dict) or not isinstance(router.get("name"), str) or not NAME_RE.fullmatch(router["name"]):
            raise ValueError("netconfig: the router needs a name without spaces")
        hops = router.get("hops", [])
        if not isinstance(hops, list) or len(hops) > 6 or None in [_ip(hop) for hop in hops]:
            raise ValueError("netconfig: the router's hops must be a list of at most six addresses")
        self.router = {"name": router["name"], "wan_up": router.get("wan_up", True) is True, "hops": [_ip(hop) for hop in hops]}
        internet = spec.get("internet", [])
        if not isinstance(internet, list) or len(internet) > MAX_INTERNET:
            raise ValueError(f"netconfig: internet must be a list of at most {MAX_INTERNET} names")
        for raw in internet:
            if not isinstance(raw, dict) or _ip(raw.get("address")) is None:
                raise ValueError("netconfig: every internet entry needs a name and an address")
            self.internet.append({"name": self._zone_name(raw.get("name"), "an internet name"), "address": _ip(raw["address"])})
        resolvers = spec.get("resolvers", [])
        if not isinstance(resolvers, list) or len(resolvers) > 8 or None in [_ip(r) for r in resolvers]:
            raise ValueError("netconfig: resolvers must be a list of at most eight addresses")
        self.resolvers = [_ip(r) for r in resolvers]

    def _segment(self, raw) -> dict:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("netconfig: every segment needs a name without spaces")
        if self.segment(raw["name"]) is not None:
            raise ValueError(f"netconfig: the segment name '{raw['name']}' is used more than once")
        try:
            network = ipaddress.ip_network(raw.get("network"), strict=True)
        except (TypeError, ValueError):
            raise ValueError(f"netconfig: segment '{raw['name']}' needs a network such as 10.1.10.0/24") from None
        gateway = _ip(raw.get("gateway"))
        if (network.version != 4 or not 8 <= network.prefixlen <= 30 or gateway is None
                or ipaddress.ip_address(gateway) not in network
                or ipaddress.ip_address(gateway) in (network.network_address, network.broadcast_address)):
            raise ValueError(f"netconfig: segment '{raw['name']}': the gateway must be a usable address in its network")
        if any(network.overlaps(other["net"]) for other in self.segments):
            raise ValueError(f"netconfig: segment '{raw['name']}' overlaps another segment")
        return {"name": raw["name"], "net": network, "gateway": gateway, "description": _text(raw.get("description"), 120)}

    def _host(self, raw) -> Host:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("netconfig: every host needs a name without spaces")
        name, mac = raw["name"], _mac(raw.get("mac"))
        if self.host(name) is not None or name.lower() == self.router["name"].lower():
            raise ValueError(f"netconfig: the host name '{name}' is used more than once")
        if mac is None or any(h.mac == mac for h in self.hosts):
            raise ValueError(f"netconfig: host '{name}' needs a MAC address that no other host has")
        mode, kind, prefix = raw.get("mode"), raw.get("kind", "workstation"), raw.get("prefix", 24)
        dns, address, gateway = raw.get("dns", []), raw.get("address", ""), raw.get("gateway", "")
        if (mode not in ("dhcp", "static") or kind not in KINDS or self.segment(raw.get("segment")) is None
                or type(prefix) is not int or not 1 <= prefix <= 30
                or not isinstance(dns, list) or len(dns) > 4 or None in [_ip(d) for d in dns]
                or (address != "" and _ip(address) is None) or (gateway != "" and _ip(gateway) is None)
                or (mode == "static" and not address)
                or raw.get("dns_mode", "static") not in ("dhcp", "static")):
            raise ValueError(f"netconfig: host '{name}' has a segment, mode, kind, address, prefix, gateway or DNS list that cannot be read")
        return Host(
            name=name, kind=kind, segment=self.segment(raw["segment"])["name"], mac=mac, mode=mode, address=address and _ip(address),
            prefix=prefix, gateway=gateway and _ip(gateway), dns=[_ip(d) for d in dns],
            dns_mode=raw.get("dns_mode", "dhcp" if mode == "dhcp" else "static") if mode == "dhcp" else "static",
            link=raw.get("link", True) is True, shell=raw.get("shell", kind in ("workstation", "server")) is True,
            protected=raw.get("protected") is True, location=_text(raw.get("location"), 60), description=_text(raw.get("description"), 160),
        )

    def _load_dhcp(self, raw) -> None:
        if not isinstance(raw, dict) or self.host(raw.get("server")) is None:
            raise ValueError("netconfig: dhcp needs a server that is one of the hosts")
        self.dhcp_server = self.host(raw["server"]).name
        scopes = raw.get("scopes", [])
        if not isinstance(scopes, list) or len(scopes) > MAX_SCOPES:
            raise ValueError(f"netconfig: dhcp can hold at most {MAX_SCOPES} scopes")
        for item in scopes:
            self.scopes.append(self._scope(item))
        if sum(len(s.leases) for s in self.scopes) > MAX_LEASES:
            raise ValueError(f"netconfig: the scopes can hold at most {MAX_LEASES} leases in all")

    def _scope(self, raw) -> Scope:
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not NAME_RE.fullmatch(raw["name"]):
            raise ValueError("netconfig: every scope needs a name without spaces")
        name, segment = raw["name"], self.segment(raw.get("segment"))
        if self.scope(name) is not None or segment is None or any(s.segment == segment["name"] for s in self.scopes):
            raise ValueError(f"netconfig: scope '{name}' needs a name used once and a segment no other scope serves")
        first, last, router, dns = _ip(raw.get("first")), _ip(raw.get("last")), _ip(raw.get("router")), raw.get("dns", [])
        hours = raw.get("lease_hours")
        if (first is None or last is None or self._range_problem(segment, first, last) or router is None
                or ipaddress.ip_address(router) not in segment["net"] or not isinstance(dns, list) or not dns or len(dns) > 4
                or None in [_ip(d) for d in dns] or type(hours) is not int or not 1 <= hours <= MAX_LEASE_HOURS):
            raise ValueError(f"netconfig: scope '{name}' has a range, router, DNS list or lease time that cannot be read")
        scope = Scope(name=name, segment=segment["name"], first=first, last=last, router=router, dns=[_ip(d) for d in dns],
                      lease_hours=hours, enabled=raw.get("enabled", True) is True, protected=raw.get("protected") is True)
        exclusions, reservations, leases = raw.get("exclusions", []), raw.get("reservations", []), raw.get("leases", [])
        if not all(isinstance(part, list) for part in (exclusions, reservations, leases)):
            raise ValueError(f"netconfig: scope '{name}': exclusions, reservations and leases must be lists")
        for pair in exclusions:
            if (not isinstance(pair, list) or len(pair) != 2 or None in [_ip(p) for p in pair] or _n(pair[0]) > _n(pair[1])
                    or not _n(first) <= _n(pair[0]) or not _n(pair[1]) <= _n(last)):
                raise ValueError(f"netconfig: scope '{name}': an exclusion must be [first, last] inside the range")
            scope.exclusions.append((_ip(pair[0]), _ip(pair[1])))
        for item in reservations:
            mac, address = (_mac(item.get("mac")), _ip(item.get("address"))) if isinstance(item, dict) else (None, None)
            if (mac is None or address is None or not _n(first) <= _n(address) <= _n(last)
                    or any(r["mac"] == mac or r["address"] == address for r in scope.reservations)):
                raise ValueError(f"netconfig: scope '{name}': a reservation needs a MAC and an address in the range, each used once")
            scope.reservations.append({"mac": mac, "address": address, "name": _text(item.get("name"), 40)})
        for item in leases:
            mac, address = (_mac(item.get("mac")), _ip(item.get("address"))) if isinstance(item, dict) else (None, None)
            if (mac is None or address is None or ipaddress.ip_address(address) not in segment["net"]
                    or any(l["mac"] == mac or l["address"] == address for l in scope.leases)):
                raise ValueError(f"netconfig: scope '{name}': a lease needs a MAC and an address in the network, each used once")
            scope.leases.append({"address": address, "mac": mac, "name": _text(item.get("name"), 40),
                                 "expires": _time(item.get("expires"), f"a lease in scope '{name}'")})
        return scope

    def _load_dns(self, raw) -> None:
        if not isinstance(raw, dict) or self.host(raw.get("server")) is None:
            raise ValueError("netconfig: dns needs a server that is one of the hosts")
        self.dns_server = self.host(raw["server"]).name
        forwarders, zones = raw.get("forwarders", []), raw.get("zones", [])
        if not isinstance(forwarders, list) or len(forwarders) > 4 or None in [_ip(f) for f in forwarders]:
            raise ValueError("netconfig: dns forwarders must be a list of at most four addresses")
        self.forwarders = [_ip(f) for f in forwarders]
        if not isinstance(zones, list) or len(zones) > MAX_ZONES:
            raise ValueError(f"netconfig: dns can hold at most {MAX_ZONES} zones")
        for item in zones:
            if not isinstance(item, dict) or not isinstance(item.get("records", []), list):
                raise ValueError("netconfig: every zone needs a name and a list of records")
            zone = {"name": self._zone_name(item.get("name"), "a zone name"), "protected": item.get("protected") is True, "records": []}
            if self.zone(zone["name"]) is not None:
                raise ValueError(f"netconfig: the zone '{zone['name']}' is listed more than once")
            for record in item.get("records", []):
                problem = None if isinstance(record, dict) else "it is not a record"
                problem = problem or self._record_problem(zone, record.get("name"), record.get("type"), record.get("value"))
                if problem:
                    raise ValueError(f"netconfig: zone '{zone['name']}': a record cannot be read: {problem}")
                zone["records"].append({"name": record["name"].lower(), "type": record["type"], "value": record["value"].lower()})
            self.zones.append(zone)
        if sum(len(z["records"]) for z in self.zones) > MAX_RECORDS:
            raise ValueError(f"netconfig: the zones can hold at most {MAX_RECORDS} records in all")

    def _log_line(self, raw) -> dict:
        text = _text(raw.get("text"), 300) if isinstance(raw, dict) else ""
        if not text.strip() or raw.get("source") not in ("dhcp", "dns"):
            raise ValueError("netconfig: every log line needs text and a source, dhcp or dns")
        return {"time": _time(raw.get("time"), "a log line's time"), "source": raw["source"], "text": text}

    # ---- lookups ----------------------------------------------------------------------

    def host(self, name) -> Optional[Host]:
        return next((h for h in self.hosts if isinstance(name, str) and h.name.lower() == name.lower()), None)

    def segment(self, name) -> Optional[dict]:
        return next((s for s in self.segments if isinstance(name, str) and s["name"].lower() == name.lower()), None)

    def scope(self, name) -> Optional[Scope]:
        return next((s for s in self.scopes if isinstance(name, str) and s.name.lower() == name.lower()), None)

    def zone(self, name) -> Optional[dict]:
        return next((z for z in self.zones if isinstance(name, str) and z["name"] == name.lower().rstrip(".")), None)

    def _scope_on(self, segment: str) -> Optional[Scope]:
        return next((s for s in self.scopes if s.segment == segment), None)

    def _lease_of(self, h: Host) -> Optional[dict]:
        scope = self._scope_on(h.segment)
        return next((l for l in scope.leases if l["mac"] == h.mac and l["address"] == h.address), None) if scope else None

    def _range_problem(self, segment: dict, first: str, last: str) -> Optional[str]:
        net = segment["net"]
        if _n(first) > _n(last):
            return "the first address must not come after the last"
        if ipaddress.ip_address(first) not in net or ipaddress.ip_address(last) not in net:
            return f"both addresses must be in the network {net}"
        if ipaddress.ip_address(first) == net.network_address or ipaddress.ip_address(last) == net.broadcast_address:
            return "the range cannot hold the network's own address or its broadcast address"
        return None

    def _record_problem(self, zone: dict, name, kind, value) -> Optional[str]:
        if not isinstance(name, str) or not all(LABEL_RE.fullmatch(part) for part in name.lower().split(".")) or len(name) > 100:
            return "the name must be made of letters, digits and dashes"
        if kind not in ("A", "CNAME"):
            return "the type must be A or CNAME"
        if not isinstance(value, str):
            return "the value is missing"
        if kind == "A" and _ip(value) is None:
            return "an A record needs an address"
        if kind == "CNAME" and (_ip(value) is not None or len(value) > 120
                                or not all(LABEL_RE.fullmatch(part) for part in value.lower().rstrip(".").split("."))):
            return "a CNAME record needs the name it points to"
        same = [r for r in zone["records"] if r["name"] == name.lower()]
        if any(r["type"] == kind and r["value"] == value.lower() for r in same):
            return "that record is already in the zone"
        if same and (kind == "CNAME" or any(r["type"] == "CNAME" for r in same)):
            return "a CNAME record cannot share its name with another record"
        return None

    # ---- how traffic moves --------------------------------------------------------------

    def _net_of(self, h: Host):
        return ipaddress.ip_network(f"{h.address}/{h.prefix}", strict=False)

    def _holder(self, segment: str, address: str, asker: Optional[Host] = None):
        """Whoever answers for an address on a segment: a machine, the router, or nobody."""
        found = next((h for h in self.hosts if h.segment == segment and h.link and h.address == address and h is not asker), None)
        if found is None and self.segment(segment)["gateway"] == address:
            return ROUTER
        return found

    def _segment_of(self, address: str) -> Optional[dict]:
        return next((s for s in self.segments if ipaddress.ip_address(address) in s["net"]), None)

    def _external(self, address: str) -> bool:
        return address in self.resolvers or address in self.router["hops"] or any(e["address"] == address for e in self.internet)

    def _arrives(self, sender: Host, address: str):
        """Where a packet from this machine to this address ends up: a machine, the router, 'internet' or None."""
        if not sender.link or not sender.address:
            return None
        if ipaddress.ip_address(address) in self._net_of(sender):
            return self._holder(sender.segment, address, sender)
        if not sender.gateway or ipaddress.ip_address(sender.gateway) not in self._net_of(sender):
            return None
        if self._holder(sender.segment, sender.gateway, sender) != ROUTER:
            return None
        target = self._segment_of(address)
        if target is not None:
            return self._holder(target["name"], address)
        return "internet" if self.router["wan_up"] and self._external(address) else None

    def _trip(self, h: Host, address: str) -> Tuple[str, List[str]]:
        """What a ping from this machine to this address meets, and the hops that answer on the way.

        The result is one of: ok, failure (nothing could be sent), unreachable (nobody answers for the next hop),
        net_unreachable (the router has no way on), timeout.
        """
        if not h.link or not h.address:
            return "failure", []
        if address == h.address or address.startswith("127."):
            return "ok", [address]
        if int(ipaddress.ip_address(address)) in (0, 0xFFFFFFFF):
            return "failure", []
        back_ok = ipaddress.ip_address(h.address) in self.segment(h.segment)["net"]  # the router can find its way back to it
        if ipaddress.ip_address(address) in self._net_of(h):
            there = self._holder(h.segment, address, h)
            if there is None:
                return "unreachable", []
            if there == ROUTER:
                return ("ok", [address]) if back_ok else ("timeout", [])
            return ("ok", [address]) if self._arrives(there, h.address) is h else ("timeout", [])
        if not h.gateway or ipaddress.ip_address(h.gateway) not in self._net_of(h):
            return "failure", []
        gateway = self._holder(h.segment, h.gateway, h)
        if gateway is None:
            return "unreachable", []
        if gateway != ROUTER or not back_ok:
            return "timeout", []
        target = self._segment_of(address)
        if target is not None:
            there = self._holder(target["name"], address)
            if there == ROUTER:
                return "ok", [address]
            if there is not None and self._arrives(there, h.address) is h:
                return "ok", [h.gateway, address]
            return "timeout", [h.gateway]
        if not self.router["wan_up"]:
            return "net_unreachable", [h.gateway]
        hops = [h.gateway] + self.router["hops"]
        if not self._external(address):
            return "timeout", hops
        return "ok", hops[:hops.index(address)] + [address] if address in hops else hops + [address]

    # ---- names --------------------------------------------------------------------------

    def _fqdn(self, name: str) -> str:
        name = name.lower().rstrip(".")
        return name if "." in name else f"{name}.{self.domain}"

    def _zone_answer(self, fqdn: str) -> Optional[Tuple[str, List[str], List[str]]]:
        """(the name the addresses belong to, addresses, aliases followed), or None when no zone here holds the name."""
        aliases: List[str] = []
        for _ in range(6):
            zone = next((z for z in sorted(self.zones, key=lambda z: -len(z["name"]))
                         if fqdn == z["name"] or fqdn.endswith("." + z["name"])), None)
            if zone is None:
                return None
            relative = fqdn[: -len(zone["name"]) - 1] if fqdn != zone["name"] else "@"
            found = [r for r in zone["records"] if r["name"] == relative]
            if not found:
                return (fqdn, [], aliases)
            if found[0]["type"] == "CNAME":
                aliases.append(fqdn)
                target = found[0]["value"].rstrip(".")
                fqdn = target if "." in target else f"{target}.{zone['name']}"
                continue
            return (fqdn, [r["value"] for r in found], aliases)
        return (fqdn, [], aliases)

    def _outside_answer(self, fqdn: str) -> List[str]:
        return [e["address"] for e in self.internet if e["name"] == fqdn]

    def _lookup(self, h: Host, name: str, server: Optional[str] = None) -> dict:
        """Ask the machine's DNS servers, in order, for a name."""
        fqdn = self._fqdn(name)
        servers = [server] if server else list(h.dns)
        result = {"status": "noserver", "server": "", "name": fqdn, "addresses": [], "aliases": [], "authoritative": True}
        dns_host = self.host(self.dns_server)
        for address in servers:
            result["server"] = address
            if self._trip(h, address)[0] != "ok":
                result["status"] = "timeout"
                continue
            if dns_host.link and dns_host.address == address and (h is dns_host or self._arrives(h, address) is dns_host):
                answer = self._zone_answer(fqdn)
                if answer is None:
                    can_forward = any(f in self.resolvers and self._trip(dns_host, f)[0] == "ok" for f in self.forwarders)
                    found = self._outside_answer(fqdn) if can_forward else []
                    return {**result, "status": "ok" if found else "nx", "addresses": found, "authoritative": False}
                owner, addresses, aliases = answer
                return {**result, "status": "ok" if addresses else "nx", "name": owner, "addresses": addresses, "aliases": aliases}
            if address in self.resolvers:
                found = self._outside_answer(fqdn)
                return {**result, "status": "ok" if found else "nx", "addresses": found, "authoritative": False}
            result["status"] = "timeout"  # something answers a ping there, but it is not a DNS server
        return result

    def _server_name(self, address: str) -> str:
        for zone in self.zones:
            for record in zone["records"]:
                if record["type"] == "A" and record["value"] == address:
                    return f"{record['name']}.{zone['name']}"
        return "UnKnown"

    # ---- DHCP ---------------------------------------------------------------------------

    def _excluded(self, scope: Scope, address: str) -> bool:
        return any(_n(first) <= _n(address) <= _n(last) for first, last in scope.exclusions)

    def _pool(self, scope: Scope) -> List[str]:
        """Addresses the scope hands to whoever asks: its range, less the exclusions and the reservations."""
        reserved = {r["address"] for r in scope.reservations}
        return [str(ipaddress.IPv4Address(n)) for n in range(_n(scope.first), _n(scope.last) + 1)
                if not self._excluded(scope, str(ipaddress.IPv4Address(n))) and str(ipaddress.IPv4Address(n)) not in reserved]

    def _serving(self, h: Host) -> Optional[Scope]:
        scope = self._scope_on(h.segment)
        return scope if scope is not None and scope.enabled and self.host(self.dhcp_server).link else None

    def _renew(self, h: Host, time: str) -> bool:
        """Ask DHCP for an address. True when the machine has a lease afterwards."""
        scope, table = self._serving(h), self._scope_on(h.segment)
        mine = next((l for l in table.leases if l["mac"] == h.mac), None) if table else None
        if scope is None:
            if mine is not None and mine["expires"] > time and h.address == mine["address"]:
                return True  # the lease it already has is still good
            self._no_lease(h, table)
            return False
        reserved = next((r["address"] for r in scope.reservations if r["mac"] == h.mac), None)
        pool = self._pool(scope)
        if reserved is not None:
            address = reserved
        elif mine is not None and mine["address"] in pool:
            address = mine["address"]
        else:
            taken = {l["address"] for l in scope.leases}
            address = next((a for a in pool if a not in taken), None)
        if address is None:
            self._no_lease(h, scope)
            return False
        scope.leases = [l for l in scope.leases if l["mac"] != h.mac and l["address"] != address]
        scope.leases.append({"address": address, "mac": h.mac, "name": h.name, "expires": _later(time, scope.lease_hours)})
        scope.leases.sort(key=lambda l: _n(l["address"]))
        h.address, h.prefix, h.gateway = address, self.segment(h.segment)["net"].prefixlen, scope.router
        if h.dns_mode == "dhcp":
            h.dns = list(scope.dns)
        return True

    def _no_lease(self, h: Host, scope: Optional[Scope]) -> None:
        if scope is not None:
            scope.leases = [l for l in scope.leases if l["mac"] != h.mac]
        if not h.address or ipaddress.ip_address(h.address) not in APIPA:
            octets = [int(part, 16) for part in h.mac.split("-")]
            h.address = f"169.254.{max(1, min(254, octets[4]))}.{max(1, min(254, octets[5]))}"
        h.prefix, h.gateway = 16, ""
        if h.dns_mode == "dhcp":
            h.dns = []

    def _settle(self, time: str) -> None:
        """Every DHCP machine renews. Leases that have run out, for devices that are no longer here, are dropped first."""
        present = {h.mac for h in self.hosts if h.mode == "dhcp" and h.link}
        for scope in self.scopes:
            scope.leases = [l for l in scope.leases if l["expires"] > time or l["mac"] in present]
        clients = [h for h in self.hosts if h.mode == "dhcp" and h.link]

        def rank(h: Host) -> int:
            scope = self._scope_on(h.segment)
            if scope is None:
                return 2
            if any(r["mac"] == h.mac for r in scope.reservations):
                return 0
            return 1 if any(l["mac"] == h.mac and l["address"] in self._pool(scope) for l in scope.leases) else 2

        for h in sorted(clients, key=rank):
            self._renew(h, time)

    def _settled(self) -> "NetConfig":
        clone = copy.copy(self)
        clone.hosts, clone.scopes = copy.deepcopy(self.hosts), copy.deepcopy(self.scopes)
        clone._settle(self.after)
        return clone

    # ---- evidence for the instructor ---------------------------------------------------

    def valid_check(self, name, value) -> bool:
        if name not in CHECKS or not isinstance(value, list) or not value:
            return False
        if name in HOST_CHECKS:
            return all(self.host(entry) is not None for entry in value)
        if name == "net_no_conflicts":
            return all(self.segment(entry) is not None for entry in value)
        size = 3 if name == "net_resolves" else 2
        if not all(isinstance(entry, (list, tuple)) and len(entry) == size and self.host(entry[0]) is not None
                   and isinstance(entry[1], str) and entry[1].strip() for entry in value):
            return False
        if name == "net_reaches":
            return all(_ip(target) is not None or self._name_ok(target) for _, target in value)
        if name == "net_resolves":
            return all(self._name_ok(entry[1]) and _ip(entry[2]) is not None for entry in value)
        return all(_ip(entry[1]) is not None for entry in value)

    @staticmethod
    def _name_ok(name: str) -> bool:
        return len(name) <= 120 and all(LABEL_RE.fullmatch(part) for part in name.lower().rstrip(".").split("."))

    def check(self, name, value) -> Optional[bool]:
        """Whether a check is met, once every DHCP machine has renewed. None when the check cannot be read."""
        if not self.valid_check(name, value):
            return None
        if name == "net_unchanged":
            return all(self.host(entry).settings() == self._loaded[self.host(entry).name] for entry in value)
        after = self._settled()
        if name == "net_addressed":
            return all(after.host(entry).mode == "dhcp" and after._lease_of(after.host(entry)) is not None for entry in value)
        if name == "net_keeps_address":
            return all(after.host(who).address == _ip(address) for who, address in value)
        if name == "net_no_conflicts":
            return not any(after._conflict(after.segment(entry)) for entry in value)
        if name == "net_resolves":
            return all(set(after._lookup(after.host(who), query)["addresses"]) == {_ip(address)} for who, query, address in value)
        return all(after._reaches(after.host(who), target) for who, target in value)

    def _reaches(self, h: Host, target: str) -> bool:
        address = _ip(target)
        if address is None:
            found = self._lookup(h, target)["addresses"]
            if not found:
                return False
            address = found[0]
        return self._trip(h, address)[0] == "ok"

    def _conflict(self, segment: dict) -> bool:
        """Two machines hold one address, or a fixed address sits where the scope will lease."""
        held = [h.address for h in self.hosts if h.segment == segment["name"] and h.link and h.address
                and ipaddress.ip_address(h.address) not in APIPA] + [segment["gateway"]]
        if len(set(held)) != len(held):
            return True
        scope = self._scope_on(segment["name"])
        if scope is None or not scope.enabled:
            return False
        pool = set(self._pool(scope))
        fixed = [h.address for h in self.hosts if h.segment == segment["name"] and h.mode == "static"] + [segment["gateway"]]
        return any(address in pool for address in fixed)

    def reveal_followups(self) -> int:
        """Time passes: every DHCP machine renews, and the servers log what follows. Happens once, and ends changes."""
        if self.followups_revealed:
            return 0
        self.followups_revealed = True
        self._settle(self.after)
        self.now = self.after
        due = [item for item in self._followups
               if all((self.check(name, value) is True) == wanted for wanted, name, value in item["when"])]
        self.log.extend(dict(item["event"]) for item in due)
        return len(due)

    def record(self, obj: str, change: str) -> None:
        self.changes.append({"object": obj, "change": change})
        del self.changes[:-MAX_CHANGES]

    def snapshot(self) -> List[dict]:
        return [dict(row) for row in self.changes]


# ---- reading ---------------------------------------------------------------------------------

def _need_host(net: NetConfig, text: str) -> Host:
    found = net.host(text)
    if found is None:
        raise _Mistake(f"Error: no machine named {_text(text, 40)}. See 'show hosts'.")
    return found


def _need_scope(net: NetConfig, text: str) -> Scope:
    found = net.scope(text)
    if found is None:
        raise _Mistake(f"Error: no scope named {_text(text, 40)}. See 'show dhcp'.")
    return found


def _need_zone(net: NetConfig, text: str) -> dict:
    found = net.zone(text)
    if found is None:
        raise _Mistake(f"Error: no zone named {_text(text, 60)}. See 'show dns'.")
    return found


def _in_use(net: NetConfig, scope: Scope) -> str:
    low, high = _n(scope.first), _n(scope.last)
    usable = [n for n in range(low, high + 1) if not net._excluded(scope, str(ipaddress.IPv4Address(n)))]
    used = {l["address"] for l in scope.leases} | {r["address"] for r in scope.reservations}
    return f"{sum(1 for n in usable if str(ipaddress.IPv4Address(n)) in used)} of {len(usable)}"


def _show_host(net: NetConfig, name: str) -> ToolResult:
    if name.lower() == net.router["name"].lower():
        lines = [f"{net.router['name']}   router"] + [f"  {s['name']:<12} {s['gateway']}   ({s['net']})" for s in net.segments]
        lines.append(f"  Internet link: {'up' if net.router['wan_up'] else 'down'}")
        return ToolResult(True, "\n".join(lines), count=1)
    h = _need_host(net, name)
    lines = [
        f"{h.name}   {h.kind}" + (f"   {h.location}" if h.location else ""),
        f"  Description:  {h.description or '(none)'}",
        f"  Network:      {h.segment}   cable {'connected' if h.link else 'not connected'}",
        f"  MAC address:  {h.mac}",
        f"  Addressing:   {'automatic (DHCP)' if h.mode == 'dhcp' else 'fixed (typed in on the machine)'}",
        f"  Address:      {h.address or '(none)'}" + (f"   mask {_mask(h.prefix)}" if h.address else ""),
        f"  Gateway:      {h.gateway or '(none)'}",
        f"  DNS servers:  {', '.join(h.dns) or '(none)'}" + ("   (from DHCP)" if h.dns_mode == "dhcp" else "   (typed in)"),
    ]
    return ToolResult(True, "\n".join(lines), count=1)


def _show_scope(net: NetConfig, scope: Scope) -> ToolResult:
    segment = net.segment(scope.segment)
    lines = [
        f"Scope {scope.name}   [{'enabled' if scope.enabled else 'disabled'}]",
        f"  Network:           {scope.segment}   {segment['net']}",
        f"  Range:             {scope.first} - {scope.last}",
        f"  Router handed out: {scope.router}",
        f"  DNS handed out:    {', '.join(scope.dns)}",
        f"  Lease time:        {_hours(scope.lease_hours)}",
        "  Exclusions:        " + (", ".join(f"{a} - {b}" if a != b else a for a, b in scope.exclusions) or "(none)"),
        "  Reservations:" + ("" if scope.reservations else "      (none)"),
    ]
    lines += [f"    {r['mac']}  {r['address']}  {r['name']}".rstrip() for r in scope.reservations]
    lines.append(f"  Addresses in use:  {_in_use(net, scope)}")
    return ToolResult(True, "\n".join(lines), count=1)


def _show(net: NetConfig, words: List[str], raw: List[str]) -> ToolResult:
    what = words[1] if len(words) > 1 else ""
    if words[1:] == ["hosts"]:
        rows = [(h.name, h.kind, h.location or "-", h.segment, "automatic" if h.mode == "dhcp" else "fixed",
                 "connected" if h.link else "not connected") for h in net.hosts]
        return ToolResult(True, clip(_table(("NAME", "KIND", "LOCATION", "NETWORK", "ADDRESSING", "CABLE"), rows)), count=len(rows))
    if what == "host" and len(words) == 3:
        return _show_host(net, raw[2])
    if words[1:] == ["segments"]:
        rows = [(s["name"], str(s["net"]), s["gateway"], s["description"] or "-") for s in net.segments]
        text = _table(("NETWORK", "ADDRESSES", "ROUTER ADDRESS", "DESCRIPTION"), rows)
        return ToolResult(True, f"{text}\nRouter: {net.router['name']}", count=len(rows))
    if words[1:] == ["dhcp"]:
        server = net.host(net.dhcp_server)
        rows = [(s.name, s.segment, f"{s.first} - {s.last}", _in_use(net, s), "enabled" if s.enabled else "disabled") for s in net.scopes]
        text = f"DHCP server: {server.name} ({server.address})\n"
        text += _table(("SCOPE", "NETWORK", "RANGE", "IN USE", "STATE"), rows) if rows else "No scopes."
        return ToolResult(True, clip(text), count=max(1, len(rows)))
    if what == "scope" and len(words) == 3:
        return _show_scope(net, _need_scope(net, raw[2]))
    if what == "leases" and len(words) == 3:
        scope = _need_scope(net, raw[2])
        if not scope.leases:
            return ToolResult(True, f"Scope {scope.name} has no leases.")
        rows = [(l["address"], l["mac"], l["name"] or "-", l["expires"]) for l in scope.leases]
        return ToolResult(True, clip(_table(("ADDRESS", "MAC", "NAME", "EXPIRES"), rows)), count=len(rows))
    if words[1:] == ["dns"]:
        server = net.host(net.dns_server)
        lines = [f"DNS server: {server.name} ({server.address})", f"Forwarders: {', '.join(net.forwarders) or '(none)'}", "Zones:"]
        lines += [f"  {z['name']}   {len(z['records'])} records" for z in net.zones] or ["  (none)"]
        return ToolResult(True, "\n".join(lines), count=max(1, len(net.zones)))
    if what == "zone" and len(words) == 3:
        zone = _need_zone(net, raw[2])
        if not zone["records"]:
            return ToolResult(True, f"Zone {zone['name']} has no records.")
        rows = [(r["name"], r["type"], r["value"]) for r in sorted(zone["records"], key=lambda r: (r["name"], r["type"], r["value"]))]
        return ToolResult(True, clip(f"Zone {zone['name']}\n" + _table(("NAME", "TYPE", "VALUE"), rows)), count=len(rows))
    if what == "log" and len(words) in (2, 3) and (len(words) == 2 or words[2] in ("dhcp", "dns")):
        lines = [e for e in sorted(net.log, key=lambda e: e["time"]) if len(words) == 2 or e["source"] == words[2]]
        if not lines:
            return ToolResult(True, "No log lines.")
        return ToolResult(True, clip("\n".join(f"{e['time']}  {e['source']:<4}  {e['text']}" for e in lines)), count=len(lines))
    usage = {"host": "show host <name>", "scope": "show scope <name>", "leases": "show leases <scope>", "zone": "show zone <name>",
             "log": "show log [dhcp|dns]"}.get(what)
    if usage:
        raise _Mistake(f"Error: Usage: {usage}")
    return ToolResult(False, UNKNOWN_COMMAND)


# ---- the Windows tools -------------------------------------------------------------------------

def _row(label: str, value: str) -> str:
    dots = "".join("." if i % 2 == 0 else " " for i in range(len(label), 33))  # ipconfig puts its dots in fixed columns
    return f"   {label}{dots} :{' ' + value if value else ''}"


def _ipconfig(net: NetConfig, h: Host, full: bool) -> str:
    lines = ["Windows IP Configuration", ""]
    if full:
        lines += [_row("Host Name", h.name), "   Primary Dns Suffix  . . . . . . . : " + net.domain, ""]
    lines += ["" if full else "", "Ethernet adapter Ethernet:", ""]
    if not h.link:
        lines += [_row("Media State", "Media disconnected"), "   Connection-specific DNS Suffix  . :"]
        if full:
            lines += [_row("Physical Address", h.mac)]
        return "\n".join(lines)
    lease = net._lease_of(h) if h.mode == "dhcp" else None
    lines.append("   Connection-specific DNS Suffix  . : " + net.domain if lease or h.mode == "static"
                 else "   Connection-specific DNS Suffix  . :")
    if full:
        lines += [_row("Description", "Ethernet Controller"), _row("Physical Address", h.mac),
                  _row("DHCP Enabled", "Yes" if h.mode == "dhcp" else "No"), _row("Autoconfiguration Enabled", "Yes")]
    if h.address:
        auto = ipaddress.ip_address(h.address) in APIPA and h.mode == "dhcp"
        label = "   Autoconfiguration IPv4 Address. . : " if auto else "   IPv4 Address. . . . . . . . . . . : "
        lines += [label + h.address + ("(Preferred)" if full else ""), _row("Subnet Mask", _mask(h.prefix))]
        if full and lease:
            scope = net._scope_on(h.segment)
            lines += [_row("Lease Obtained", _later(lease["expires"], -scope.lease_hours)), _row("Lease Expires", lease["expires"])]
    lines.append(_row("Default Gateway", h.gateway))
    if full:
        if lease:
            lines.append(_row("DHCP Server", net.host(net.dhcp_server).address))
        lines.append(_row("DNS Servers", h.dns[0] if h.dns else ""))
        lines += [" " * 39 + extra for extra in h.dns[1:]]
    return "\n".join(lines)


def _run_ipconfig(net: NetConfig, h: Host, args: List[str], changes_allowed: bool = True) -> ToolResult:
    switch = args[0].lower() if args else ""
    if len(args) > 1 or switch not in ("", "/all", "/renew", "/release", "/flushdns"):
        raise _Mistake("Error: unrecognized or incomplete command line.\n\nUSAGE:\n    ipconfig [/all | /renew | /release | /flushdns]")
    if switch in ("", "/all"):
        return ToolResult(True, _ipconfig(net, h, switch == "/all"), count=1)
    if switch == "/flushdns":
        return ToolResult(True, "Windows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.", count=1)
    if net.followups_revealed:  # the Verify step looks at the machines as they were when it began
        return ToolResult(False, ACTED_ON)
    if switch == "/release" and not changes_allowed:  # giving an address back takes a machine off the network
        return ToolResult(False, LOCKED)
    if h.mode != "dhcp" or not h.link:
        return ToolResult(True, "Windows IP Configuration\n\nThe operation failed as no adapter is in the state permissible for\n"
                                "this operation.", count=1)
    if switch == "/release":
        scope = net._scope_on(h.segment)
        if scope is not None:
            scope.leases = [l for l in scope.leases if l["mac"] != h.mac]
        h.address, h.gateway = "", ""
        if h.dns_mode == "dhcp":
            h.dns = []
        net.record(h.name, "released its address")
        return ToolResult(True, _ipconfig(net, h, False), count=1, delta={"host": h.name, "released": True})
    before = h.address
    if net._renew(h, net.now):
        if h.address != before:
            net.record(h.name, f"renewed its address: {h.address}")
        return ToolResult(True, _ipconfig(net, h, False), count=1, delta={"host": h.name, "renewed": h.address})
    return ToolResult(True, "Windows IP Configuration\n\nAn error occurred while renewing interface Ethernet : unable to contact your "
                            "DHCP server. Request has timed out.", count=1)


def _target(net: NetConfig, h: Host, text: str) -> Tuple[Optional[str], str]:
    """(address, the name it was asked by or '') for something a student typed after ping or tracert."""
    address = _ip(text)
    if address is not None:
        return address, ""
    if not NetConfig._name_ok(text):
        return None, _text(text, 80)
    found = net._lookup(h, text)
    return (found["addresses"][0], found["name"] if "." in text else net._fqdn(text)) if found["addresses"] else (None, _text(text, 80))


def _ping(net: NetConfig, h: Host, args: List[str]) -> ToolResult:
    if len(args) != 1 or len(args[0]) > 255:
        raise _Mistake("Usage: ping <name or address>")
    address, name = _target(net, h, args[0])
    if address is None:
        return ToolResult(True, f"Ping request could not find host {name}. Please check the name and try again.", count=1)
    status, hops = net._trip(h, address)
    shown = f"{name} [{address}]" if name else address
    local = len(hops) == 1
    outside = net._segment_of(address) is None and not address.startswith("127.") and address != h.address
    ttl = 64 if status == "ok" and local and address != h.address and net._holder(h.segment, address, h) == ROUTER else (
        56 if outside else 128 if local else 127)
    time, ms = ("time=14ms", 14) if outside else ("time<1ms", 0) if local else ("time=1ms", 1)
    line = {"ok": f"Reply from {address}: bytes=32 {time} TTL={ttl}",
            "unreachable": f"Reply from {h.address}: Destination host unreachable.",
            "net_unreachable": f"Reply from {h.gateway}: Destination net unreachable.",
            "timeout": "Request timed out.", "failure": "PING: transmit failed. General failure."}[status]
    received = 0 if status in ("timeout", "failure") else 4
    lines = ["", f"Pinging {shown} with 32 bytes of data:"] + [line] * 4 + [
        "", f"Ping statistics for {address}:",
        f"    Packets: Sent = 4, Received = {received}, Lost = {4 - received} ({(4 - received) * 25}% loss),"]
    if status == "ok":
        lines += ["Approximate round trip times in milli-seconds:", f"    Minimum = {ms}ms, Maximum = {ms}ms, Average = {ms}ms"]
    return ToolResult(True, "\n".join(lines), count=1)


def _tracert(net: NetConfig, h: Host, args: List[str]) -> ToolResult:
    args = [a for a in args if a.lower() != "-d"]
    if len(args) != 1 or len(args[0]) > 255:
        raise _Mistake("Usage: tracert [-d] <name or address>")
    address, name = _target(net, h, args[0])
    if address is None:
        return ToolResult(True, f"Unable to resolve target system name {name}.", count=1)
    status, hops = net._trip(h, address)
    head = f"Tracing route to {name} [{address}]\nover a maximum of 30 hops:" if name else f"Tracing route to {address} over a maximum of 30 hops"
    lines = ["", head, ""]

    def answered(number: int, hop: str) -> str:
        ms = "<1 ms" if number == 1 else f"{min(number - 1, 3) if net._segment_of(hop) else 10 + number} ms"
        return f"{number:>3}  " + "  ".join(f"{ms:>6}" for _ in range(3)) + f"  {hop}"

    lines += [answered(i + 1, hop) for i, hop in enumerate(hops)]
    number = len(hops) + 1
    if status == "failure":
        lines.append("  1  Transmit error: code 1231.")
    elif status == "unreachable":
        lines.append(f"{number:>3}  {h.name} [{h.address}]  reports: Destination host unreachable.")
    elif status == "net_unreachable":
        lines.append(f"{number:>3}  {h.gateway}  reports: Destination net unreachable.")
    elif status == "timeout":
        lines += [f"{n:>3}     *        *        *     Request timed out." for n in range(number, number + 3)]
        lines.append("     (the same for every hop up to 30)")
    lines += ["", "Trace complete."]
    return ToolResult(True, "\n".join(lines), count=1)


def _nslookup(net: NetConfig, h: Host, args: List[str]) -> ToolResult:
    if not 1 <= len(args) <= 2 or len(args[0]) > 255:
        raise _Mistake("Usage: nslookup <name> [<DNS server address>]")
    server = None
    if len(args) == 2:
        server = _ip(args[1])
        if server is None:
            raise _Mistake("Usage: nslookup <name> [<DNS server address>]   Give the server as an address.")
    asked = _text(args[0], 80)
    if not NetConfig._name_ok(args[0]):
        raise _Mistake(f"*** {asked} is not a name this tool can look up.")
    found = net._lookup(h, args[0], server)
    timed_out = "DNS request timed out.\n    timeout was 2 seconds."
    if found["status"] == "noserver":
        return ToolResult(True, "*** Default servers are not available\nServer:  UnKnown\nAddress:  127.0.0.1\n\n"
                                f"*** UnKnown can't find {asked}: No response from server", count=1)
    if found["status"] == "timeout":
        return ToolResult(True, f"{timed_out}\nServer:  UnKnown\nAddress:  {found['server']}\n\n{timed_out}\n{timed_out}\n"
                                "*** Request to UnKnown timed-out", count=1)
    who = net._server_name(found["server"])
    head = f"Server:  {who}\nAddress:  {found['server']}\n\n"
    if found["status"] == "nx":
        return ToolResult(True, f"{head}*** {who} can't find {asked}: Non-existent domain", count=1)
    addresses = found["addresses"]
    body = "" if found["authoritative"] else "Non-authoritative answer:\n"
    body += f"Name:    {found['name']}\n"
    body += f"Address:  {addresses[0]}" if len(addresses) == 1 else "Addresses:  " + "\n\t  ".join(addresses)
    if found["aliases"]:
        body += "\nAliases:  " + "\n\t  ".join(found["aliases"])
    return ToolResult(True, head + body, count=len(addresses))


def _arp(net: NetConfig, h: Host, args: List[str]) -> ToolResult:
    if [a.lower() for a in args] != ["-a"]:
        raise _Mistake("Usage: arp -a")
    if not h.link or not h.address or ipaddress.ip_address(h.address) in APIPA:
        return ToolResult(True, "No ARP Entries Found.", count=1)
    net_of, segment = net._net_of(h), net.segment(h.segment)
    entries: Dict[str, str] = {}
    if ipaddress.ip_address(segment["gateway"]) in net_of:
        entries[segment["gateway"]] = f"02-00-5E-00-{net.segments.index(segment):02X}-01"
    for other in net.hosts:
        if (other is not h and other.segment == h.segment and other.link and other.address and other.address != h.address
                and ipaddress.ip_address(other.address) in net_of):
            entries.setdefault(other.address, other.mac)
    if not entries:
        return ToolResult(True, "No ARP Entries Found.", count=1)
    lines = ["", f"Interface: {h.address} --- 0x4", "  Internet Address      Physical Address      Type"]
    lines += [f"  {address:<22}{mac.lower():<22}dynamic" for address, mac in sorted(entries.items(), key=lambda e: _n(e[0]))]
    return ToolResult(True, "\n".join(lines), count=len(entries))


def _on(net: NetConfig, raw: List[str], changes_allowed: bool = True) -> ToolResult:
    if len(raw) < 3:
        raise _Mistake("Error: Usage: on <host> <tool>   The tools are ipconfig, ping, tracert, nslookup and arp -a.")
    h = _need_host(net, raw[1])
    if not h.shell:
        raise _Mistake(f"Error: {h.name} is a {h.kind}: it has no command line to run tools on. 'show host {h.name}' shows its settings.")
    tool, args = raw[2].lower(), raw[3:]
    run = {"ipconfig": _run_ipconfig, "ping": _ping, "tracert": _tracert, "nslookup": _nslookup, "arp": _arp}.get(tool)
    if run is None:
        raise _Mistake(f"'{_text(raw[2], 40)}' is not recognized as an internal or external command,\noperable program or batch file.")
    return run(net, h, args, changes_allowed) if run is _run_ipconfig else run(net, h, args)


# ---- changes -----------------------------------------------------------------------------------

def _done(net: NetConfig, obj: str, change: str, message: str, delta: dict) -> ToolResult:
    net.record(obj, change)
    return ToolResult(True, message, count=1, delta=delta)


def _one_ip(text: str, what: str) -> str:
    address = _ip(text)
    if address is None:
        raise _Mistake(f"Error: {_text(text, 40)} is not an address. {what}")
    return address


def _set_scope(net: NetConfig, raw: List[str]) -> ToolResult:
    usage = "Error: Usage: set scope <name> range <first> <last> | router <address> | dns <address>[,<address>] | lease <hours>h or <days>d"
    if len(raw) < 5:
        raise _Mistake(usage)
    scope, what, rest = _need_scope(net, raw[2]), raw[3].lower(), raw[4:]
    if scope.protected:
        raise _Mistake(DENIED)
    segment, obj = net.segment(scope.segment), f"scope {scope.name}"
    if what == "range":
        if len(rest) != 2:
            raise _Mistake("Error: Usage: set scope <name> range <first address> <last address>")
        first, last = _one_ip(rest[0], "A range needs two addresses."), _one_ip(rest[1], "A range needs two addresses.")
        problem = net._range_problem(segment, first, last)
        if problem:
            raise _Mistake(f"Error: {problem}.")
        scope.first, scope.last = first, last
        scope.exclusions = [(a, b) for a, b in scope.exclusions if _n(first) <= _n(a) and _n(b) <= _n(last)]
        return _done(net, obj, f"range set to {first} - {last}", f"Scope {scope.name}: range is now {first} - {last}.",
                     {"scope": scope.name, "range": f"{first}-{last}"})
    if what == "router":
        if len(rest) != 1:
            raise _Mistake("Error: Usage: set scope <name> router <address>")
        router = _one_ip(rest[0], "The router option is one address.")
        if ipaddress.ip_address(router) not in segment["net"]:
            raise _Mistake(f"Error: the router handed out by this scope must be an address in {segment['net']}.")
        scope.router = router
        return _done(net, obj, f"router option set to {router}", f"Scope {scope.name}: machines will be given the gateway {router}.",
                     {"scope": scope.name, "router": router})
    if what == "dns":
        servers = _addresses(" ".join(rest))
        if servers is None:
            raise _Mistake("Error: Usage: set scope <name> dns <address>[,<address>]   Give one to four addresses, each once.")
        scope.dns = servers
        return _done(net, obj, f"DNS option set to {', '.join(servers)}",
                     f"Scope {scope.name}: machines will be given the DNS servers {', '.join(servers)}.",
                     {"scope": scope.name, "dns": ", ".join(servers)})
    if what == "lease":
        match = re.fullmatch(r"(\d{1,4})([hd])", rest[0].lower()) if len(rest) == 1 else None
        hours = int(match.group(1)) * (24 if match.group(2) == "d" else 1) if match else 0
        if not 1 <= hours <= MAX_LEASE_HOURS:
            raise _Mistake("Error: Usage: set scope <name> lease <hours>h or <days>d   For example 8h or 2d. The longest is 365d.")
        scope.lease_hours = hours
        return _done(net, obj, f"lease time set to {_hours(hours)}", f"Scope {scope.name}: new leases will last {_hours(hours)}.",
                     {"scope": scope.name, "lease_hours": hours})
    raise _Mistake(usage)


def _pair(scope: Scope, rest: List[str], usage: str) -> Tuple[str, str]:
    if not 1 <= len(rest) <= 2:
        raise _Mistake(f"Error: Usage: {usage}")
    first = _one_ip(rest[0], "An exclusion is one address, or a first and a last.")
    last = _one_ip(rest[1], "An exclusion is one address, or a first and a last.") if len(rest) == 2 else first
    return first, last


def _scope_list(net: NetConfig, words: List[str], raw: List[str]) -> ToolResult:
    """Exclusions, reservations and leases."""
    verb, what = words[0], words[1]
    if len(raw) < 3:
        raise _Mistake(f"Error: Usage: {verb} {what} <scope> ...")
    scope = _need_scope(net, raw[2])
    if scope.protected:
        raise _Mistake(DENIED)
    rest, obj = raw[3:], f"scope {scope.name}"
    if what == "exclusion":
        first, last = _pair(scope, rest, f"{verb} exclusion <scope> <first> [<last>]")
        shown = first if first == last else f"{first} - {last}"
        if verb == "add":
            if _n(first) > _n(last) or not _n(scope.first) <= _n(first) or not _n(last) <= _n(scope.last):
                raise _Mistake(f"Error: an exclusion must lie inside the scope's range, {scope.first} - {scope.last}, first address first.")
            if (first, last) in scope.exclusions:
                raise _Mistake("Error: that exclusion is already there.")
            if len(scope.exclusions) >= 50:
                raise _Mistake("Error: this scope already has 50 exclusions, which is the most it can hold.")
            scope.exclusions.append((first, last))
            return _done(net, obj, f"excluded {shown}", f"Scope {scope.name}: {shown} will not be leased.", {"scope": scope.name, "excluded": shown})
        if (first, last) not in scope.exclusions:
            raise _Mistake("Error: the scope has no exclusion written that way. See 'show scope'.")
        scope.exclusions.remove((first, last))
        return _done(net, obj, f"removed the exclusion {shown}", f"Scope {scope.name}: {shown} can be leased again.",
                     {"scope": scope.name, "exclusion_removed": shown})
    if what == "reservation" and verb == "add":
        if len(rest) != 2:
            raise _Mistake("Error: Usage: add reservation <scope> <mac> <address>")
        mac = _mac(rest[0])
        if mac is None:
            raise _Mistake(f"Error: {_text(rest[0], 40)} is not a MAC address. One looks like 00-1A-2B-3C-4D-5E.")
        address = _one_ip(rest[1], "A reservation needs the address to keep for the machine.")
        if not _n(scope.first) <= _n(address) <= _n(scope.last):
            raise _Mistake(f"Error: a reservation must be an address inside the scope's range, {scope.first} - {scope.last}.")
        if any(r["mac"] == mac for r in scope.reservations):
            raise _Mistake(f"Error: {mac} already has a reservation in this scope.")
        if any(r["address"] == address for r in scope.reservations):
            raise _Mistake(f"Error: {address} is already reserved for another machine.")
        if len(scope.reservations) >= 100:
            raise _Mistake("Error: this scope already has 100 reservations, which is the most it can hold.")
        owner = next((h.name for h in net.hosts if h.mac == mac), "")
        scope.reservations.append({"mac": mac, "address": address, "name": owner})
        return _done(net, obj, f"reserved {address} for {mac}", f"Scope {scope.name}: {address} is reserved for {mac}.",
                     {"scope": scope.name, "reserved": f"{mac} {address}"})
    if len(rest) != 1:
        raise _Mistake(f"Error: Usage: remove {what} <scope> <address>")
    address = _one_ip(rest[0], f"Give the address of the {what}.")
    if what == "reservation":
        found = next((r for r in scope.reservations if r["address"] == address), None)
        if found is None:
            raise _Mistake(f"Error: the scope has no reservation for {address}.")
        scope.reservations.remove(found)
        return _done(net, obj, f"removed the reservation of {address}", f"Scope {scope.name}: {address} is no longer reserved.",
                     {"scope": scope.name, "reservation_removed": address})
    found = next((l for l in scope.leases if l["address"] == address), None)
    if found is None:
        raise _Mistake(f"Error: the scope has no lease for {address}. See 'show leases {scope.name}'.")
    scope.leases.remove(found)
    label = f"{address} ({found['name']})" if found["name"] else address
    return _done(net, obj, f"removed the lease for {label}", f"Scope {scope.name}: the lease for {label} is removed.",
                 {"scope": scope.name, "lease_removed": address})


def _record(net: NetConfig, words: List[str], raw: List[str]) -> ToolResult:
    add = words[0] == "add"
    usage = ("Error: Usage: add record <zone> <name> A <address>   or   add record <zone> <name> CNAME <target>" if add
             else "Error: Usage: remove record <zone> <name> [<value>]")
    if len(raw) < 4 or (add and len(raw) != 6) or (not add and len(raw) > 5):
        raise _Mistake(usage)
    zone = _need_zone(net, raw[2])
    if zone["protected"]:
        raise _Mistake(DENIED)
    name = raw[3].lower().rstrip(".")
    if name.endswith("." + zone["name"]):
        name = name[: -len(zone["name"]) - 1]
    if add:
        kind, value = raw[4].upper(), raw[5].lower()
        problem = net._record_problem(zone, name, kind, value)
        if problem:
            raise _Mistake(f"Error: {problem}.")
        if sum(len(z["records"]) for z in net.zones) >= MAX_RECORDS:
            raise _Mistake(f"Error: the DNS server already holds {MAX_RECORDS} records, which is the most it can hold.")
        value = _ip(value) or value
        zone["records"].append({"name": name, "type": kind, "value": value})
        shown = f"{name} {kind} {value}"
        return _done(net, f"zone {zone['name']}", f"added {shown}", f"Zone {zone['name']}: added {shown}.", {"zone": zone["name"], "added": shown})
    wanted = raw[4].lower() if len(raw) == 5 else None
    found = [r for r in zone["records"] if r["name"] == name and (wanted is None or r["value"] == wanted)]
    if not found:
        raise _Mistake(f"Error: the zone has no record like that. See 'show zone {zone['name']}'.")
    zone["records"] = [r for r in zone["records"] if r not in found]
    shown = "; ".join(f"{r['name']} {r['type']} {r['value']}" for r in found)
    return _done(net, f"zone {zone['name']}", f"removed {shown}", f"Zone {zone['name']}: removed {shown}.", {"zone": zone["name"], "removed": shown})


def _set_host(net: NetConfig, words: List[str], raw: List[str]) -> ToolResult:
    usage = ("Error: Usage: set host <name> ip dhcp | ip static <address> <mask or /prefix> [<gateway>] | gateway <address> or none | "
             "dns dhcp or <address>[,<address>]")
    if len(raw) < 5:
        raise _Mistake(usage)
    h, what, rest = _need_host(net, raw[2]), words[3], raw[4:]
    if h.protected:
        raise _Mistake(DENIED)
    if what == "ip" and [r.lower() for r in rest] == ["dhcp"]:
        if h.mode == "dhcp":
            raise _Mistake(f"Error: {h.name} already gets its address from DHCP.")
        h.mode = "dhcp"
        h.address, h.gateway = "", ""
        got = net._renew(h, net.now)
        return _done(net, h.name, "set to get its address from DHCP",
                     f"{h.name}: set to DHCP. " + (f"It was given {h.address}." if got else "No DHCP server gave it an address."),
                     {"host": h.name, "ip": "dhcp", "address": h.address})
    if what == "ip" and rest[0].lower() == "static":
        parts = rest[1:]
        if parts and "/" in parts[0]:
            parts = [parts[0].split("/", 1)[0], "/" + parts[0].split("/", 1)[1]] + parts[1:]
        if not 2 <= len(parts) <= 3:
            raise _Mistake("Error: Usage: set host <name> ip static <address> <mask or /prefix> [<gateway>]   "
                           "For example: ip static 10.1.10.60 255.255.255.0 10.1.10.1")
        address, prefix = _one_ip(parts[0], "A fixed address needs an address, a mask and usually a gateway."), _prefix(parts[1])
        if prefix is None:
            raise _Mistake(f"Error: {_text(parts[1], 40)} is not a subnet mask. One looks like 255.255.255.0 or /24.")
        gateway = _one_ip(parts[2], "The gateway is one address.") if len(parts) == 3 else ""
        own = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
        if ipaddress.ip_address(address) in (own.network_address, own.broadcast_address):
            raise _Mistake(f"Error: {address} is the network's own address or its broadcast address with that mask. A machine cannot use it.")
        h.mode, h.dns_mode, h.address, h.prefix, h.gateway = "static", "static", address, prefix, gateway
        shown = f"{address} mask {_mask(prefix)}" + (f" gateway {gateway}" if gateway else " with no gateway")
        return _done(net, h.name, f"given the fixed address {shown}", f"{h.name}: fixed address {shown}.",
                     {"host": h.name, "ip": f"static {address}/{prefix}", "gateway": gateway})
    if what == "gateway":
        if len(rest) != 1:
            raise _Mistake("Error: Usage: set host <name> gateway <address>   or   gateway none")
        if h.mode == "dhcp":
            raise _Mistake(f"Error: {h.name} gets its gateway from DHCP. Change what the scope hands out, or give the machine a fixed address.")
        gateway = "" if rest[0].lower() == "none" else _one_ip(rest[0], "The gateway is one address, or none.")
        h.gateway = gateway
        return _done(net, h.name, f"gateway set to {gateway or 'none'}", f"{h.name}: gateway is now {gateway or 'none'}.",
                     {"host": h.name, "gateway": gateway or "none"})
    if what == "dns":
        if [r.lower() for r in rest] == ["dhcp"]:
            if h.mode != "dhcp":
                raise _Mistake(f"Error: {h.name} has a fixed address, so its DNS servers have to be typed in too.")
            h.dns_mode = "dhcp"
            scope = net._scope_on(h.segment)
            h.dns = list(scope.dns) if scope is not None and net._lease_of(h) is not None else []
            return _done(net, h.name, "DNS servers set to come from DHCP", f"{h.name}: DNS servers now come from DHCP.",
                         {"host": h.name, "dns": "dhcp"})
        servers = _addresses(" ".join(rest))
        if servers is None:
            raise _Mistake("Error: Usage: set host <name> dns dhcp   or   dns <address>[,<address>]   Give one to four addresses, each once.")
        h.dns_mode, h.dns = "static", servers
        return _done(net, h.name, f"DNS servers set to {', '.join(servers)}", f"{h.name}: DNS servers are now {', '.join(servers)}.",
                     {"host": h.name, "dns": ", ".join(servers)})
    raise _Mistake(usage)


def _change(net: NetConfig, words: List[str], raw: List[str]) -> ToolResult:
    verb, what = words[0], words[1] if len(words) > 1 else ""
    if verb == "set" and what == "scope":
        return _set_scope(net, raw)
    if verb == "set" and what == "host":
        return _set_host(net, words, raw)
    if verb in ("enable", "disable") and what == "scope":
        if len(raw) != 3:
            raise _Mistake(f"Error: Usage: {verb} scope <name>")
        scope = _need_scope(net, raw[2])
        if scope.protected:
            raise _Mistake(DENIED)
        if scope.enabled == (verb == "enable"):
            raise _Mistake(f"Error: scope {scope.name} is already {verb}d.")
        scope.enabled = verb == "enable"
        return _done(net, f"scope {scope.name}", f"{verb}d", f"Scope {scope.name}: {verb}d.", {"scope": scope.name, "enabled": scope.enabled})
    if (verb, what) in (("add", "exclusion"), ("remove", "exclusion"), ("add", "reservation"), ("remove", "reservation"), ("remove", "lease")):
        return _scope_list(net, words, raw)
    if verb in ("add", "remove") and what == "record":
        return _record(net, words, raw)
    return ToolResult(False, UNKNOWN_COMMAND)


def run_netconfig(text: str, net: NetConfig, changes_allowed: bool = True) -> ToolResult:
    """Run one network console command. Never raises on student input."""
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
            return _show(net, words, raw)
        if words[0] == "on":
            return _on(net, raw, changes_allowed)
        if words[0] in CHANGE_VERBS:
            if net.followups_revealed:
                return ToolResult(False, ACTED_ON)
            if not changes_allowed:
                return ToolResult(False, LOCKED)
            return _change(net, words, raw)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, "\n".join(_text(line, 300) for line in str(exc).split("\n")[:6]))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
