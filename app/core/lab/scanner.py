"""Simulated port scanner with nmap-style commands and output.

    nmap -Pn -sV -p 1-1024 10.40.2.5

A scan is run from one fixed machine in the world (the scanner). What it shows is
worked out from the world's firewall rules and the services each host listens on:

    open      the firewall lets the scanner reach the port, and a service listens
    closed    the firewall lets the scanner reach the port, and nothing listens
    filtered  the firewall drops the probe, so there is no answer either way

Change a rule and the next scan changes with it. Output comes from this code only,
and student input never raises.
"""
from __future__ import annotations

from typing import List, Optional, Tuple
import ipaddress

from core.lab.network import MAX_OUTPUT_CHARS, Host, Network, ToolResult, clip, digits

__all__ = ["MAX_OUTPUT_CHARS", "run_scan"]

MAX_COMMAND_CHARS = 400
MAX_LISTED = 10  # a state with more ports than this is summed up in a "Not shown" line

FAST_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5900, 8080, 8443]
TOP_PORTS = sorted(FAST_PORTS + [
    7, 20, 26, 37, 69, 79, 81, 88, 106, 111, 113, 119, 123, 137, 138, 144, 161, 179, 199, 389,
    427, 444, 465, 500, 502, 513, 514, 515, 543, 544, 548, 554, 587, 631, 636, 646, 873, 990, 1025, 1026,
    1027, 1028, 1029, 1110, 1521, 1720, 1723, 1755, 1883, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3268, 3986, 4899,
    5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 6000, 6001, 6646, 8000, 8008, 8009, 8081, 8888, 9100,
])
SERVICE_NAMES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos-sec",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 502: "modbus", 514: "shell", 515: "printer", 587: "submission",
    631: "ipp", 636: "ldapssl", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 1883: "mqtt",
    2049: "nfs", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 8080: "http-proxy",
    8443: "https-alt", 9100: "jetdirect",
}
NO_OP_OPTIONS = {"-sT", "-sS", "-n", "-v", "-T0", "-T1", "-T2", "-T3", "-T4", "-T5"}
UNSUPPORTED = ("-sU", "-O", "-A", "-sn", "-sC", "-6", "--script", "-oN", "-oX", "-oG", "-iL")
BAD_PORTS = (
    "Error #485: Your port specifications are illegal.  "
    "Forms this scanner accepts: -p 22   -p 80,443   -p 1-1024   -p-\nQUITTING!"
)
DISCOVERY_PORTS = (80, 443)  # without -Pn, a host counts as up only if one of these answers
NO_TARGETS = "WARNING: No targets were specified, so 0 hosts scanned.\nNmap done: 0 IP addresses (0 hosts up) scanned"
HELP_TEXT = (
    "Nmap 7.94 (simulated for this lab)\n"
    "Usage: nmap [options] <target>\n"
    "TARGET: one address (10.1.2.3), one host name, or one network of /24 or smaller (10.1.2.0/24)\n"
    "OPTIONS:\n"
    "  -Pn          treat the host as up: scan it even if it does not answer\n"
    "               (without -Pn, a host is scanned only if port 80 or 443 gives any answer)\n"
    "  -p <ports>   ports to scan: -p 22  -p 80,443  -p 1-1024\n"
    "  -p-          scan every port, 1 to 65535\n"
    "  -F           fast scan: the 20 most common ports (real nmap tries 100)\n"
    "  -sV          show what software and version is listening on each open port\n"
    "  -h           this help\n"
    "With no -p, this scanner tries the 100 most common TCP ports. (Real nmap tries 1000.)\n"
    "STATES: open = a service answered. closed = reachable, nothing listening.\n"
    "        filtered = no answer at all, usually because a firewall dropped the probe.\n"
    "Scans are TCP only and run from the machine named on the first line of the output."
)

Ranges = List[Tuple[int, int]]


class _Mistake(Exception):
    """A mistake in what the student typed. The message is shown as-is."""


def _port_ranges(spec: str) -> Ranges:
    """'22', '80,443', '1-1024' or '-' as merged, sorted ranges."""
    if spec == "-":
        return [(1, 65535)]
    pieces = spec.split(",")
    if not spec or len(pieces) > 50:
        raise _Mistake(BAD_PORTS)
    ranges = []
    for piece in pieces:
        low, dash, high = piece.partition("-")
        if not digits(low) or len(piece) > 11 or (dash and not digits(high)):
            raise _Mistake(BAD_PORTS)
        a, b = int(low), int(high) if dash else int(low)
        if not 1 <= a <= b <= 65535:
            raise _Mistake(BAD_PORTS)
        ranges.append((a, b))
    merged: Ranges = []
    for a, b in sorted(ranges):
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _list_ranges(ports: List[int]) -> Ranges:
    return [(p, p) for p in sorted(ports)]


def _parse(text: str):
    """The options and the single target of an nmap command."""
    parts = text.split()
    if not parts or parts[0].lower() != "nmap":
        word = parts[0][:30] if parts else ""
        raise _Mistake(f"bash: {word}: command not found\nThis console runs nmap. Type 'nmap -h' for the options.")
    options = {"pn": False, "versions": False, "ranges": None, "help": False}
    port_options = 0
    targets, i = [], 1
    while i < len(parts):
        part = parts[i]
        if part in ("-h", "--help"):
            options["help"] = True
        elif part == "-Pn":
            options["pn"] = True
        elif part == "-sV":
            options["versions"] = True
        elif part == "-F":
            options["ranges"] = options["ranges"] or _list_ranges(FAST_PORTS)
        elif part in NO_OP_OPTIONS:
            pass
        elif part == "-p":
            i += 1
            port_options += 1
            options["ranges"] = _port_ranges(parts[i] if i < len(parts) else "")
        elif part.startswith("-p"):
            port_options += 1
            options["ranges"] = _port_ranges(part[2:])
        elif part.startswith(UNSUPPORTED):
            raise _Mistake(f"This lab's scanner does not support {part[:20]}. Type 'nmap -h' for what it supports.")
        elif part.startswith("-"):
            raise _Mistake(f"nmap: unrecognized option '{part[:20]}'\nSee the output of nmap -h for a summary of options.")
        else:
            targets.append(part)
        i += 1
    if port_options > 1:
        raise _Mistake("Only 1 -p option allowed, separate multiple ranges with commas.\nQUITTING!")
    return options, targets


def _addresses(target: str, network: Network) -> Tuple[List[str], int]:
    """The addresses a target stands for that are worth looking at, and how many addresses it covers."""
    if "/" in target:
        try:
            block = ipaddress.IPv4Network(target, strict=False)
        except ValueError:
            raise _Mistake(f'Failed to resolve "{target[:40]}".\n{NO_TARGETS}')
        if block.prefixlen < 24:
            raise _Mistake("This lab's scanner accepts a /24 or smaller network, such as 10.1.2.0/24.")
        known = [h.ip for h in network.hosts if ipaddress.IPv4Address(h.ip) in block]
        return sorted(known, key=ipaddress.IPv4Address), block.num_addresses
    try:
        return [str(ipaddress.IPv4Address(target))], 1
    except ValueError:
        if target.lower() == network.scanner["name"].lower():
            return [network.scanner["ip"]], 1
        host = network.host(target)
        if host is None:
            raise _Mistake(f'Failed to resolve "{target[:40]}".\n{NO_TARGETS}')
        return [host.ip], 1


def _split(ranges: Ranges, breaks: List[int]) -> Ranges:
    """Cut the ranges wherever a firewall rule starts or stops, so each piece gets one decision."""
    pieces: Ranges = []
    for low, high in ranges:
        start = low
        for edge in breaks:
            if low < edge <= high:
                pieces.append((start, edge - 1))
                start = edge
        pieces.append((start, high))
    return pieces


def _probe(ip: str, host: Optional[Host], ranges: Ranges, network: Network):
    """Open services, and the closed and filtered port ranges, for one address."""
    services = {s["port"]: s for s in host.services} if host else {}
    opened, closed, filtered = [], [], []
    source = network.scanner["ip"]
    if ip == source:  # the scanner looking at itself: nothing in the way, and it runs no services
        return [], list(ranges), []
    for low, high in _split(ranges, network.port_breaks()):
        if host is None or not network.decide("tcp", source, ip, low).allowed:
            filtered.append((low, high))
            continue
        listening = sorted(p for p in services if low <= p <= high)
        opened.extend(services[p] for p in listening)
        start = low
        for port in listening:
            if start <= port - 1:
                closed.append((start, port - 1))
            start = port + 1
        if start <= high:
            closed.append((start, high))
    return opened, closed, filtered


def _answers_discovery(ip: str, host: Optional[Host], network: Network) -> bool:
    """Whether nmap would see the host as up before scanning: does port 80 or 443 give any answer?"""
    source = network.scanner["ip"]
    if ip == source:
        return True
    return host is not None and any(network.decide("tcp", source, ip, port).allowed for port in DISCOVERY_PORTS)


def _count(ranges: Ranges) -> int:
    return sum(high - low + 1 for low, high in ranges)


def _report(ip: str, host: Optional[Host], found, versions: bool) -> List[str]:
    opened, closed, filtered = found
    label = f"{host.name} ({ip})" if host else ip
    lines = [f"Nmap scan report for {label}", "Host is up."]
    rows = [(s["port"], "open", s["service"], s["version"] if versions else "") for s in opened]
    hidden = []
    for state, ranges, why in (("filtered", filtered, "no-response"), ("closed", closed, "reset")):
        total = _count(ranges)
        if total > MAX_LISTED:
            hidden.append(f"Not shown: {total} {state} tcp ports ({why})")
        else:
            rows.extend((port, state, SERVICE_NAMES.get(port, "unknown"), "")
                        for low, high in ranges for port in range(low, high + 1))
    if not rows:
        total = _count(closed) + _count(filtered)
        lines.append(f"All {total} scanned ports on {label} are in ignored states.")
    lines.extend(hidden)
    if rows:
        rows.sort()
        port_width = max(len(f"{port}/tcp") for port, *_ in rows)
        state_width = max(5, *(len(state) for _, state, _, _ in rows))
        name_width = max(7, *(len(name) for _, _, name, _ in rows))
        header = f"{'PORT'.ljust(port_width)} {'STATE'.ljust(state_width)} {'SERVICE'.ljust(name_width)}"
        lines.append((header + (" VERSION" if versions else "")).rstrip())
        for port, state, name, version in rows:
            line = f"{(str(port) + '/tcp').ljust(port_width)} {state.ljust(state_width)} {name.ljust(name_width)} {version}"
            lines.append(line.rstrip())
    return lines


def run_scan(text: str, network: Network) -> ToolResult:
    """Run one scanner command. Never raises on student input."""
    try:
        text = (text or "").strip()
        if len(text) > MAX_COMMAND_CHARS:
            return ToolResult(False, "bash: command too long. Scan one target with a short list of options.")
        if text.lower() == "help":
            return ToolResult(True, HELP_TEXT, count=1)
        options, targets = _parse(text)
        if options["help"]:
            return ToolResult(True, HELP_TEXT, count=1)
        if not targets:
            return ToolResult(False, NO_TARGETS)
        if len(targets) > 1:
            return ToolResult(False, "This lab's scanner takes one target at a time.")
        addresses, covered = _addresses(targets[0], network)
        ranges = options["ranges"] or _list_ranges(TOP_PORTS)

        lines = [f"Starting Nmap 7.94 (simulated) from {network.scanner['name']} ({network.scanner['ip']})"]
        hosts = {h.ip: h for h in network.hosts}
        up = real = 0
        for ip in addresses:
            host = hosts.get(ip)
            if not options["pn"] and not _answers_discovery(ip, host, network):
                continue
            found = _probe(ip, host, ranges, network)
            if covered > 1 and not (found[0] or found[1]):
                continue  # in a network scan, a silent address is summed up below, real or not
            up += 1
            real += host is not None or ip == network.scanner["ip"]
            lines.extend(_report(ip, host, found, options["versions"]))
            lines.append("")
            if sum(len(line) + 1 for line in lines) > MAX_OUTPUT_CHARS:
                break
        if covered == 1 and not up:
            lines.append("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn")
        if covered > 1 and options["pn"]:
            lines.append(f"Not shown: {covered - up} addresses with every scanned port filtered (no-response)")
            up = covered  # -Pn treats every address as up, whether or not anything is there
        noun = "IP address" if covered == 1 else "IP addresses"
        lines.append(f"Nmap done: {covered} {noun} ({up} host{'' if up == 1 else 's'} up) scanned")
        # count: real machines the scan showed. A step that needs a result is not met by a mistyped address.
        return ToolResult(True, clip("\n".join(lines)), count=real)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "The scan could not be run. Check the command and try again.")
