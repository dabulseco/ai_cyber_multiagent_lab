"""A simulated packet viewer with display filters.

The world file holds a capture: a list of packets with addresses, ports, sizes
and, for traffic that is not encrypted, what was said. A student filters it,
ranks conversations and follows streams. The viewer never says what a packet
means, and it never shows the content of encrypted traffic: only sizes,
addresses and the server name a client asked for. A display filter is read by
a small bounded parser. Everything here is deterministic, and student input
never raises.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
import ipaddress
import re

from core.lab.network import ToolResult, _ip, _text, clip, digits

MAX_PACKETS = 5000
MAX_SHOWN = 40
MAX_PAIRS_SHOWN = 25
MAX_FILTER_CHARS = 400
MAX_TERMS = 40
MAX_DEPTH = 20
MAX_DATA_LINES = 40
PROTOS = ("tcp", "udp", "icmp")
APP_RE = re.compile(r"[a-z0-9-]{0,12}")
TEXT_FIELDS = ("dns.qry.name", "http.host", "http.request.uri", "http.request.method", "http.user_agent", "tls.sni")
ADDRESS_FIELDS = ("ip.addr", "ip.src", "ip.dst")
NUMBER_FIELDS = ("tcp.port", "tcp.srcport", "tcp.dstport", "udp.port", "udp.srcport", "udp.dstport", "frame.len", "frame.number")
COMPARE = {"==": "==", "eq": "==", "!=": "!=", "ne": "!=", ">": ">", "<": "<", ">=": ">=", "<=": "<=", "contains": "contains"}
ALIASES = {"tls.handshake.extensions_server_name": "tls.sni"}  # the name Wireshark uses
WORDS = ("and", "or", "not", "contains", "eq", "ne")
RESERVED_APPS = ("and", "or", "not", "tcp", "udp", "icmp")
TOKEN_RE = re.compile(r'\s*(?:(&&|\|\||==|!=|>=|<=|[()!<>=])|"([^"]*)"|([A-Za-z0-9_.:/\-]+))')

HELP_TEXT = (
    "Packet viewer commands:\n"
    "  summary                    how many packets, over what time, and which protocols\n"
    "  packets [<filter>]         list packets (the first 40 that match)\n"
    "  show <packet number>       one packet, layer by layer\n"
    "  conversations [<filter>]   pairs of addresses, with packets and bytes each way, largest first\n"
    "  follow <packet number>     everything said on that packet's connection, if it can be read\n"
    "  help\n"
    "Filters:\n"
    "  protocols    tcp  udp  icmp  dns  http  tls  (and any name in the Protocol column)\n"
    "  addresses    ip.addr  ip.src  ip.dst            ip.addr == 10.1.2.3    ip.addr == 10.1.2.0/24\n"
    "  numbers      tcp.port  tcp.srcport  tcp.dstport  udp.port  frame.len  frame.number\n"
    "  text         dns.qry.name  http.host  http.request.uri  http.request.method  http.user_agent  tls.sni\n"
    "  compare      ==  !=  >  <  >=  <=  contains      tls.sni contains \"example\"\n"
    "  combine      &&  ||  !  and brackets             ip.src == 10.1.2.3 && !(dns || icmp)\n"
    "ip.addr and the port fields match either end of a packet. With != they mean neither end.\n"
    "Encrypted traffic shows its sizes, addresses and server name. Its content cannot be read.\n"
    "Differences from Wireshark: tls.sni is short for tls.handshake.extensions_server_name (both work here);\n"
    "text comparisons here ignore upper and lower case; only the fields listed above exist."
)
UNKNOWN_COMMAND = "Error: unknown command. Type 'help' for available commands."


class _Mistake(Exception):
    """A student mistake: the message is what the viewer prints."""


@dataclass
class Packet:
    number: int
    time: str
    src: str
    dst: str
    proto: str
    sport: Optional[int]
    dport: Optional[int]
    length: int
    app: str = ""
    info: str = ""
    fields: Dict[str, str] = field(default_factory=dict)
    data: List[str] = field(default_factory=list)  # cleartext only, one entry per line

    @property
    def label(self) -> str:
        return (self.app or self.proto).upper()

    def stream(self):
        if self.sport is None or self.dport is None:
            return None
        return self.proto, frozenset(((self.src, self.sport), (self.dst, self.dport)))


def _port(value) -> bool:
    return value is None or (type(value) is int and 0 < value <= 65535)


class Capture:
    def __init__(self, name: str, packets: List[Packet]):
        self.name = name
        self.packets = packets

    @classmethod
    def from_spec(cls, spec) -> "Capture":
        if not isinstance(spec, dict):
            raise ValueError("the capture section must be a set of named parts")
        raw = spec.get("packets")
        if not isinstance(raw, list) or not raw:
            raise ValueError("the capture needs at least one packet")
        if len(raw) > MAX_PACKETS:
            raise ValueError(f"the capture has too many packets (at most {MAX_PACKETS})")
        packets: List[Packet] = []
        for number, item in enumerate(raw, start=1):
            where = f"capture packet {number}"
            if not isinstance(item, dict) or _ip(item.get("src")) is None or _ip(item.get("dst")) is None:
                raise ValueError(f"{where} needs a valid source and destination address")
            if item.get("proto") not in PROTOS:
                raise ValueError(f"{where}: the protocol must be one of {', '.join(PROTOS)}")
            if not _port(item.get("sport")) or not _port(item.get("dport")):
                raise ValueError(f"{where}: a port must be a whole number from 1 to 65535")
            if item["proto"] != "icmp" and (item.get("sport") is None or item.get("dport") is None):
                raise ValueError(f"{where}: a tcp or udp packet needs both a source port and a destination port")
            if type(item.get("len")) is not int or not 0 < item["len"] <= 65535:
                raise ValueError(f"{where}: the length must be a whole number of bytes")
            app = item.get("app") or ""
            if not isinstance(app, str) or not APP_RE.fullmatch(app):
                raise ValueError(f"{where}: the application name must be short, lower-case letters and digits")
            if app in RESERVED_APPS and app != item["proto"]:
                raise ValueError(f"{where}: the application name '{app}' is a word the filter language uses")
            data = item.get("data")
            if app == "tls" and data:
                raise ValueError(f"{where}: an encrypted (tls) packet cannot carry readable data")
            lines = [_text(line, 200) for line in data.split("\n")[:MAX_DATA_LINES]] if isinstance(data, str) else []
            ports = item["proto"] != "icmp"
            packets.append(Packet(
                number=number, time=_text(item.get("time"), 40), src=item["src"], dst=item["dst"], proto=item["proto"],
                sport=item.get("sport") if ports else None, dport=item.get("dport") if ports else None, length=item["len"],
                app=app, info=_text(item.get("info"), 160),
                fields={name: _text(item[name], 200) for name in TEXT_FIELDS if isinstance(item.get(name), str)}, data=lines,
            ))
        return cls(_text(spec.get("name"), 80) or "capture", packets)


# ---- display filters ---------------------------------------------------------------------------

Predicate = Callable[[Packet], bool]


def _tokens(text: str) -> List[tuple]:
    if text.count('"') % 2:
        raise _Mistake('Error: a quote " in the filter is never closed')
    out, pos = [], 0
    while pos < len(text):
        if text[pos:].strip() == "":
            break
        match = TOKEN_RE.match(text, pos)
        if not match:
            raise _Mistake(f"Error: the filter has a character it cannot read near '{text[pos:pos + 10].strip()}'")
        symbol, quoted, word = match.groups()
        if word and word.lower() in WORDS:
            word = word.lower()
        out.append(("op", symbol) if symbol else ("text", quoted) if quoted is not None else ("word", word))
        pos = match.end()
    if len(out) > MAX_TERMS * 4:
        raise _Mistake(f"Error: the filter is too long (at most {MAX_TERMS} conditions)")
    return out


class _Parser:
    def __init__(self, tokens: List[tuple], protocols: set):
        self.tokens, self.pos, self.terms, self.protocols = tokens, 0, 0, protocols

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def parse(self) -> Predicate:
        result = self.either(0)
        if self.pos < len(self.tokens):
            raise _Mistake(f"Error: unexpected '{self.peek()[1]}' in the filter")
        return result

    def either(self, depth: int) -> Predicate:
        parts = [self.both(depth)]
        while self.peek() in (("op", "||"), ("word", "or")):
            self.take()
            parts.append(self.both(depth))
        return parts[0] if len(parts) == 1 else (lambda p: any(part(p) for part in parts))

    def both(self, depth: int) -> Predicate:
        parts = [self.unary(depth)]
        while self.peek() in (("op", "&&"), ("word", "and")):
            self.take()
            parts.append(self.unary(depth))
        return parts[0] if len(parts) == 1 else (lambda p: all(part(p) for part in parts))

    def unary(self, depth: int) -> Predicate:
        if depth > MAX_DEPTH:
            raise _Mistake("Error: the filter is nested too deep")
        kind, value = self.take()
        if kind is None:
            raise _Mistake("Error: the filter ends too soon")
        if (kind, value) in (("op", "!"), ("word", "not")):
            inner = self.unary(depth + 1)
            return lambda p: not inner(p)
        if (kind, value) == ("op", "("):
            inner = self.either(depth + 1)
            if self.take() != ("op", ")"):
                raise _Mistake("Error: missing ) in the filter")
            return inner
        if kind != "word":
            raise _Mistake(f"Error: unexpected '{value}' in the filter")
        return self.term(value.lower())

    def term(self, name: str) -> Predicate:
        name = ALIASES.get(name, name)
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise _Mistake(f"Error: the filter is too long (at most {MAX_TERMS} conditions)")
        kind, value = self.peek()
        op = COMPARE.get(value.lower()) if kind in ("op", "word") and value else None
        if (kind, value) == ("op", "="):
            raise _Mistake("Error: use == to compare, for example ip.addr == 10.1.2.3")
        if op is None:  # a bare name: a protocol, or "this field is present"
            if name in TEXT_FIELDS:
                return lambda p: name in p.fields
            if name in ADDRESS_FIELDS or name in NUMBER_FIELDS:
                raise _Mistake(f'Error: "{name}" needs a comparison, for example {name} == ...')
            if name in PROTOS or name in self.protocols or APP_RE.fullmatch(name) and name in ("dns", "http", "tls"):
                return lambda p: p.proto == name or p.app == name
            raise _Mistake(f'Error: "{name}" is not a valid field or protocol. Type \'help\' for the list.')
        self.take()
        kind, raw = self.take()
        if kind is None:
            raise _Mistake("Error: the filter ends too soon")
        if kind == "op":
            raise _Mistake(f"Error: unexpected '{raw}' in the filter")
        if name in ADDRESS_FIELDS:
            return _address_term(name, op, raw)
        if name in NUMBER_FIELDS:
            return _number_term(name, op, raw)
        if name in TEXT_FIELDS:
            if op not in ("==", "!=", "contains"):
                raise _Mistake(f'Error: "{name}" is text: only == != and contains work on it')
            needle = raw.lower()
            if not needle:
                raise _Mistake(f'Error: the text to compare "{name}" with is empty')
            if op == "contains":
                return lambda p: needle in p.fields.get(name, "").lower()
            return lambda p: name in p.fields and (p.fields[name].lower() == needle) == (op == "==")
        raise _Mistake(f'Error: "{name}" is not a valid field. Type \'help\' for the fields.')


def _address_term(name: str, op: str, raw: str) -> Predicate:
    if op not in ("==", "!="):
        raise _Mistake(f'Error: "{name}" is an address: only == and != work on it')
    try:
        net = ipaddress.IPv4Network(raw, strict=False) if raw.isascii() else None
    except ValueError:
        net = None
    if net is None:
        raise _Mistake(f'Error: "{name}" needs an address such as 10.1.2.3 or a network such as 10.1.2.0/24')

    def inside(text: str) -> bool:
        return ipaddress.IPv4Address(text) in net

    ends = {"ip.addr": lambda p: (p.src, p.dst), "ip.src": lambda p: (p.src,), "ip.dst": lambda p: (p.dst,)}[name]
    return lambda p: any(inside(end) for end in ends(p)) == (op == "==")


def _number_term(name: str, op: str, raw: str) -> Predicate:
    if op == "contains":
        raise _Mistake(f'Error: "{name}" is a number: contains does not work on it')
    if not digits(raw) or len(raw) > 7:
        raise _Mistake(f'Error: "{name}" needs a number')
    wanted = int(raw)
    test = {"==": lambda v: v == wanted, "!=": lambda v: v != wanted, ">": lambda v: v > wanted, "<": lambda v: v < wanted,
            ">=": lambda v: v >= wanted, "<=": lambda v: v <= wanted}[op]
    if name == "frame.len":
        return lambda p: test(p.length)
    if name == "frame.number":
        return lambda p: test(p.number)
    proto, part = name.split(".")

    def ports(p: Packet) -> tuple:
        if p.proto != proto or p.sport is None:
            return ()
        return {"port": (p.sport, p.dport), "srcport": (p.sport,), "dstport": (p.dport,)}[part]
    if op == "!=":  # neither end, and only for packets of that protocol
        return lambda p: bool(ports(p)) and all(test(v) for v in ports(p))
    return lambda p: any(test(v) for v in ports(p))


def _select(capture: Capture, text: str) -> List[Packet]:
    text = text.strip()
    if not text:
        return capture.packets
    if len(text) > MAX_FILTER_CHARS:
        raise _Mistake(f"Error: the filter is too long (at most {MAX_FILTER_CHARS} characters)")
    keep = _Parser(_tokens(text), {p.app for p in capture.packets if p.app}).parse()
    return [p for p in capture.packets if keep(p)]


# ---- commands ----------------------------------------------------------------------------------

def _table(header: tuple, rows: List[tuple]) -> str:
    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header) - 1)]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)) + "  " + row[-1] for row in [header] + rows]
    return "\n".join(line.rstrip() for line in lines)


def _size(count: int) -> str:
    for unit, scale in (("GB", 10 ** 9), ("MB", 10 ** 6), ("kB", 10 ** 3)):
        if count >= scale:
            return f"{count / scale:.1f} {unit}"
    return f"{count} bytes"


def _summary(capture: Capture) -> ToolResult:
    by_label: Dict[str, List[int]] = {}
    for p in capture.packets:
        entry = by_label.setdefault(p.label, [0, 0])
        entry[0] += 1
        entry[1] += p.length
    lines = [f"Capture {capture.name}: {len(capture.packets)} packets, {_size(sum(p.length for p in capture.packets))}",
             f"First packet: {capture.packets[0].time}", f"Last packet:  {capture.packets[-1].time}", "Protocols:"]
    width = max(len(label) for label in by_label)
    for label, (count, total) in sorted(by_label.items(), key=lambda kv: (-kv[1][0], kv[0])):
        lines.append(f"  {label.ljust(width)}  {count} packets  {_size(total)}")
    return ToolResult(True, clip("\n".join(lines)), count=len(capture.packets))


def _packets(capture: Capture, text: str) -> ToolResult:
    found = _select(capture, text)
    if not found:
        return ToolResult(True, "No packets match.")
    rows = [(str(p.number), p.time, p.src, p.dst, p.label, str(p.length), p.info) for p in found[:MAX_SHOWN]]
    out = _table(("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"), rows)
    if len(found) > MAX_SHOWN:
        out += f"\nShowing {MAX_SHOWN} of {len(found)} packets that match. Narrow the filter, or use conversations."
    else:
        out += f"\n{len(found)} packet(s) match."
    return ToolResult(True, clip(out), count=len(found))


def _conversations(capture: Capture, text: str) -> ToolResult:
    found = _select(capture, text)
    if not found:
        return ToolResult(True, "No packets match.")
    pairs: Dict[frozenset, dict] = {}
    for p in found:
        entry = pairs.setdefault(frozenset((p.src, p.dst)), {"a": p.src, "b": p.dst, "n": 0, "ab": 0, "ba": 0, "first": p.time, "last": p.time})
        entry["n"] += 1
        entry["ab" if p.src == entry["a"] else "ba"] += p.length
        entry["last"] = p.time
    ranked = sorted(pairs.values(), key=lambda e: -(e["ab"] + e["ba"]))
    rows = [(e["a"], e["b"], str(e["n"]), str(e["ab"]), str(e["ba"]), e["first"], e["last"]) for e in ranked[:MAX_PAIRS_SHOWN]]
    out = _table(("ADDRESS A", "ADDRESS B", "PACKETS", "BYTES A->B", "BYTES B->A", "FIRST", "LAST"), rows)
    if len(ranked) > MAX_PAIRS_SHOWN:
        out += f"\nShowing the {MAX_PAIRS_SHOWN} largest of {len(ranked)} conversations."
    return ToolResult(True, clip(out), count=len(ranked))


def _packet(capture: Capture, text: str) -> Packet:
    if not digits(text) or len(text) > 6:
        raise _Mistake(f"Error: '{text[:20]}' is not a packet number. Use a number from the No. column.")
    if not 1 <= int(text) <= len(capture.packets):
        raise _Mistake(f"Error: no packet {int(text)}. The capture has {len(capture.packets)} packets.")
    return capture.packets[int(text) - 1]


def _show(p: Packet) -> ToolResult:
    lines = [f"Frame {p.number}: {p.length} bytes, captured at {p.time}", f"Internet Protocol: {p.src} -> {p.dst}"]
    if p.sport is not None and p.dport is not None:
        name = "Transmission Control Protocol" if p.proto == "tcp" else "User Datagram Protocol"
        lines.append(f"{name}: port {p.sport} -> {p.dport}")
    else:
        lines.append("Internet Control Message Protocol" if p.proto == "icmp" else p.proto.upper())
    if p.app or p.info:
        lines.append(f"{p.label}: {p.info}" if p.app else p.info)
    lines.extend(f"  {name}: {value}" for name, value in p.fields.items())
    if p.data:
        lines.append("Data (not encrypted):")
        lines.extend(f"  {line}" for line in p.data)
    elif p.app == "tls" and not p.fields:
        lines.append("Data: encrypted. Only the size is visible.")
    return ToolResult(True, clip("\n".join(lines)), count=1)


def _follow(capture: Capture, p: Packet) -> ToolResult:
    key = p.stream()
    if key is None:
        raise _Mistake(f"Error: packet {p.number} has no ports, so it belongs to no connection to follow")
    stream = [q for q in capture.packets if q.stream() == key]
    client = stream[0].src
    server = stream[0].dst
    sent = sum(q.length for q in stream if q.src == client)
    back = sum(q.length for q in stream if q.src != client)
    head = (f"Connection {client}:{stream[0].sport} -> {server}:{stream[0].dport} ({p.proto.upper()}), {len(stream)} packets, "
            f"{stream[0].time} to {stream[-1].time}")
    sizes = f"{sent} bytes from {client}, {back} bytes from {server}."
    if any(q.data for q in stream):
        lines = [head, sizes, f"Lines marked > are from {client}; lines marked < are from {server}."]
        for q in stream:
            lines.extend(("> " if q.src == client else "< ") + line for line in q.data)
        return ToolResult(True, clip("\n".join(lines)), count=len(stream))
    if any(q.app == "tls" for q in stream):
        name = next((q.fields["tls.sni"] for q in stream if "tls.sni" in q.fields), "")
        named = f" The client asked for the server name {name}." if name else " No server name was sent."
        return ToolResult(True, f"{head}\n{sizes}\nThis connection is encrypted (TLS).{named} Its content cannot be read.",
                          count=len(stream))
    return ToolResult(True, f"{head}\n{sizes}\nNo readable content was captured for this connection.", count=len(stream))


def run_pcap(text: str, capture: Capture, changes_allowed: bool = False) -> ToolResult:
    """Run one packet viewer command. Never raises on student input. The viewer only reads, in every phase."""
    try:
        text = text or ""
        if len(text) > MAX_FILTER_CHARS + 20:
            return ToolResult(False, "Error: the command is too long.")
        parts = text.split()
        if not parts:
            return ToolResult(False, UNKNOWN_COMMAND)
        verb, rest = parts[0].lower(), text.strip()[len(parts[0]):]
        if verb == "help" and len(parts) == 1:
            return ToolResult(True, HELP_TEXT, count=1)
        if verb == "summary" and len(parts) == 1:
            return _summary(capture)
        if verb == "packets":
            return _packets(capture, rest)
        if verb == "conversations":
            return _conversations(capture, rest)
        if verb in ("show", "follow"):
            if len(parts) != 2:
                raise _Mistake(f"Error: Usage: {verb} <packet number>")
            packet = _packet(capture, parts[1])
            return _show(packet) if verb == "show" else _follow(capture, packet)
        return ToolResult(False, UNKNOWN_COMMAND)
    except _Mistake as exc:
        return ToolResult(False, str(exc))
    except RecursionError:
        return ToolResult(False, "Error: the filter is nested too deep")
    except Exception:  # a simulator bug must never surface as a traceback to a student
        return ToolResult(False, "Error: the command could not be run. Check it and try again.")
