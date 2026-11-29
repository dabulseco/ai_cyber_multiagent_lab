import copy
import time

import pytest

from core.lab.pcap import MAX_PACKETS, Capture, run_pcap

PC, SRV, OUT, DNS = "10.7.0.21", "10.7.0.5", "203.0.113.80", "10.7.0.2"


def pkt(t, src, dst, proto, sport, dport, length, app="", info="", **fields):
    item = {"time": f"2026-08-03T10:00:{t:06.3f}Z", "src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport,
            "len": length, "app": app, "info": info}
    item.update({key.replace("__", "."): value for key, value in fields.items()})
    return item


SPEC = {
    "name": "office-uplink.pcap",
    "packets": [
        pkt(1.0, PC, DNS, "udp", 50001, 53, 74, "dns", "Standard query A files.dropzone.example", dns__qry__name="files.dropzone.example"),
        pkt(1.1, DNS, PC, "udp", 53, 50001, 90, "dns", "Standard query response A 203.0.113.80", dns__qry__name="files.dropzone.example"),
        pkt(2.0, PC, OUT, "tcp", 51000, 443, 583, "tls", "Client Hello", tls__sni="files.dropzone.example"),
        pkt(2.1, OUT, PC, "tcp", 443, 51000, 1400, "tls", "Server Hello"),
        pkt(3.0, PC, OUT, "tcp", 51000, 443, 1514, "tls", "Application Data"),
        pkt(3.1, PC, OUT, "tcp", 51000, 443, 1514, "tls", "Application Data"),
        pkt(4.0, PC, SRV, "tcp", 51010, 80, 420, "http", "POST /login HTTP/1.1", http__host="intranet.office.example",
            http__request__uri="/login", http__request__method="POST", http__user_agent="Mozilla/5.0",
            data="POST /login HTTP/1.1\nHost: intranet.office.example\n\nuser=amy&password=Summer2026"),
        pkt(4.1, SRV, PC, "tcp", 80, 51010, 310, "http", "HTTP/1.1 302 Found", data="HTTP/1.1 302 Found\nLocation: /home"),
        pkt(5.0, PC, SRV, "icmp", None, None, 98, "", "Echo (ping) request"),
        pkt(6.0, SRV, PC, "tcp", 445, 51020, 200, "smb", "Read Response"),
    ],
}


@pytest.fixture
def cap():
    return Capture.from_spec(copy.deepcopy(SPEC))


def numbers(result):
    return [int(line.split()[0]) for line in result.text.splitlines()[1:] if len(line.split()) > 5 and line.split()[0].isdigit()]


def test_summary_counts_packets_and_protocols(cap):
    r = run_pcap("summary", cap)
    assert r.ok and r.count == 10 and "office-uplink.pcap" in r.text and "10 packets" in r.text
    assert "2026-08-03T10:00:01.000Z" in r.text and "2026-08-03T10:00:06.000Z" in r.text
    rows = {line.split()[0]: line.split()[1] for line in r.text.splitlines() if line.startswith("  ")}
    assert rows == {"TLS": "4", "DNS": "2", "HTTP": "2", "ICMP": "1", "SMB": "1"}


def test_packets_lists_them_in_order_with_wireshark_style_columns(cap):
    r = run_pcap("packets", cap)
    assert r.count == 10 and numbers(r) == list(range(1, 11))
    assert r.text.splitlines()[0].split() == ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]
    assert r.text.splitlines()[3].split()[:6] == ["3", "2026-08-03T10:00:02.000Z", PC, OUT, "TLS", "583"]


@pytest.mark.parametrize("text, expected", [
    (f"ip.addr == {OUT}", [3, 4, 5, 6]),
    (f"ip.src == {PC} && tcp.dstport == 443", [3, 5, 6]),
    (f"ip.dst == {PC} and tcp", [4, 8, 10]),
    ("dns", [1, 2]),
    ("tls or http", [3, 4, 5, 6, 7, 8]),
    ("not tcp", [1, 2, 9]),
    ("!(dns || icmp) && frame.len < 400", [8, 10]),
    ("frame.len >= 1514", [5, 6]),
    ("tcp.port == 80", [7, 8]),
    ("udp.port == 53", [1, 2]),
    ("tcp.port == 53", []),
    ('dns.qry.name contains "dropzone"', [1, 2]),
    ("tls.sni contains dropzone", [3]),
    ("tls.sni", [3]),
    ('http.request.method == "POST"', [7]),
    ("http.host == INTRANET.office.example", [7]),
    ("ip.addr == 10.7.0.0/24 && ip.addr != 10.7.0.21", []),
    ("ip.addr == 203.0.113.0/24", [3, 4, 5, 6]),
    ("frame.number > 8", [9, 10]),
    ("smb", [10]),
    ("TCP.PORT eq 445", [10]),
])
def test_display_filters(cap, text, expected):
    r = run_pcap(f"packets {text}", cap)
    assert r.ok and numbers(r) == expected and r.count == len(expected), r.text


@pytest.mark.parametrize("text, needle", [
    ("ip.adr == 10.7.0.21", '"ip.adr" is not a valid field'),
    ("ip.addr == banana", "needs an address"),
    ("tcp.port == http", "needs a number"),
    ("tcp.port ==", "ends too soon"),
    ("(dns", "missing )"),
    ("dns )", "unexpected"),
    ("dns &&", "ends too soon"),
    ("frame.len contains 5", "contains"),
    ('dns.qry.name > "a"', "only == != and contains"),
    ("ip.addr == 10.7.0.21 " + "&& dns " * 60, "too long"),
    ("(" * 30 + "dns" + ")" * 30, "too deep"),
    ('dns.qry.name contains "unclosed', "quote"),
    ("ip.addr = 10.7.0.21", "=="),
])
def test_a_bad_filter_is_an_error_line_not_a_crash(cap, text, needle):
    r = run_pcap(f"packets {text}", cap)
    assert not r.ok and needle in r.text and r.count == 0


def test_show_gives_one_packet_layer_by_layer(cap):
    text = run_pcap("show 7", cap).text
    for needle in ("Frame 7: 420 bytes", f"{PC} -> {SRV}", "port 51010 -> 80", "POST /login", "intranet.office.example", "password=Summer2026"):
        assert needle in text, needle
    tls = run_pcap("show 5", cap).text
    assert "Application Data" in tls and "encrypted" in tls.lower() and "password" not in tls
    assert "Echo (ping) request" in run_pcap("show 9", cap).text and "port" not in run_pcap("show 9", cap).text


def test_conversations_rank_address_pairs_by_bytes(cap):
    r = run_pcap("conversations", cap)
    lines = [line.split() for line in r.text.splitlines()]
    assert r.count == 3 and lines[0][:5] == ["ADDRESS", "A", "ADDRESS", "B", "PACKETS"]
    assert lines[1][:5] == [PC, OUT, "4", "3611", "1400"]                 # largest first; bytes each way
    assert run_pcap("conversations tcp.port == 80", cap).count == 1
    assert "No packets" in run_pcap("conversations tcp.port == 9", cap).text


def test_follow_shows_cleartext_and_refuses_to_invent_encrypted_content(cap):
    clear = run_pcap("follow 8", cap).text
    assert "> POST /login HTTP/1.1" in clear and "> user=amy&password=Summer2026" in clear and "< HTTP/1.1 302 Found" in clear
    tls = run_pcap("follow 5", cap).text
    assert "encrypted" in tls and "files.dropzone.example" in tls and "3611 bytes" in tls and "1400 bytes" in tls
    assert "cannot be read" in tls
    assert "No readable content" in run_pcap("follow 10", cap).text


@pytest.mark.parametrize("command, needle", [
    ("", "unknown command"), ("show", "Usage: show <packet number>"), ("show 99", "no packet 99"), ("show x", "not a packet number"),
    ("follow", "Usage: follow <packet number>"), ("follow 9", "has no ports"), ("summary now", "unknown command"),
    ("filter dns", "unknown command"), ("packets " + "x" * 500, "too long"),
])
def test_mistakes_come_back_as_error_lines(cap, command, needle):
    r = run_pcap(command, cap)
    assert not r.ok and needle in r.text


def test_help_lists_commands_fields_and_examples(cap):
    r = run_pcap("help", cap)
    assert r.ok and all(w in r.text for w in ("summary", "packets", "conversations", "follow", "ip.addr", "tls.sni", "contains", "&&"))


def test_a_long_listing_is_cut_and_says_how_many_matched():
    spec = {"name": "big", "packets": [pkt(i % 60, PC, OUT, "tcp", 51000, 443, 1514, "tls", "Application Data") for i in range(MAX_PACKETS)]}
    cap = Capture.from_spec(spec)
    started = time.perf_counter()
    r = run_pcap("packets tls && frame.len > 100 && !(dns || http) && ip.addr == 203.0.113.0/24", cap)
    assert time.perf_counter() - started < 2.0
    assert r.count == MAX_PACKETS and len(numbers(r)) == 40 and f"Showing 40 of {MAX_PACKETS}" in r.text and len(r.text) < 20000


def _spec(change):
    spec = copy.deepcopy(SPEC)
    change(spec)
    return spec


@pytest.mark.parametrize("change, needle", [
    (lambda s: s.update(packets=[]), "at least one packet"),
    (lambda s: s.update(packets=[s["packets"][0]] * (MAX_PACKETS + 1)), "too many packets"),
    (lambda s: s["packets"][0].update(src="10.7.0.999"), "address"),
    (lambda s: s["packets"][0].update(proto="carrier-pigeon"), "protocol"),
    (lambda s: s["packets"][0].update(dport=70000), "port"),
    (lambda s: s["packets"][0].update(len="big"), "length"),
    (lambda s: s["packets"][0].update(len=True), "length"),
    (lambda s: s["packets"][0].update(app="bad app!"), "application"),
])
def test_a_malformed_capture_is_refused_with_a_reason(change, needle):
    with pytest.raises(ValueError, match=needle):
        Capture.from_spec(_spec(change))
    with pytest.raises(ValueError):
        Capture.from_spec([1])


def test_control_characters_in_packaged_text_never_reach_the_screen():
    spec = _spec(lambda s: s["packets"][6].update(info="POST\x1b[2J /x", data="a\x07b\nsecond‮ line", **{"http.host": "h\x1b.example"}))
    cap = Capture.from_spec(spec)
    for command in ("packets", "show 7", "follow 7"):
        text = run_pcap(command, cap).text
        assert "\x1b" not in text and "\x07" not in text and "‮" not in text
    assert "> ab" in run_pcap("follow 7", cap).text and "> second line" in run_pcap("follow 7", cap).text
