import copy
import time

import pytest
from test_network import SPEC

from core.lab.network import MAX_RULES, Network, run_firewall
from core.lab.scanner import FAST_PORTS, TOP_PORTS, run_scan


@pytest.fixture
def net():
    return Network.from_spec(copy.deepcopy(SPEC))


def lines(result):
    return result.text.splitlines()


def test_the_port_lists_are_what_the_help_text_says():
    assert len(TOP_PORTS) == len(set(TOP_PORTS)) == 100 and len(FAST_PORTS) == 20 and set(FAST_PORTS) <= set(TOP_PORTS)
    assert not {7000, 5450, 15432} & set(TOP_PORTS)          # the labs hide a service outside the common ports


def test_a_host_behind_a_firewall_that_drops_everything_seems_down(net):
    r = run_scan("nmap 10.9.0.5", net)
    assert r.ok and r.count == 0
    assert "Host seems down" in r.text and "try -Pn" in r.text and "(0 hosts up)" in r.text
    assert lines(r)[0] == "Starting Nmap 7.94 (simulated) from jump01 (10.1.0.99)"


def test_pn_scans_anyway_and_the_default_ports_miss_the_unusual_one(net):
    r = run_scan("nmap -Pn 10.9.0.5", net)
    assert r.ok and r.count == 1
    assert "Nmap scan report for db01.example.local (10.9.0.5)" in r.text
    assert "All 100 scanned ports on db01.example.local (10.9.0.5) are in ignored states." in r.text
    assert "Not shown: 100 filtered tcp ports (no-response)" in r.text and "open" not in r.text


def test_a_full_range_scan_finds_the_service_on_an_unusual_port(net):
    r = run_scan("nmap -Pn -p- 10.9.0.5", net)
    assert "7000/tcp open  db-admin" in r.text and "Not shown: 65534 filtered tcp ports (no-response)" in r.text
    assert "(1 host up)" in r.text
    assert run_scan("nmap -p- db01", net).count == 1          # an open port proves the host is up without -Pn


def test_named_ports_are_listed_with_their_state_and_sv_adds_the_version(net):
    r = run_scan("nmap -sV -p 7000,443 10.9.0.5", net)
    rows = [line.split() for line in lines(r) if "/tcp" in line]
    assert rows == [["443/tcp", "filtered", "https"], ["7000/tcp", "open", "db-admin", "ExampleDB", "3"]]
    assert next(line for line in lines(r) if line.startswith("PORT")).split() == ["PORT", "STATE", "SERVICE", "VERSION"]
    assert "VERSION" not in run_scan("nmap -p 7000 10.9.0.5", net).text


def test_a_host_on_the_scanners_own_network_is_not_filtered(net):
    r = run_scan("nmap pc-7", net)
    assert "445/tcp open  microsoft-ds" in r.text and "Not shown: 99 closed tcp ports (reset)" in r.text
    few = run_scan("nmap -p 440-450 10.1.0.7", net)
    rows = [line.split()[:2] for line in lines(few) if "/tcp" in line]
    assert len(rows) == 11 and rows[5] == ["445/tcp", "open"] and rows[0] == ["440/tcp", "closed"]
    assert "Not shown" not in few.text


def test_port_forms(net):
    assert "7000/tcp open" in run_scan("nmap -p7000 10.9.0.5", net).text
    assert "7000/tcp open" in run_scan("nmap -p 6990-7010 10.9.0.5", net).text
    assert "Not shown: 20 filtered" in run_scan("nmap -p 6990-7010 10.9.0.5", net).text
    assert "Not shown: 20 filtered" in run_scan("nmap -Pn -F 10.9.0.5", net).text
    assert "7000/tcp open" in run_scan("NMAP -sS -n -T4 -v -p 7000 10.9.0.5", net).text


def test_a_network_scan_reports_only_hosts_that_answer(net):
    r = run_scan("nmap -p- 10.9.0.0/24", net)
    assert r.count == 1 and r.text.count("Nmap scan report") == 1 and "256 IP addresses (1 host up)" in r.text
    quiet = run_scan("nmap 10.8.0.0/24", net)
    assert quiet.ok and quiet.count == 0 and "256 IP addresses (0 hosts up)" in quiet.text
    assert "Nmap scan report" not in quiet.text
    listed = run_scan("nmap -Pn 10.8.0.0/24", net)
    assert "Nmap scan report for rig1 (10.8.0.11)" in listed.text and "100 filtered" in listed.text


def test_an_address_nobody_uses_looks_the_same_as_a_filtered_host(net):
    assert "Host seems down" in run_scan("nmap 10.9.0.77", net).text
    r = run_scan("nmap -Pn 10.9.0.77", net)
    assert "Nmap scan report for 10.9.0.77" in r.text and "100 filtered" in r.text


def test_the_scan_changes_when_the_rules_change(net):
    assert "7000/tcp open" in run_scan("nmap -p 7000 10.9.0.5", net).text
    run_firewall("disable rule 20", net, True)
    assert "7000/tcp filtered" in run_scan("nmap -Pn -p 7000 10.9.0.5", net).text
    assert "502/tcp filtered" in run_scan("nmap -Pn -p 502 10.8.0.11", net).text
    run_firewall("delete rule 40", net, True)
    after = run_scan("nmap -p 500-503 10.8.0.11", net).text
    assert "502/tcp open   modbus" in after and "501/tcp closed" in after


@pytest.mark.parametrize("command, needle", [
    ("", "command not found"),
    ("ping 10.9.0.5", "ping: command not found"),
    ("nmap", "No targets were specified"),
    ("nmap -Pn", "No targets were specified"),
    ("nmap 10.9.0.5 10.9.0.6", "one target at a time"),
    ("nmap -x 10.9.0.5", "unrecognized option '-x'"),
    ("nmap -sU 10.9.0.5", "does not support -sU"),
    ("nmap -O 10.9.0.5", "does not support -O"),
    ("nmap -p 10.9.0.5", "port specifications are illegal"),
    ("nmap -p", "port specifications are illegal"),
    ("nmap -p 0 10.9.0.5", "port specifications are illegal"),
    ("nmap -p 70000 10.9.0.5", "port specifications are illegal"),
    ("nmap -p 90-80 10.9.0.5", "port specifications are illegal"),
    ("nmap -p http 10.9.0.5", "port specifications are illegal"),
    ("nmap nosuchhost", 'Failed to resolve "nosuchhost"'),
    ("nmap 10.9.0.0/16", "/24 or smaller"),
    ("nmap 10.9.0.300", "Failed to resolve"),
    ("nmap " + "9" * 5000, "too long"),
])
def test_mistakes_come_back_as_real_style_errors(net, command, needle):
    r = run_scan(command, net)
    assert not r.ok and needle in r.text and r.count == 0


def test_help(net):
    for command in ("help", "nmap -h", "nmap --help"):
        r = run_scan(command, net)
        assert r.ok and "-Pn" in r.text and "-p-" in r.text and "100 most common" in r.text


def test_a_full_range_scan_of_a_whole_network_is_quick():
    spec = copy.deepcopy(SPEC)
    spec["hosts"] = [{"name": f"h{i}", "ip": f"10.9.0.{i}", "services": [{"port": 7000 + i, "service": "x"}]}
                     for i in range(1, 255)]
    spec["rules"] = [{"id": i, "action": "allow" if i % 2 else "deny", "proto": "tcp", "src": "10.1.0.0/16",
                      "dst": f"10.9.0.{i}", "port": f"{i * 100}-{i * 100 + 7000}"} for i in range(1, MAX_RULES + 1)]
    net = Network.from_spec(spec)
    started = time.perf_counter()
    r = run_scan("nmap -Pn -p- 10.9.0.0/24", net)
    assert time.perf_counter() - started < 2.0
    assert r.ok and r.count == 254 and "7001/tcp open" in r.text
