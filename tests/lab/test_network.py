import copy

import pytest

from core.lab.network import MAX_RULES, Network, run_firewall

SPEC = {
    "scanner": {"name": "jump01", "ip": "10.1.0.99"},
    "zones": {"office": "10.1.0.0/16", "servers": "10.9.0.0/24", "lab": "10.8.0.0/24"},
    "hosts": [
        {"name": "db01.example.local", "ip": "10.9.0.5", "services": [
            {"port": 443, "service": "https", "version": "nginx 1.24"},
            {"port": 7000, "service": "db-admin", "version": "ExampleDB 3"}]},
        {"name": "pc-7", "ip": "10.1.0.7", "services": [{"port": 445, "service": "microsoft-ds"}]},
        {"name": "rig1", "ip": "10.8.0.11", "services": [{"port": 502, "service": "modbus"}]},
    ],
    "rules": [
        {"id": 10, "action": "allow", "proto": "tcp", "src": "10.1.5.0/24", "dst": "10.9.0.5", "port": "443",
         "comment": "Reports", "added": "2025-01-02", "added_by": "admin", "hits": 4811},
        {"id": 20, "action": "allow", "proto": "tcp", "src": "10.1.0.0/16", "dst": "10.9.0.5", "port": "7000",
         "comment": "TEMP visit", "added": "2026-02-19", "added_by": "jm", "hits": 252, "last_hit": "2026-03-02T07:58:11Z",
         "top_sources": [{"src": "10.1.0.7", "hits": 214, "first": "2026-03-02T03:10:04Z", "last": "2026-03-02T07:58:11Z"}]},
        {"id": 30, "action": "allow", "proto": "tcp", "src": "10.1.9.9", "dst": "10.9.0.5", "port": "3389",
         "enabled": False, "comment": "Old remote desktop"},
        {"id": 40, "action": "deny", "proto": "any", "src": "10.1.0.0/16", "dst": "10.8.0.0/24", "port": "any",
         "comment": "Office never reaches the lab", "hits": 17},
        {"id": 50, "action": "allow", "proto": "tcp", "src": "any", "dst": "10.8.0.0/24", "port": "500-510"},
    ],
}


@pytest.fixture
def net():
    return Network.from_spec(copy.deepcopy(SPEC))


def fw(net, text, allowed=True):
    return run_firewall(text, net, changes_allowed=allowed)


# ---- deciding a connection ---------------------------------------------------------------

def test_first_matching_enabled_rule_decides(net):
    d = net.decide("tcp", "10.1.0.7", "10.9.0.5", 7000)
    assert d.allowed and d.rule.id == 20
    assert not net.decide("tcp", "10.1.0.7", "10.9.0.5", 443).allowed                 # only 10.1.5.0/24 may
    assert net.decide("tcp", "10.1.5.3", "10.9.0.5", 443).rule.id == 10
    blocked = net.decide("tcp", "10.1.0.7", "10.8.0.11", 502)                          # 40 comes before 50
    assert not blocked.allowed and blocked.rule.id == 40
    assert net.decide("tcp", "10.9.0.5", "10.8.0.11", 502).rule.id == 50              # a port range


def test_disabled_rules_are_skipped_and_no_match_means_deny(net):
    d = net.decide("tcp", "10.1.9.9", "10.9.0.5", 3389)
    assert not d.allowed and d.rule is None and "default" in d.reason
    assert not net.decide("udp", "10.1.0.7", "10.9.0.5", 7000).allowed                # rule 20 is tcp only
    assert not net.decide("udp", "10.9.0.5", "10.1.0.7", 53).allowed


def test_traffic_inside_one_zone_does_not_cross_the_firewall(net):
    d = net.decide("tcp", "10.1.0.99", "10.1.0.7", 445)
    assert d.allowed and d.rule is None and "same network" in d.reason


# ---- reading -----------------------------------------------------------------------------------

def test_show_rules_lists_every_rule_in_order_with_the_default(net):
    r = fw(net, "show rules", allowed=False)
    assert r.ok and r.count == 5
    lines = r.text.splitlines()
    assert lines[0].split()[:4] == ["ID", "STATE", "ACTION", "PROTO"]
    body = [line for line in lines if line[:1].isdigit() or line.startswith(" ")]
    assert [line.split()[0] for line in lines if line.split() and line.split()[0].isdigit()] == ["10", "20", "30", "40", "50"]
    assert "disabled" in next(line for line in lines if line.startswith("30"))
    assert "TEMP visit" in r.text and "default" in lines[-2].lower() and "first match wins" in lines[-1].lower()
    assert body


def test_show_rule_gives_the_details_an_investigator_needs(net):
    r = fw(net, "SHOW RULE 20", allowed=False)
    assert r.ok
    for needle in ("allow tcp from 10.1.0.0/16 to 10.9.0.5 port 7000", "2026-02-19", "jm", "252", "10.1.0.7", "214",
                   "2026-03-02T03:10:04Z"):
        assert needle in r.text, needle
    assert "no hits recorded" in fw(net, "show rule 50").text.lower()


def test_show_zones_names_each_network_and_its_hosts(net):
    r = fw(net, "show zones", allowed=False)
    assert r.ok and "servers" in r.text and "10.9.0.0/24" in r.text and "db01.example.local (10.9.0.5)" in r.text


def test_the_test_command_names_the_rule_that_decided(net):
    assert "ALLOW" in fw(net, "test tcp from 10.1.0.7 to 10.9.0.5 port 7000", False).text
    assert "rule 20" in fw(net, "test tcp from 10.1.0.7 to 10.9.0.5 port 7000", False).text
    r = fw(net, "test tcp from 10.1.0.7 to 10.8.0.11 port 502", False)
    assert r.ok and "DENY" in r.text and "rule 40" in r.text
    assert "default deny" in fw(net, "test udp from 10.1.0.7 to 10.9.0.5 port 53", False).text
    assert "same network" in fw(net, "test tcp from 10.1.0.99 to 10.1.0.7 port 445", False).text


def test_help_lists_the_commands(net):
    r = fw(net, "help", False)
    assert r.ok and all(word in r.text for word in ("show rules", "test", "add rule", "delete rule", "disable rule"))


# ---- changing ----------------------------------------------------------------------------------

def test_changes_are_refused_until_they_are_allowed(net):
    before = net.snapshot()
    for command in ("disable rule 20", "delete rule 20", "enable rule 30",
                    "add rule deny tcp from any to 10.9.0.5 port 7000"):
        r = fw(net, command, allowed=False)
        assert not r.ok and "Defend" in r.text, command
    assert net.snapshot() == before


def test_disable_enable_and_delete(net):
    r = fw(net, "disable rule 20")
    assert r.ok and r.delta == {"disabled_rule": 20} and not net.decide("tcp", "10.1.0.7", "10.9.0.5", 7000).allowed
    assert fw(net, "enable rule 20").delta == {"enabled_rule": 20}
    assert net.decide("tcp", "10.1.0.7", "10.9.0.5", 7000).allowed
    r = fw(net, "delete rule 20")
    assert r.ok and r.delta == {"deleted_rule": 20} and [rule.id for rule in net.rules] == [10, 30, 40, 50]
    assert not fw(net, "delete rule 20").ok


def test_a_new_rule_goes_last_unless_placed_before_another(net):
    r = fw(net, "add rule deny tcp from 10.1.0.7 to 10.9.0.5 port 7000 comment stop the workstation")
    assert r.ok and r.delta["added_rule"] == 60 and net.rules[-1].comment == "stop the workstation"
    assert net.decide("tcp", "10.1.0.7", "10.9.0.5", 7000).allowed                      # rule 20 still matches first
    assert "after" in r.text.lower() or "last" in r.text.lower()
    r = fw(net, "add rule deny tcp from 10.1.0.7 to 10.9.0.5 port 7000 before 20")
    assert r.ok and r.delta["added_rule"] == 70 and [rule.id for rule in net.rules][:3] == [10, 70, 20]
    d = net.decide("tcp", "10.1.0.7", "10.9.0.5", 7000)
    assert not d.allowed and d.rule.id == 70
    assert net.decide("tcp", "10.1.3.3", "10.9.0.5", 7000).allowed                      # everyone else still gets in


def test_a_rule_can_use_any_a_network_and_a_port_range(net):
    assert fw(net, "add rule allow udp from any to 10.9.0.0/24 port 5000-5010 before 10").ok
    assert net.decide("udp", "10.8.0.11", "10.9.0.5", 5005).allowed
    assert not net.decide("udp", "10.8.0.11", "10.9.0.5", 5011).allowed
    assert fw(net, "add rule deny any from any to any port any before 10").ok
    assert not net.decide("tcp", "10.1.5.3", "10.9.0.5", 443).allowed


def test_snapshot_shows_the_rules_in_force(net):
    fw(net, "disable rule 20")
    snap = net.snapshot()
    assert snap[1] == {"id": 20, "enabled": False, "action": "allow", "proto": "tcp", "src": "10.1.0.0/16",
                       "dst": "10.9.0.5", "port": "7000", "comment": "TEMP visit"}


# ---- mistakes ----------------------------------------------------------------------------------

@pytest.mark.parametrize("command, needle", [
    ("", "unknown command"),
    ("   ", "unknown command"),
    ("shwo rules", "unknown command"),
    ("show", "unknown command"),
    ("show rule", "Usage: show rule <id>"),
    ("show rule abc", "not a rule id"),
    ("show rule 999", "no rule with id 999"),
    ("delete rule 999", "no rule with id 999"),
    ("disable rule", "Usage: disable rule <id>"),
    ("test tcp from 10.1.0.7 to 10.9.0.5", "Usage: test"),
    ("test icmp from 10.1.0.7 to 10.9.0.5 port 1", "tcp or udp"),
    ("test tcp from 10.1.0.0/16 to 10.9.0.5 port 7000", "single address"),
    ("test tcp from 10.1.0.7 to 10.9.0.5 port 0", "1 to 65535"),
    ("test tcp from 10.1.0.7 to 10.9.0.5 port 70000", "1 to 65535"),
    ("add rule", "Usage: add rule"),
    ("add rule permit tcp from any to any port 1", "allow or deny"),
    ("add rule allow icmp from any to any port 1", "tcp, udp or any"),
    ("add rule allow tcp from 10.1.300.1 to any port 1", "not a valid address"),
    ("add rule allow tcp from any to 10.9.0.5/40 port 1", "not a valid address"),
    ("add rule allow tcp from any to any port 0", "1 to 65535"),
    ("add rule allow tcp from any to any port 90-80", "1 to 65535"),
    ("add rule allow tcp from any to any port http", "1 to 65535"),
    ("add rule allow tcp from any to any port 80 before 999", "no rule with id 999"),
    ("add rule allow tcp from any to any port 80 sideways", "Usage: add rule"),
    ("x" * 5000, "unknown command"),
])
def test_mistakes_come_back_as_error_lines(net, command, needle):
    before = net.snapshot()
    r = fw(net, command)
    assert not r.ok and needle in r.text and r.text.startswith("Error") and net.snapshot() == before


def test_the_rule_table_has_a_limit_and_comments_are_trimmed(net):
    r = fw(net, "add rule deny tcp from any to any port 1 comment " + "c" * 200)
    assert r.ok and len(net.rules[-1].comment) == 80
    while len(net.rules) < MAX_RULES:
        assert fw(net, "add rule deny tcp from any to any port 1").ok
    r = fw(net, "add rule deny tcp from any to any port 1")
    assert not r.ok and "full" in r.text and len(net.rules) == MAX_RULES


# ---- loading -----------------------------------------------------------------------------------

def _spec(**changes):
    spec = copy.deepcopy(SPEC)
    spec.update(changes)
    return spec


def _rule(**changes):
    spec = copy.deepcopy(SPEC)
    spec["rules"][0].update(changes)
    return spec


@pytest.mark.parametrize("spec, needle", [
    ("nope", "network"),
    (_spec(scanner={"name": "j"}), "scanner"),
    (_spec(scanner={"name": "j", "ip": "10.1.0.999"}), "scanner"),
    (_spec(zones={"office": "10.1.0.0/40"}), "zone"),
    (_spec(zones=[]), "zone"),
    (_spec(hosts="x"), "hosts"),
    (_spec(hosts=[{"name": "a", "ip": "bad"}]), "host"),
    (_spec(hosts=[{"name": "a", "ip": "10.9.0.5", "services": [{"port": 0, "service": "x"}]}]), "host"),
    (_spec(hosts=[{"name": "a", "ip": "10.9.0.5"}, {"name": "b", "ip": "10.9.0.5"}]), "twice"),
    (_spec(rules="x"), "rules"),
    (_rule(action="permit"), "rule 10"),
    (_rule(proto="icmp"), "rule 10"),
    (_rule(src="10.1.5.0/99"), "rule 10"),
    (_rule(port="http"), "rule 10"),
    (_rule(id="ten"), "rule"),
    (_rule(id=20), "twice"),
    (_rule(enabled="yes"), "rule 10"),
    (_rule(hits="many"), "rule 10"),
    (_rule(top_sources=[{"src": "x"}]), "rule 10"),
    (_spec(rules=[copy.deepcopy(SPEC["rules"][0]) | {"id": i} for i in range(1, MAX_RULES + 2)]), "rules"),
])
def test_a_malformed_network_is_refused_with_a_reason(spec, needle):
    with pytest.raises(ValueError, match=needle):
        Network.from_spec(spec)
