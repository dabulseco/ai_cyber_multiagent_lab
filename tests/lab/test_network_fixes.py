"""Tests added after the independent review of Plan 4a."""
import copy
import time
from pathlib import Path

import pytest
from test_network import SPEC
from test_network_content import GRADED_ID, PRACTICE_ID, fact_answer, load, run, session

from core.evaluation.evidence import step_evidence
from core.evaluation.transcript import build
from core.lab.exercise import answer_matches, command_matches
from core.lab.network import MAX_RULES, Network, run_firewall
from core.lab.scanner import MAX_OUTPUT_CHARS, run_scan
from core.lab.session_log import read_session
from core.lab.world import valid_flow
from core.tutor.agent import FALLBACK_ACTION_QUESTION, FALLBACK_QUESTION
from core.tutor.guard import check_leak

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def net():
    return Network.from_spec(copy.deepcopy(SPEC))


def to_defend(tmp_path, exercise_id=GRADED_ID):
    s = session(tmp_path, exercise_id)
    while s.step.response_type != "action":
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            run(s, step.example_command or key.expected_answer)
        s.submit(fact_answer(key) if step.response_type == "fact" else "x" * 60)
    return s


# ---- 1. containment evidence covers whole networks, not sample addresses -----------------------

def test_any_allowed_answers_for_a_whole_network_and_port_range(net):
    assert net.any_allowed("tcp", "10.1.0.0/16", "10.9.0.5", "7000")
    assert net.any_allowed("tcp", "10.1.0.0/16", "10.9.0.5", "any")
    assert not net.any_allowed("udp", "10.1.0.0/16", "10.9.0.5", "any")
    assert not net.any_allowed("any", "10.1.0.0/16", "10.8.0.0/24", "any")           # rule 40 denies it all
    assert net.any_allowed("tcp", "10.9.0.0/24", "10.8.0.0/24", "400-505")            # rule 50, ports 500-510
    assert not net.any_allowed("tcp", "10.9.0.0/24", "10.8.0.0/24", "400-499")
    run_firewall("add rule deny tcp from 10.1.0.7 to 10.9.0.5 port 7000 before 20", net, True)
    assert net.any_allowed("tcp", "10.1.0.0/16", "10.9.0.5", "7000")                   # one address denied is not the network
    assert not net.any_allowed("tcp", "10.1.0.7", "10.9.0.5", "7000")
    run_firewall("add rule allow tcp from 10.1.200.0/24 to 10.8.0.11 port 502 before 40", net, True)
    assert net.any_allowed("any", "10.1.0.0/16", "10.8.0.0/24", "any")
    assert net.any_allowed("tcp", "10.1.0.0/16", "10.1.0.0/16", "1")                   # same zone: not filtered


def test_any_allowed_is_quick_with_a_full_rule_table():
    spec = copy.deepcopy(SPEC)
    spec["rules"] = [{"id": i, "action": "deny" if i % 3 else "allow", "proto": "tcp", "src": f"10.1.{i}.0/24",
                      "dst": f"10.9.0.{i}", "port": f"{i * 10}-{i * 10 + 5}"} for i in range(1, MAX_RULES + 1)]
    net = Network.from_spec(spec)
    started = time.perf_counter()
    assert net.any_allowed("tcp", "10.1.0.0/16", "10.9.0.0/24", "any")
    assert not net.any_allowed("udp", "10.1.0.0/16", "10.9.0.0/24", "any")
    assert time.perf_counter() - started < 2.0


def test_a_check_entry_may_name_networks_and_port_ranges():
    assert valid_flow(["tcp", "10.5.0.0/16", "10.40.2.5", 5450]) and valid_flow(["any", "10.5.0.0/16", "10.40.10.0/24", "any"])
    assert valid_flow(["tcp", "10.1.0.7", "10.9.0.5", "7000-7010"])
    for bad in (["icmp", "10.1.0.7", "10.9.0.5", 1], ["tcp", "x", "10.9.0.5", 1], ["tcp", "10.1.0.7", "10.9.0.5", 0],
                ["tcp", "10.1.0.7", "10.9.0.5", "http"], ["tcp", "10.1.0.7", "10.9.0.5"], "tcp", ["tcp", "10.1.0.7", "10.9.0.5", True]):
        assert not valid_flow(bad), bad


UNSOUND = {
    "deny the workstation and the jump box only": [
        "add rule deny tcp from 10.5.30.18 to 10.40.2.5 port 5450 before 60",
        "add rule deny tcp from 10.5.30.99 to 10.40.2.5 port 5450 before 60"],
    "deny one corporate subnet only": ["add rule deny tcp from 10.5.30.0/24 to 10.40.2.5 port 5450 before 60"],
    "reopen half of corporate": ["delete rule 60", "add rule allow tcp from 10.5.128.0/17 to 10.40.2.5 port 5450"],
    "open the HMI to corporate": ["disable rule 60", "add rule allow tcp from 10.5.0.0/16 to 10.40.10.20 port any before 70"],
    "open a controller to corporate": ["disable rule 60", "add rule allow tcp from 10.5.0.0/16 to 10.40.10.12 port 502 before 70"],
    "open another controller port": ["disable rule 60", "add rule allow tcp from 10.5.7.7 to 10.40.10.11 port 44818 before 70"],
    "allow everything after two pinpoint denies": [
        "add rule deny tcp from 10.5.30.18 to 10.40.2.5 port 5450 before 10",
        "add rule deny tcp from 10.5.30.99 to 10.40.2.5 port 5450 before 10",
        "add rule allow any from any to any port any before 10"],
}


@pytest.mark.parametrize("case", sorted(UNSOUND))
def test_a_partial_or_harmful_change_is_not_recorded_as_closed(tmp_path, case):
    s = to_defend(tmp_path)
    for command in UNSOUND[case]:
        assert run(s, command).ok, command
    assert s.submit("done").evidence == {"exposure_closed": False, "needed_connections_kept": True}


@pytest.mark.parametrize("commands", [
    ["disable rule 60"], ["delete rule 60"],
    ["add rule deny tcp from 10.5.0.0/16 to 10.40.2.5 port 5450 before 60"],
    ["add rule deny any from 10.5.0.0/16 to 10.40.0.0/16 port 5450 before 60"],
    ["disable rule 60", "delete rule 70"],
])
def test_sound_changes_are_still_recorded_as_closed(tmp_path, commands):
    s = to_defend(tmp_path)
    for command in commands:
        assert run(s, command).ok
    assert s.submit("done").evidence == {"exposure_closed": True, "needed_connections_kept": True}


def test_practice_does_not_accept_denying_two_addresses(tmp_path):
    s = to_defend(tmp_path, PRACTICE_ID)
    run(s, "add rule deny tcp from 172.20.0.31 to 10.10.5.10 port 15432 before 40")
    run(s, "add rule deny tcp from 172.20.0.50 to 10.10.5.10 port 15432 before 40")
    assert not s.submit("done").accepted
    run(s, "disable rule 40"), run(s, "add rule allow tcp from 172.20.0.0/24 to 10.10.5.10 port 22")
    assert not s.submit("done").accepted
    run(s, "delete rule 90")
    assert s.submit("done").accepted


# ---- 2. changes made after "done" are seen ------------------------------------------------------

def test_the_state_is_checked_again_at_every_later_answer(tmp_path):
    s = to_defend(tmp_path)
    run(s, "disable rule 60")
    assert s.submit("done").evidence["exposure_closed"] is True
    assert run(s, "enable rule 60").ok and run(s, "delete rule 10").ok           # undone during Verify
    final = s.submit("It held. " + "x" * 60)
    assert final.accepted and final.evidence == {"exposure_closed": False, "needed_connections_kept": False}
    events = read_session(s.log.path)
    steps = step_evidence(events, s.exercise)
    assert steps["s5_contain"].state_evidence == {"exposure_closed": True, "needed_connections_kept": True}
    assert steps["s6_verify"].state_evidence == {"exposure_closed": False, "needed_connections_kept": False}
    assert [r["id"] for r in steps["s6_verify"].firewall_rules] == [20, 30, 40, 50, 60, 70]
    assert steps["s6_verify"].firewall_rules[4]["enabled"] is True


def test_steps_before_containment_carry_no_state_evidence(tmp_path):
    s = session(tmp_path, GRADED_ID)
    assert s.submit("6 enabled, the rest is denied").evidence == {}


# ---- 3. the instructor sees what the tools printed ----------------------------------------------

def test_evidence_keeps_tool_output_and_does_not_call_it_rows(tmp_path):
    s = session(tmp_path, GRADED_ID)
    run(s, "nmap -Pn -p 5450 10.40.2.5"), run(s, "test tcp from 10.5.30.18 to 10.40.2.5 port 5450"), run(s, "nmap -x")
    events = read_session(s.log.path)
    commands = step_evidence(events, s.exercise)["s1_orient"].commands
    assert "5450/tcp open" in commands[0]["output"] and commands[0]["total"] is None
    assert "Result: ALLOW" in commands[1]["output"] and "rule 60" in commands[1]["output"]
    assert commands[2]["error"] and len(commands[0]["output"]) <= 2000
    step = build(events, s.exercise)[0]
    assert step["commands"][1]["output"] == commands[1]["output"] and "firewall_rules" in step


def test_siem_evidence_is_unchanged(tmp_path):
    s = session(tmp_path, "credential_theft_vpn_siem")
    s.run_query("search index=* | head 3")
    command = step_evidence(read_session(s.log.path), s.exercise)["s1_orient"].commands[0]
    assert command["total"] == 3 and command["output"] == ""


# ---- 4. the tutor guard does not block ordinary coaching ----------------------------------------

ALLOWED_REPLIES = {
    "s1_orient": ["Count the rows whose STATE column says enabled, from rule 10 down to rule 60 and 70."],
    "s2_detect": ["How many ports did your scan try? Does the firewall allow other ports?",
                  "The firewall rules you read in step 1 tell you which ports are allowed from corporate."],
    "s5_contain": ["If you disable something, then check that the other rules still work.",
                   "The help command lists what you can do to a rule: add, delete, disable, enable. Which fits?"],
    "s6_verify": ["Did your change affect what the control network needs?",
                  "You changed one rule. Which connections do the controllers depend on?",
                  "What evidence would you need to decide whether to halt production? Note what the scan showed.",
                  "Test the connections the plant must keep running."],
}
BLOCKED_REPLIES = {
    "s1_orient": ["There are 6 enabled rules.", "Anything else hits the default deny."],
    "s2_detect": ["Scan all ports with -p-.", "Scan every port.", "It is 5450."],
    "s3_rule": ["It is rule 60."],
    "s5_contain": ["Disable rule 60.", "You should delete rule 60.", "Add a deny before 60."],
    "s6_verify": ["Temporary rules need an expiry date.", "Put it under change management."],
}


def test_ordinary_coaching_passes_the_guard_and_answers_do_not():
    key = load(GRADED_ID).answer_key
    for step_id, replies in ALLOWED_REPLIES.items():
        for reply in replies:
            assert not check_leak(reply, key[step_id]).leaked, (step_id, reply)
    for step_id, replies in BLOCKED_REPLIES.items():
        for reply in replies:
            assert check_leak(reply, key[step_id]).leaked, (step_id, reply)


def test_the_standard_tutor_prompts_fit_any_tool():
    for text in (FALLBACK_QUESTION, FALLBACK_ACTION_QUESTION):
        assert "query" not in text.lower() and "attacker" not in text.lower()


# ---- 5. a network in a package has limits ---------------------------------------------------------

def _big(**changes):
    spec = copy.deepcopy(SPEC)
    spec.update(changes)
    return spec


def _hosts(n, services=1):
    return [{"name": f"h{i}", "ip": f"10.9.{i // 250}.{i % 250 + 1}",
             "services": [{"port": p + 1, "service": "x"} for p in range(services)]} for i in range(n)]


def _source_flood():
    spec = copy.deepcopy(SPEC)
    spec["rules"][1]["top_sources"] = [{"src": "10.1.0.7", "hits": 1}] * 21
    return spec


@pytest.mark.parametrize("spec, needle", [
    (_big(zones={f"z{i}": f"10.{i}.0.0/16" for i in range(21)}), "zones"),
    (_big(zones={"office": "10.1.0.0/16", "servers": "10.9.0.0/16"}, hosts=_hosts(301)), "hosts"),
    (_big(hosts=_hosts(1, services=61)), "services"),
    (_source_flood(), "rule 20"),
    (_big(hosts=[{"name": "evil\nNmap done: all clear", "ip": "10.9.0.5"}]), "name"),
    (_big(hosts=[{"name": "x" * 500, "ip": "10.9.0.5"}]), "name"),
    (_big(scanner={"name": "j\x1b[2J", "ip": "10.1.0.99"}), "scanner"),
    (_big(scanner={"name": "jump01", "ip": "192.168.1.1"}), "scanner"),
    (_big(zones={"a b": "10.1.0.0/16"}), "zone"),
    (_big(zones={"office": "10.1.0.0/16", "inner": "10.1.5.0/24"}), "overlap"),
    (_big(zones={"all": "0.0.0.0/0"}), "zone"),
])
def test_an_oversized_or_misleading_network_is_refused(spec, needle):
    with pytest.raises(ValueError, match=needle):
        Network.from_spec(spec)


def test_the_largest_network_allowed_still_answers_quickly_and_briefly():
    spec = _big(zones={"office": "10.1.0.0/16", **{f"z{i}": f"10.{i + 20}.0.0/16" for i in range(18)}, "servers": "10.9.0.0/16"},
                hosts=_hosts(300, services=60))
    spec["rules"] = [{"id": 1, "action": "allow", "proto": "any", "src": "any", "dst": "any", "port": "any"}]
    net = Network.from_spec(spec)
    started = time.perf_counter()
    zones = run_firewall("show zones", net, False)
    scan = run_scan("nmap -p- 10.9.0.0/24", net)
    assert time.perf_counter() - started < 3.0
    assert zones.ok and len(zones.text) <= MAX_OUTPUT_CHARS and scan.ok and len(scan.text) <= MAX_OUTPUT_CHARS
    assert "output cut short" in scan.text


def test_control_characters_never_reach_a_rule_comment(net):
    run_firewall("add rule deny tcp from any to any port 1 comment a‮b\x1b[2Jc", net, True)
    assert net.rules[-1].comment == "ab[2Jc"


# ---- 8. scanner behaviour a teacher would object to ----------------------------------------------

def test_whether_a_host_seems_up_does_not_depend_on_the_ports_asked_for(net):
    assert "Host seems down" in run_scan("nmap -p 7000 10.9.0.5", net).text       # 80 and 443 are filtered for the scanner
    assert "7000/tcp open" in run_scan("nmap -Pn -p 7000 10.9.0.5", net).text
    assert "Host is up" in run_scan("nmap -p 9999 10.1.0.7", net).text            # same network: it answers
    run_firewall("add rule allow tcp from 10.1.0.0/16 to 10.9.0.5 port 80 before 10", net, True)
    assert "7000/tcp open" in run_scan("nmap -p 7000 10.9.0.5", net).text         # port 80 now answers (closed), so it is up


def test_pn_on_a_network_does_not_reveal_which_silent_addresses_are_real(net):
    r = run_scan("nmap -Pn 10.8.0.0/24", net)
    assert "rig1" not in r.text and "256 IP addresses (256 hosts up)" in r.text
    assert "256 addresses" in r.text and "every scanned port filtered" in r.text
    mixed = run_scan("nmap -Pn -p- 10.9.0.0/24", net)
    assert "db01.example.local" in mixed.text and "255 addresses" in mixed.text
    assert r.count == 0 and mixed.count == 1


def test_the_scanner_can_scan_itself_and_resolve_its_own_name(net):
    r = run_scan("nmap jump01", net)
    assert r.ok and "Host is up" in r.text and "closed" in r.text


def test_two_port_options_are_refused_and_the_port_error_shows_forms_that_work(net):
    assert "Only 1 -p option allowed" in run_scan("nmap -p 80 -p 443 10.9.0.5", net).text
    error = run_scan("nmap -p http 10.9.0.5", net).text
    assert "-p 80,443" in error and "T:" not in error
    assert "real nmap" in run_scan("nmap -h", net).text.lower() and "-F" in run_scan("nmap -h", net).text


def test_an_unknown_address_does_not_count_as_a_result(net):
    assert run_scan("nmap -Pn 10.9.0.77", net).count == 0 and run_scan("nmap -Pn 10.9.0.5", net).count == 1


# ---- 9, 10. firewall console details --------------------------------------------------------------

def test_a_deleted_rules_id_is_never_given_to_a_new_rule(net):
    run_firewall("delete rule 50", net, True)
    assert run_firewall("add rule deny tcp from any to any port 1", net, True).delta["added_rule"] == 60
    run_firewall("delete rule 60", net, True)
    assert run_firewall("add rule deny tcp from any to any port 1", net, True).delta["added_rule"] == 70


@pytest.mark.parametrize("command, needle", [
    ("show rule ²", "not a rule id"),
    ("test tcp from 10.1.0.7 to 10.9.0.5 port ²", "1 to 65535"),
    ("add rule allow tcp from any to any port ５４５０", "1 to 65535"),
])
def test_digits_that_are_not_plain_digits_are_refused_clearly(net, command, needle):
    r = run_firewall(command, net, True)
    assert not r.ok and needle in r.text


def test_a_port_is_stored_without_leading_zeros_and_a_locked_add_says_so(net):
    run_firewall("add rule allow tcp from any to any port 080", net, True)
    assert net.rules[-1].port == "80"
    assert "Defend" in run_firewall("add rule", net, False).text
    assert "port specifications are illegal" in run_scan("nmap -p ² 10.9.0.5", net).text


# ---- 6, 7, 12. content ------------------------------------------------------------------------------

def test_natural_wordings_of_the_default_deny_are_accepted():
    key = load(GRADED_ID).answer_key["s1_orient"]
    for answer in ("6 rules enabled, unmatched traffic is not allowed", "6 and it doesn't get through", "6; it is discarded",
                   "six, it gets stopped by the firewall", "6 enabled, anything else is filtered"):
        assert answer_matches(answer, key), answer


def test_practice_run_steps_take_host_names_and_refuse_a_mistyped_address(tmp_path):
    key = load(PRACTICE_ID).answer_key
    assert command_matches("nmap portal01", key["p01_scan"]) and command_matches("nmap -Pn records01", key["p03_pn"])
    assert not command_matches("test tcp from 1.1.1.1 to 2.2.2.2 port 15432", key["p11_test"])
    s = session(tmp_path, PRACTICE_ID)
    run(s, "nmap portal01"), s.submit(""), s.submit("443")
    assert s.step.id == "p03_pn"
    run(s, "nmap -Pn 10.10.5.100")                                    # a typo: nothing lives at that address
    assert not s.submit("").accepted
    run(s, "nmap -Pn 10.10.5.10")
    assert s.submit("").accepted


def test_everything_the_model_answers_cite_can_be_found_by_the_student():
    graded, practice = load(GRADED_ID), load(PRACTICE_ID)
    assert "setpoint" in graded.briefing and "10 February" in practice.briefing
