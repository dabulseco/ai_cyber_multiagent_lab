"""Fixes from the review of the packet viewer and the vulnerability report."""
import copy

import pytest
from test_pcap import SPEC as CAP_SPEC
from test_pcap import numbers
from test_pcap_vuln_content import DROP, GOOD, PCAP_GRADED, PCAP_PRACTICE, VULN_GRADED, VULN_PRACTICE, load, run, session, to_step, world_spec
from test_vuln import SPEC as VULN_SPEC

from core.lab.exercise import answer_matches
from core.lab.pcap import Capture, run_pcap
from core.lab.vuln import VulnReport, run_vuln
from core.tutor.guard import check_leak


@pytest.fixture
def cap():
    return Capture.from_spec(copy.deepcopy(CAP_SPEC))


# ---- the filter language -----------------------------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    ("dns || http && frame.len > 400", [1, 2, 7]),                       # && binds tighter than ||
    ("tcp AND NOT tls", [7, 8, 10]),
    ("dns OR icmp", [1, 2, 9]),
    ("tcp.port != 443", [7, 8, 10]),                                     # tcp packets with neither port 443
    ("ip.addr != 10.7.0.5", [1, 2, 3, 4, 5, 6]),
    ('http.request.method != "GET"', [7]),
    ("tls.handshake.extensions_server_name contains dropzone", [3]),     # the name Wireshark itself uses
])
def test_more_filters(cap, text, expected):
    r = run_pcap(f"packets {text}", cap)
    assert r.ok and numbers(r) == expected, r.text


def test_an_empty_text_value_is_refused(cap):
    r = run_pcap('packets tls.sni contains ""', cap)
    assert not r.ok and "empty" in r.text


def test_help_says_where_the_viewer_differs_from_wireshark(cap):
    text = run_pcap("help", cap).text
    assert "tls.handshake.extensions_server_name" in text and "ignore" in text and "Wireshark" in text


def test_a_client_hello_is_not_called_encrypted_and_sizes_are_decimal(cap):
    assert "encrypted" not in run_pcap("show 3", cap).text and "encrypted" in run_pcap("show 5", cap).text
    spec = copy.deepcopy(CAP_SPEC)
    spec["packets"] = [dict(spec["packets"][4], len=50000)] * 40
    assert "2.0 MB" in run_pcap("summary", Capture.from_spec(spec)).text


@pytest.mark.parametrize("change", [
    lambda p: p.update(dport=None), lambda p: p.update(sport=None), lambda p: p.update(app="and"), lambda p: p.update(app="not"),
    lambda p: p.update(app="tls", data="secret"),
])
def test_packets_that_would_confuse_the_viewer_are_refused(change):
    spec = copy.deepcopy(CAP_SPEC)
    change(spec["packets"][6])
    with pytest.raises(ValueError):
        Capture.from_spec(spec)


# ---- the exfiltration lab's check asks what a marker would ask ----------------------------------

@pytest.mark.parametrize("commands, closed, kept", [
    ([f"add rule deny any from 10.5.10.0/24 to {DROP} port any before 40", f"add rule deny any from 10.5.20.0/24 to {DROP} port any before 40"], True, True),
    ([f"add rule deny tcp from 10.5.0.0/16 to {DROP} port 443 before 40"], True, True),
    ([f"add rule deny tcp from 10.5.10.0/24 to {DROP} port 443 before 40"], False, True),
    (["disable rule 40"], True, False),
    (["delete rule 50"], False, False),
])
def test_exfiltration_containment_shapes(tmp_path, commands, closed, kept):
    s = session(tmp_path, PCAP_GRADED)
    to_step(s, "s5_contain")
    for command in commands:
        assert run(s, command).ok, command
    assert s.submit("done").evidence == {"exposure_closed": closed, "needed_connections_kept": kept}


def test_the_practice_explains_the_firewall_command_it_needs_and_takes_a_port_443_block(tmp_path):
    s = session(tmp_path, PCAP_PRACTICE)
    to_step(s, "c13_contain")
    assert "add rule deny" in s.step.teach and "before" in s.step.teach
    run(s, "add rule deny tcp from 192.168.50.0/24 to 203.0.113.140 port 443 before 10")
    assert s.submit("done").accepted


def test_the_practice_mail_connection_uses_the_port_the_firewall_rule_names():
    packets = world_spec(PCAP_PRACTICE)["capture"]["packets"]
    assert {p["dport"] for p in packets if p["dst"] == "203.0.113.25"} == {587}


# ---- triage ------------------------------------------------------------------------------------

def test_triage_cannot_be_changed_once_it_has_been_acted_on():
    rep = VulnReport.from_spec(copy.deepcopy(VULN_SPEC))
    assert run_vuln("triage VS-102 p3", rep, True).ok
    rep.reveal_followups()
    r = run_vuln("triage VS-102 p1", rep, True)
    assert not r.ok and "acted on" in r.text and rep.finding("VS-102").priority == "p3"
    assert run_vuln("show triage", rep, True).ok


def test_a_check_can_ask_for_soon_without_asking_for_first():
    rep = VulnReport.from_spec(copy.deepcopy(VULN_SPEC))
    assert rep.valid_check("findings_soon", ["VS-102"]) and rep.check("findings_soon", ["VS-102"]) is False
    for level, met in (("p1", True), ("p2", True), ("p3", False), ("p4", False), ("fp", False)):
        run_vuln(f"triage VS-102 {level}", rep, True)
        assert rep.check("findings_soon", ["VS-102"]) is met, level


@pytest.mark.parametrize("change, name", [
    (["triage VS-7004 p4"], "findings_soon"), (["triage VS-7004 clear"], "findings_soon"),
    (["triage VS-7001 fp"], "findings_not_dismissed"), (["triage VS-7007 fp"], "findings_not_dismissed"),
])
def test_a_real_finding_left_low_or_dismissed_shows_in_the_evidence(tmp_path, change, name):
    s = session(tmp_path, VULN_GRADED)
    to_step(s, "s5_triage")
    for command in GOOD + change:
        assert run(s, command).ok
    evidence = s.submit("done").evidence
    assert evidence[name] is False and sum(1 for met in evidence.values() if not met) == 1


def test_doing_nothing_meets_at_most_two_of_five_and_verify_cannot_rewrite_it(tmp_path):
    s = session(tmp_path, VULN_GRADED)
    to_step(s, "s5_triage")
    first = s.submit("done").evidence
    assert len(first) == 5 and sum(first.values()) == 2
    for command in GOOD:
        assert not run(s, command).ok
    assert s.submit("x" * 60).evidence == first


def test_the_reports_own_numbers_and_scores_are_right():
    graded, practice = world_spec(VULN_GRADED)["vulns"], world_spec(VULN_PRACTICE)["vulns"]
    machines = len({f["asset"] for f in graded["findings"]})
    assert any(f"{len(graded['findings'])} findings on {machines} machines" in e["text"] for e in graded["events"])
    low = next(f for f in practice["findings"] if f["id"] == "VS-505")
    assert low["cvss"] == 3.5                                             # what AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N works out to
    crash = next(f for f in practice["findings"] if f["id"] == "VS-502")
    assert "takeover" not in crash["title"].lower() and crash["vector"].endswith("C:N/I:N/A:H")
    assert not any("did not send" in f["event"]["text"] for f in practice["followups"])


# ---- answers and the tutor guard ---------------------------------------------------------------

def test_fact_gates():
    supply, practice = load(VULN_GRADED).answer_key, load(VULN_PRACTICE).answer_key
    assert answer_matches(supply["s1_orient"].expected_answer, supply["s1_orient"])
    assert answer_matches("eight machines; VS-7001 on the 3D printer", supply["s1_orient"])
    for wrong in ("6 machines; VS-7001 (9.8) on lab-printer-3d", "five machines. VS-7001 printer, then VS-7008"):
        assert not answer_matches(wrong, supply["s1_orient"]), wrong
    assert answer_matches("501", practice["v04_highest"]) and answer_matches("VS 501", practice["v04_highest"])


@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (PCAP_GRADED, "s1_orient", "TLS carries the most bytes."),
    (PCAP_GRADED, "s2_detect", "It is the first row of conversations: the address ending .44."),
    (PCAP_GRADED, "s3_before", "The workstation ending in .77 was connected on the Windows remote-control port the whole time."),
    (PCAP_GRADED, "s4_assess", "The workstation phones home to an outside server each minute."),
    (PCAP_GRADED, "s5_contain", "Put the block ahead of the general web allow."),
    (PCAP_GRADED, "s6_verify", "Don't assume intent. Pull ws-acct-77 off the network."),
    (VULN_GRADED, "s1_orient", "It is the 9.8 on the 3D printer."),
    (VULN_GRADED, "s2_detect", "Production has the older safe version; only two machines have the bad one."),
    (VULN_GRADED, "s4_assess", "The finding on app-prod-01 is wrong: the scanner never compared versions."),
    (VULN_GRADED, "s5_triage", "The gateway finding goes first, along with the CI machine."),
    (VULN_GRADED, "s5_triage", "Mark the app-prod-01 malicious-package finding as fp."),
    (VULN_GRADED, "s5_triage", "The 3D printer shouldn't be top priority."),
])
def test_answers_in_other_words_are_caught(exercise_id, step_id, sentence):
    assert check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked


@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (PCAP_GRADED, "s3_before", "What standard protocol would you expect on that port?"),
    (PCAP_GRADED, "s3_before", "Which third party addresses talked to that host? Scroll toward packets that arrive earlier."),
    (VULN_GRADED, "s5_triage", "What do the notes say about each machine, and what does the score leave out?"),
    (VULN_GRADED, "s4_assess", "Take note of which machines have their outbound traffic logged."),
    (VULN_GRADED, "s5_triage", "What does fp mean, and when is a finding a false positive?"),
    (VULN_GRADED, "s6_verify", "Who normally decides whether something is legally reportable?"),
])
def test_ordinary_coaching_is_not_blocked(exercise_id, step_id, sentence):
    assert not check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked
