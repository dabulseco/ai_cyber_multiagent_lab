"""The shipped packet viewer and vulnerability report exercises: two practice walk-throughs and two graded labs."""
import ipaddress
import json
from pathlib import Path

import pytest

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

ROOT = Path(__file__).resolve().parents[2]
PCAP_PRACTICE, PCAP_GRADED = "pcap_basics_practice", "insider_exfil_packets"
VULN_PRACTICE, VULN_GRADED = "vuln_basics_practice", "supply_chain_vuln_triage"
TOOLS = {PCAP_PRACTICE: ["pcap", "firewall"], PCAP_GRADED: ["pcap", "firewall"], VULN_PRACTICE: ["vuln"], VULN_GRADED: ["vuln"]}
FIREWALL_STARTS = ("test ", "add ", "delete ", "disable ", "enable ", "show rule", "show zones")
DROP = "198.51.100.44"


def load(exercise_id):
    return load_exercise(ROOT / "data" / "exercises" / f"{exercise_id}.json")


def world_spec(exercise_id):
    return json.loads((ROOT / "data/worlds" / load(exercise_id).world / "world.json").read_text(encoding="utf-8"))


def session(tmp_path, exercise_id):
    ex = load(exercise_id)
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def run(s, command):
    tool = s.exercise.tools[0]
    if "firewall" in s.exercise.tools and command.lower().startswith(FIREWALL_STARTS):
        tool = "firewall"
    return s.run_tool(tool, command)


def fact_answer(key):
    return " ".join(group[0] for group in key.accept_terms)


def to_step(s, step_id):
    while s.step.id != step_id:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            run(s, step.example_command or key.expected_answer)
        assert s.submit(fact_answer(key) if step.response_type == "fact" else key.expected_answer).accepted, step.id


# ---- shape -------------------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOLS))
def test_the_exercise_loads_and_fits_its_world(exercise_id):
    ex = load(exercise_id)
    assert ex.tools == TOOLS[exercise_id] and ex.tool == TOOLS[exercise_id][0] and ex.track == "cyber"
    assert exercise_fits_world(ex, World.load(ROOT / "data/worlds" / ex.world)) is None


@pytest.mark.parametrize("exercise_id, title", [
    (PCAP_PRACTICE, "Practice: Packet Viewer Basics"), (VULN_PRACTICE, "Practice: Vulnerability Report Basics")])
def test_practice_shape(exercise_id, title):
    ex = load(exercise_id)
    assert ex.mode == "practice" and ex.title == title and "not graded" in ex.briefing.lower()
    assert ex.rubric["criteria"] == [] and all(s.criterion_id is None for s in ex.steps)
    order = ["setup", "detect", "investigate", "defend", "verify"]
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=order.index) and {s.phase for s in ex.steps} == set(order)
    kinds = [s.response_type for s in ex.steps]
    assert kinds.count("run") >= 6 and kinds.count("fact") >= 4 and kinds.count("action") == 1 and "explain" in kinds
    runs = [s for s in ex.steps if s.response_type == "run"]
    assert runs[0].example_command and any(not s.example_command for s in runs)


@pytest.mark.parametrize("practice_id, graded_id", [(PCAP_PRACTICE, PCAP_GRADED), (VULN_PRACTICE, VULN_GRADED)])
def test_graded_shape_and_rubric(practice_id, graded_id):
    ex = load(graded_id)
    assert ex.mode == "graded" and ex.prerequisite == practice_id and ex.prerequisite_required is False
    assert [s.phase for s in ex.steps] == ["setup", "detect", "investigate", "investigate", "defend", "verify"]
    assert [s.response_type for s in ex.steps] == ["fact", "fact", "fact", "explain", "action", "explain"]
    assert not any(s.teach or s.example_command for s in ex.steps)
    criteria = ex.rubric["criteria"]
    assert [c["id"] for c in criteria] == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert all([level["score"] for level in c["levels"]] == [0, 1, 2, 3] for c in criteria)
    assert {s.criterion_id for s in ex.steps} == {c["id"] for c in criteria}


def test_practice_and_graded_share_no_values_of_interest():
    def packet_values(exercise_id):
        packets = world_spec(exercise_id)["capture"]["packets"]
        names = {p[f] for p in packets for f in ("tls.sni", "dns.qry.name", "http.host") if f in p}
        return {p["src"] for p in packets} | {p["dst"] for p in packets}, names

    def vuln_values(exercise_id):
        section = world_spec(exercise_id)["vulns"]
        packages = {p["name"] for a in section["assets"] for p in a["packages"]} - {"openssl"}
        return {a["name"] for a in section["assets"]}, {f["id"] for f in section["findings"]}, packages
    for values, pair in ((packet_values, (PCAP_PRACTICE, PCAP_GRADED)), (vuln_values, (VULN_PRACTICE, VULN_GRADED))):
        assert all(not a & b for a, b in zip(values(pair[0]), values(pair[1])))


def test_outside_addresses_are_documentation_ranges_and_names_end_in_example():
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for exercise_id in (PCAP_PRACTICE, PCAP_GRADED):
        for p in world_spec(exercise_id)["capture"]["packets"]:
            for end in (p["src"], p["dst"]):
                ip = ipaddress.ip_address(end)
                assert ip.is_private or any(ip in net for net in doc), end
            for name in ("tls.sni", "dns.qry.name"):
                assert p.get(name, "x.example").endswith(".example"), p[name]
    for exercise_id in (VULN_PRACTICE, VULN_GRADED):
        assert all(f["id"].startswith("VS-") for f in world_spec(exercise_id)["vulns"]["findings"])


# ---- practice content --------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", [PCAP_PRACTICE, VULN_PRACTICE])
def test_every_practice_step_completes_with_its_own_command_and_has_coaching(tmp_path, exercise_id):
    s = session(tmp_path, exercise_id)
    while not s.finished:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            assert step.teach and key.feedback and key.run_terms, step.id
            assert not s.submit("").accepted, step.id
            command = step.example_command or key.expected_answer
            assert run(s, command).ok, (step.id, command)
            assert command_matches(command, key), step.id
            assert s.submit("").accepted, step.id
        elif step.response_type == "fact":
            assert key.feedback and answer_matches(key.expected_answer, key), step.id
            assert s.submit(fact_answer(key)).accepted, step.id
        elif step.response_type == "explain":
            assert s.submit(key.expected_answer).accepted, step.id
        else:
            assert step.teach and not s.submit("done").accepted, step.id
            for command in key.expected_answer.split(". ")[0].split(" then "):
                assert run(s, command.strip("` .")).ok, command
            result = s.submit("done")
            assert result.accepted and all(result.evidence.values()) and len(result.evidence) >= 2, result.message
    assert read_session(s.log.path)[-1]["type"] == "session_end"


@pytest.mark.parametrize("exercise_id, wrong", [
    (PCAP_PRACTICE, {"c02_proto": "smb", "c04_top": "198.51.100.61", "c07_sni": "firstharbor-bank", "c11_password": "admin",
                     "c15_result": "allow"}),
    (VULN_PRACTICE, {"v02_isolated": "office-nas", "v04_highest": "VS-503", "v06_reach": "internet", "v08_exploited": "20 July",
                     "v10_version": "3.2", "v13_result": "2.4.1"}),
])
def test_practice_facts_reject_a_near_miss(exercise_id, wrong):
    key = load(exercise_id).answer_key
    for step_id, answer in wrong.items():
        assert not answer_matches(answer, key[step_id]), step_id


def test_practice_run_steps_are_not_met_by_some_other_command():
    for exercise_id in (PCAP_PRACTICE, VULN_PRACTICE):
        ex = load(exercise_id)
        runs = [s for s in ex.steps if s.response_type == "run"]
        for step in runs:
            others = [o.example_command or ex.answer_key[o.id].expected_answer for o in runs if o.id != step.id]
            clashes = [c for c in others if command_matches(c, ex.answer_key[step.id]) and "".join(c.split()) != "".join(
                (step.example_command or ex.answer_key[step.id].expected_answer).split())]
            assert not clashes, (step.id, clashes)


def test_pcap_practice_says_what_is_wrong_with_a_block_that_is_too_wide_or_too_low(tmp_path):
    s = session(tmp_path, PCAP_PRACTICE)
    to_step(s, "c13_contain")
    run(s, "add rule deny any from 192.168.50.0/24 to 203.0.113.140 port any")            # lands below the allow
    assert "still allowed" in s.submit("done").message
    run(s, "disable rule 10")
    assert "depends on" in s.submit("done").message


def test_vuln_practice_refuses_score_order(tmp_path):
    s = session(tmp_path, VULN_PRACTICE)
    to_step(s, "v11_triage")
    for command in ("triage VS-501 p1", "triage VS-503 p2", "triage VS-502 p3", "triage VS-504 p4", "triage VS-505 p4"):
        assert run(s, command).ok
    message = s.submit("done").message
    assert "is not set to p1" in message and "should not be p1" in message and "false positive has not been marked" in message


# ---- the exfiltration lab ----------------------------------------------------------------------

def test_the_exfiltration_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, PCAP_GRADED)
    assert "1278 packets" in run(s, "summary").text
    top = run(s, "conversations").text.splitlines()[1].split()
    assert top[:2] == ["10.5.10.22", DROP] and int(top[3]) > 14_000_000
    named = run(s, "packets tls.sni contains sharedrop")
    assert named.count == 3 and "files.sharedrop-cloud.example" in named.text
    assert "cannot be read" in run(s, "follow 711").text and "payroll" not in run(s, "follow 711").text
    rdp = run(s, "packets ip.dst == 10.5.10.22 && tcp.dstport == 3389")
    assert rdp.count == 140 and "10.5.20.77" in rdp.text and "16:02:05" in rdp.text
    beacon = run(s, "follow 70").text
    assert "WinHttp/5.1 updater" in beacon and "< wait" in beacon and "cdn-metrics.example" in beacon
    assert run(s, "packets http && ip.src == 10.5.20.77").count == 22
    assert "employee_bank_details" in run(s, "packets ip.addr == 10.5.10.30").text
    assert "paywise-payroll" in run(s, "packets ip.addr == 203.0.113.20 && tls.sni").text
    assert "rule 40" in run(s, f"test tcp from 10.5.10.22 to {DROP} port 443").text
    assert "rule 30" in run(s, "test tcp from 10.5.10.22 to 203.0.113.20 port 443").text


def test_exfiltration_fact_steps():
    key = load(PCAP_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_before"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    assert not answer_matches("1278 packets, mostly RDP", key["s1_orient"])
    assert not answer_matches("10.5.10.22 to 203.0.113.20, paywise", key["s2_detect"])
    assert not answer_matches("10.5.20.77 on port 443", key["s3_before"])
    assert not answer_matches("10.5.10.30 port 3389", key["s3_before"])


EXFIL_CASES = {
    "deny the destination for everyone, above the allows": ([f"add rule deny any from 10.5.0.0/16 to {DROP} port any before 30"], True, True),
    "deny from anywhere, above the general allow": ([f"add rule deny tcp from any to {DROP} port 443 before 40"], True, True),
    "nothing": ([], False, True),
    "deny added at the bottom": ([f"add rule deny any from 10.5.0.0/16 to {DROP} port any"], False, True),
    "deny only the reporting host": ([f"add rule deny any from 10.5.10.22 to {DROP} port any before 30"], False, True),
    "switch off outbound web": (["disable rule 40"], True, False),
    "cut the reporting host off from everything": (["add rule deny any from 10.5.10.22 to any port any before 10"], False, False),
    "also stop the workstation's remote desktop": (
        [f"add rule deny any from 10.5.0.0/16 to {DROP} port any before 10", "add rule deny tcp from 10.5.20.77 to 10.5.10.22 port 3389 before 10"],
        True, True),
}


@pytest.mark.parametrize("case", sorted(EXFIL_CASES))
def test_exfiltration_containment_evidence(tmp_path, case):
    commands, closed, kept = EXFIL_CASES[case]
    s = session(tmp_path, PCAP_GRADED)
    to_step(s, "s5_contain")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"exposure_closed": closed, "needed_connections_kept": kept}, case


# ---- the supply chain lab ----------------------------------------------------------------------

def test_the_supply_chain_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, VULN_GRADED)
    assert run(s, "show assets").count == 8 and run(s, "show findings").count == 8
    first = run(s, "show findings").text.splitlines()[1].split()
    assert first[:5] == ["VS-7001", "9.8", "critical", "no", "lab-printer-3d"]
    rows = [line.split() for line in run(s, "find package reportgen").text.splitlines()[1:]]
    assert sorted((r[0], r[2]) for r in rows) == [("app-prod-01", "1.4.2"), ("app-stage-01", "1.4.2"), ("ci-runner-02", "1.4.3"), ("dev-ws-11", "1.4.3")]
    runner = run(s, "show finding VS-7003").text
    assert "update.reportgen-cdn.example" in runner and "204 bytes" in runner and "REGISTRY_PUBLISH_TOKEN" in runner
    assert "not logged" in run(s, "show finding VS-7004").text
    prod = run(s, "show finding VS-7005").text
    assert "Matched on the package name" in prod and "Installed version" not in prod and "false positive" not in prod.lower()
    assert "isolated" in run(s, "show finding VS-7001").text and "since 9 May" in run(s, "show finding VS-7002").text
    assert "internet" in run(s, "show finding VS-7002").text and "not been deployed" in run(s, "show asset registry-01").text


def test_supply_chain_fact_steps():
    key = load(VULN_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_runner"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    assert not answer_matches("8 machines, VS-7003 on ci-runner-02", key["s1_orient"])
    assert not answer_matches("ci-runner-02, dev-ws-11 and app-prod-01 all have 1.4.3", key["s2_detect"])
    assert not answer_matches("it contacted registry-01, 204 bytes", key["s3_runner"])


GOOD = ["triage VS-7003 p1", "triage VS-7002 p1", "triage VS-7004 p2", "triage VS-7005 fp", "triage VS-7001 p3",
        "triage VS-7006 p3", "triage VS-7007 p4", "triage VS-7008 p4"]
BY_SCORE = ["triage VS-7001 p1", "triage VS-7003 p1", "triage VS-7004 p1", "triage VS-7005 p1", "triage VS-7002 p2",
            "triage VS-7006 p3", "triage VS-7007 p4", "triage VS-7008 p4"]
VULN_CASES = {
    "runner and gateway first, false positive marked": (GOOD, (True, True, True, True, True), {"rotated", "updated to 9.4.2"}, set()),
    "nothing": ([], (False, True, False, True, False), {"from an address outside the college", "administrator session", "source-control token"}, {"rotated"}),
    "by score": (BY_SCORE, (False, False, False, True, True), {"rotated", "administrator session", "re-flashing", "never installed there"}, {"updated to 9.4.2"}),
    "everything p1": ([f"triage VS-700{n} p1" for n in range(1, 9)], (True, False, False, True, True), {"re-flashing", "never installed there"}, set()),
    "dismiss the workstation because nothing was logged": (
        GOOD[:2] + ["triage VS-7004 fp"] + GOOD[3:], (True, True, True, False, False), {"source-control token"}, set()),
    "dismiss the runner": (["triage VS-7003 fp", "triage VS-7002 p1", "triage VS-7005 fp"], (False, True, True, False, False),
                           {"from an address outside the college"}, {"rotated"}),
}


@pytest.mark.parametrize("case", sorted(VULN_CASES))
def test_supply_chain_triage_evidence_and_what_follows(tmp_path, case):
    commands, (first, not_first, dismissed, not_dismissed, soon), seen, unseen = VULN_CASES[case]
    s = session(tmp_path, VULN_GRADED)
    to_step(s, "s5_triage")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"findings_first": first, "findings_not_first": not_first, "findings_dismissed": dismissed,
                               "findings_not_dismissed": not_dismissed, "findings_soon": soon}, case
    events = run(s, "show events").text
    assert all(text in events for text in seen) and not any(text in events for text in unseen), events


# ---- nothing gives the answers away ------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOLS))
def test_no_fact_prompt_gives_away_its_own_answer(exercise_id):
    ex = load(exercise_id)
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact" and key.leak_terms:
            assert not check_leak(step.prompt, key).leaked, step.id


def test_graded_briefings_and_prompts_hold_no_answers():
    exfil, supply = load(PCAP_GRADED), load(VULN_GRADED)
    for word in (DROP, "sharedrop", "10.5.20.77", "3389", "203.0.113.99", "rule 40", "1278"):
        assert word not in exfil.briefing and all(word not in s.prompt for s in exfil.steps), word
    for word in ("VS-7003", "VS-7005", "VS-7001", "ci-runner-02", "dev-ws-11", "1.4.2", "reportgen-cdn", "false positive"):
        assert word not in supply.briefing and all(word not in s.prompt for s in supply.steps), word


@pytest.mark.parametrize("exercise_id, step_id, sentence, leaked", [
    (PCAP_GRADED, "s2_detect", "The upload went to 198.51.100.44.", True),
    (PCAP_GRADED, "s2_detect", "Look for sharedrop in the server names.", True),
    (PCAP_GRADED, "s3_before", "There was a remote desktop session from 10.5.20.77.", True),
    (PCAP_GRADED, "s5_contain", "Add your deny before 40.", True),
    (PCAP_GRADED, "s2_detect", "Which command adds packets up by pairs of addresses?", False),
    (PCAP_GRADED, "s3_before", "What filter would show only packets arriving at that host?", False),
    (PCAP_GRADED, "s5_contain", "In what order does the firewall check its rules, and what does that mean for a new one?", False),
    (VULN_GRADED, "s2_detect", "Use find package to see the versions.", True),
    (VULN_GRADED, "s2_detect", "Only the build runner and the developer workstation have it.", True),
    (VULN_GRADED, "s5_triage", "VS-7005 is a false positive.", True),
    (VULN_GRADED, "s5_triage", "Put the VPN gateway at p1.", True),
    (VULN_GRADED, "s2_detect", "Is a finding the same thing as the package being installed? How could you check?", False),
    (VULN_GRADED, "s5_triage", "Besides the score, what does the report tell you about each machine?", False),
])
def test_the_tutor_guard_on_the_graded_labs(exercise_id, step_id, sentence, leaked):
    assert check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked is leaked


# ---- replays -----------------------------------------------------------------------------------

@pytest.mark.parametrize("script_name, exercise_id, evidence", [
    ("insider_exfil_careful", PCAP_GRADED, {"exposure_closed": True, "needed_connections_kept": True}),
    ("supply_chain_careful", VULN_GRADED, {"findings_first": True, "findings_not_first": True, "findings_dismissed": True,
                                           "findings_not_dismissed": True, "findings_soon": True}),
])
def test_the_shipped_replay_works_the_graded_lab_to_the_end(tmp_path, script_name, exercise_id, evidence):
    script = load_script(ROOT / "data/replays" / f"{script_name}.json")
    path = run_replay(script, ROOT, TutorAgent(lambda m: "What does the output tell you?", lambda q: []), tmp_path)
    events = read_session(path)
    assert events[0]["exercise_id"] == exercise_id and events[-1]["type"] == "session_end"
    submissions = [e for e in events if e["type"] == "submission"]
    assert len(submissions) == 7 and [e["accepted"] for e in submissions if e["step_id"] == "s2_detect"] == [False, True]
    assert all(e["accepted"] for e in submissions if e["step_id"] != "s2_detect")
    assert submissions[-1]["evidence"] == evidence
    commands = [e for e in events if e["type"] == "tool_command"]
    assert {e["tool"] for e in commands} == set(TOOLS[exercise_id]) and len(commands) >= 12
    assert sum(1 for e in events if e["type"] == "tutor_turn") >= 2
