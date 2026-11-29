"""The scanner and the firewall console inside a lab session, on a small made-up world."""
import copy
import json
from pathlib import Path

import pytest
from test_network import SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
EXPOSED = ["tcp", "10.1.0.7", "10.9.0.5", 7000]
NEEDED = ["tcp", "10.1.5.3", "10.9.0.5", 443]


def _exercise(mode="graded", tools=("scan", "firewall")):
    graded = mode == "graded"
    criteria = [{"id": "c1", "description": "d", "weight": 1,
                 "levels": [{"score": 0, "descriptor": "a"}, {"score": 1, "descriptor": "b"}]}] if graded else []
    data = {
        "id": "net_ex", "title": "Net", "track": "cyber", "tool": "scan", "scenario_id": "x", "world": "net_world",
        "mode": mode,
        "steps": [
            {"id": "s1", "phase": "detect", "prompt": "Which port?", "response_type": "fact", "criterion_id": "c1" if graded else None},
            {"id": "s2", "phase": "defend", "prompt": "Close it.", "response_type": "action", "criterion_id": "c1" if graded else None},
            {"id": "s3", "phase": "verify", "prompt": "Did it hold?", "response_type": "fact", "criterion_id": "c1" if graded else None},
        ],
        "rubric": {"criteria": criteria},
        "answer_key": {
            "s1": {"expected_answer": "7000", "accept_terms": [["7000"]], "leak_terms": ["7000"]},
            "s2": {"expected_answer": "disable rule 20", "accept_terms": [], "leak_terms": [],
                   "state_check": {"exposure_closed": [EXPOSED], "needed_connections_kept": [NEEDED]}},
            "s3": {"expected_answer": "filtered", "accept_terms": [["filtered"]], "leak_terms": []},
        },
    }
    if tools is not None:
        data["tools"] = list(tools)
    return data


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    world_dir = root / "data" / "worlds" / "net_world"
    world_dir.mkdir(parents=True)
    (world_dir / "events.csv").write_text("timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    (world_dir / "world.json").write_text(json.dumps({"id": "net_world", "events_file": "events.csv", "network": SPEC}), encoding="utf-8")
    (root / "data" / "exercises" / "net_ex.json").write_text(json.dumps(_exercise()), encoding="utf-8")
    return root


def start(project, data=None, tmp="logs"):
    path = project / "data" / "exercises" / "net_ex.json"
    if data is not None:
        path.write_text(json.dumps(data), encoding="utf-8")
    ex = load_exercise(path)
    return LabSession.start(ex, World.load(project / "data" / "worlds" / ex.world), TutorAgent(lambda m: "Hm?", lambda q: []),
                            SessionLog.create(project / tmp, "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def tool_events(session):
    return [e for e in read_session(session.log.path) if e["type"] == "tool_command"]


# ---- exercise and world ---------------------------------------------------------------------

def test_an_exercise_names_its_tools_and_old_exercises_keep_theirs(project):
    assert load_exercise(project / "data/exercises/net_ex.json").tools == ["scan", "firewall"]
    old = load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json")
    assert old.tools == ["siem", "response"]


@pytest.mark.parametrize("tools", [["scan", "telnet"], "scan", [], ["scan", "scan"], [1]])
def test_unknown_or_malformed_tools_are_refused(project, tools):
    path = project / "data/exercises/net_ex.json"
    path.write_text(json.dumps(_exercise(tools=tools)), encoding="utf-8")
    with pytest.raises(ValueError, match="tools"):
        load_exercise(path)


def test_a_world_without_a_network_loads_as_before_and_its_snapshot_is_unchanged():
    world = World.load(ROOT / "data/worlds/credential_theft_vpn")
    assert world.network is None and set(world.snapshot()) == {"blocked_ips", "disabled_accounts", "active_sessions"}


def test_a_network_exercise_needs_a_network_world_and_well_formed_checks(project):
    ex = load_exercise(project / "data/exercises/net_ex.json")
    assert exercise_fits_world(ex, World.load(project / "data/worlds/net_world")) is None
    assert "network" in exercise_fits_world(ex, World.load(ROOT / "data/worlds/credential_theft_vpn"))
    bad = _exercise()
    bad["answer_key"]["s2"]["state_check"] = {"exposure_closed": [["tcp", "10.1.0.7", "db01", 7000]]}
    path = project / "data/exercises/net_ex.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    assert "s2" in exercise_fits_world(load_exercise(path), World.load(project / "data/worlds/net_world"))
    old = load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json")
    assert exercise_fits_world(old, World.load(ROOT / "data/worlds/credential_theft_vpn")) is None


def test_a_malformed_network_stops_the_world_loading(project):
    path = project / "data/worlds/net_world/world.json"
    spec = copy.deepcopy(SPEC)
    spec["rules"][0]["action"] = "permit"
    path.write_text(json.dumps({"id": "net_world", "events_file": "events.csv", "network": spec}), encoding="utf-8")
    with pytest.raises(ValueError, match="rule 10"):
        World.load(path.parent)


# ---- tools in a session ---------------------------------------------------------------------

def test_scan_and_firewall_commands_run_and_are_logged(project):
    s = start(project)
    scan = s.run_tool("scan", "nmap -Pn -p 7000 10.9.0.5")
    assert scan.ok and "7000/tcp open" in scan.text
    shown = s.run_tool("firewall", "show rule 20")
    assert shown.ok and "TEMP visit" in shown.text
    bad = s.run_tool("scan", "nmap -x")
    assert not bad.ok
    assert [(c["tool"], c["error"] is None, c["rows"]) for c in s.command_history] == [
        ("scan", True, 1), ("firewall", True, 1), ("scan", False, 0)]
    events = tool_events(s)
    assert [(e["tool"], e["command"], e["ok"], e["step_id"]) for e in events] == [
        ("scan", "nmap -Pn -p 7000 10.9.0.5", True, "s1"), ("firewall", "show rule 20", True, "s1"), ("scan", "nmap -x", False, "s1")]
    assert "7000/tcp open" in events[0]["message"] and events[0]["total"] == 1 and events[0]["error"] is None
    assert events[2]["error"] and "unrecognized option" in events[2]["error"]


def test_long_output_is_logged_in_part(project):
    s = start(project)
    s.run_tool("scan", "nmap -p 1-10 10.1.0.7")
    assert len(tool_events(s)[0]["message"]) <= 4000


def test_rules_cannot_be_changed_before_the_defend_phase(project):
    s = start(project)
    locked = s.run_tool("firewall", "disable rule 20")
    assert not locked.ok and "Defend" in locked.text
    s.submit("7000")
    assert s.step.phase == "defend"
    changed = s.run_tool("firewall", "disable rule 20")
    assert changed.ok and tool_events(s)[-1]["delta"] == {"disabled_rule": 20}
    assert "7000/tcp filtered" in s.run_tool("scan", "nmap -Pn -p 7000 10.9.0.5").text


def test_a_tool_the_exercise_does_not_use_is_refused(project):
    s = start(project)
    assert s.run_query("search index=*").error == MSG_NO_TOOL
    assert s.run_action("show blocked").message == MSG_NO_TOOL
    assert s.run_tool("siem", "search index=*").text == MSG_NO_TOOL and not s.run_tool("telnet", "x").ok
    siem = LabSession.start(
        load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json"), World.load(ROOT / "data/worlds/credential_theft_vpn"),
        TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(project / "old", "s-1"), "s-1", "college", "m", clock=lambda: 0.0)
    assert siem.run_tool("scan", "nmap 10.5.33.8").text == MSG_NO_TOOL
    assert siem.run_query("search index=* | head 1").error is None


def test_tools_stop_when_the_session_has_ended(project):
    s = start(project)
    s.submit("7000"), s.run_tool("firewall", "disable rule 20"), s.submit("done"), s.submit("filtered")
    assert s.finished and "ended" in s.run_tool("scan", "nmap 10.9.0.5").text


# ---- containment evidence -------------------------------------------------------------------

def test_graded_containment_is_recorded_whatever_the_student_did(project):
    s = start(project)
    s.submit("7000")
    result = s.submit("done")                                   # nothing was changed
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"exposure_closed": False, "needed_connections_kept": True}
    submission = [e for e in read_session(s.log.path) if e["type"] == "submission"][-1]
    assert submission["world_snapshot"]["firewall_rules"][1]["id"] == 20


def test_blocking_everything_closes_the_exposure_but_breaks_what_is_needed(project):
    s = start(project)
    s.submit("7000")
    s.run_tool("firewall", "add rule deny any from any to any port any before 10")
    assert s.submit("done").evidence == {"exposure_closed": True, "needed_connections_kept": False}


def test_a_rule_added_after_the_broad_one_does_not_close_the_exposure(project):
    s = start(project)
    s.submit("7000")
    s.run_tool("firewall", "add rule deny tcp from 10.1.0.7 to 10.9.0.5 port 7000")
    assert s.submit("done").evidence == {"exposure_closed": False, "needed_connections_kept": True}


def test_practice_says_what_is_still_open_in_plain_words(project):
    s = start(project, _exercise(mode="practice"))
    s.submit("7000")
    r = s.submit("done")
    assert not r.accepted and "a connection that should be stopped is still allowed" in r.message
    s.run_tool("firewall", "add rule deny any from any to any port any before 10")
    r = s.submit("done")
    assert not r.accepted and "a connection the site depends on is now blocked" in r.message and "still allowed" not in r.message
    s.run_tool("firewall", "delete rule 60"), s.run_tool("firewall", "disable rule 20")
    assert s.submit("done").accepted


def test_a_practice_run_step_is_done_by_running_the_tool_command(project):
    data = _exercise(mode="practice")
    data["steps"].insert(0, {"id": "s0", "phase": "setup", "prompt": "Run it.", "response_type": "run",
                             "criterion_id": None, "teach": "t", "example_command": "show rules"})
    data["answer_key"]["s0"] = {"expected_answer": "x", "run_terms": [["showrules"]], "feedback": "Type show rules."}
    s = start(project, data)
    s.run_tool("firewall", "show rule 20")
    r = s.submit("")
    assert not r.accepted and r.message == "Type show rules."
    s.run_tool("firewall", "show rules")
    assert s.submit("").accepted and s.step.id == "s1"


# ---- evaluation and replay ------------------------------------------------------------------

def test_evidence_counts_tool_errors_for_the_new_tools(project):
    s = start(project)
    s.run_tool("scan", "nmap -x"), s.run_tool("firewall", "show rules")
    ex = load_exercise(project / "data/exercises/net_ex.json")
    commands = step_evidence(read_session(s.log.path), ex)["s1"].commands
    assert [(c["tool"], bool(c["error"])) for c in commands] == [("scan", True), ("firewall", False)]


def test_a_replay_can_drive_the_new_tools(project):
    script = {"exercise_id": "net_ex", "actions": [
        {"do": "scan", "text": "nmap -Pn -p- 10.9.0.5"}, {"do": "submit", "text": "7000"},
        {"do": "firewall", "text": "disable rule 20"}, {"do": "submit", "text": "done"},
        {"do": "scan", "text": "nmap -Pn -p 7000 10.9.0.5"}, {"do": "submit", "text": "filtered"}]}
    path = run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), project / "replays")
    events = read_session(path)
    assert events[-1]["type"] == "session_end"
    assert [e["tool"] for e in events if e["type"] == "tool_command"] == ["scan", "firewall", "scan"]
    contain = [e for e in events if e["type"] == "submission"][1]
    assert contain["evidence"] == {"exposure_closed": True, "needed_connections_kept": True}
