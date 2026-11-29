"""The packet viewer and the vulnerability report inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_network import SPEC as NET_SPEC
from test_pcap import SPEC as CAP_SPEC
from test_vuln import SPEC as VULN_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

VULN_CHECK = {"findings_first": ["VS-102"], "findings_not_first": ["VS-101"], "findings_dismissed": ["VS-103"],
              "findings_not_dismissed": ["VS-102", "VS-104"]}
FLOW_CHECK = {"exposure_closed": [["tcp", "10.1.0.7", "10.9.0.5", 7000]], "needed_connections_kept": [["tcp", "10.1.5.3", "10.9.0.5", 443]]}


def _exercise(tools, check, mode="graded"):
    criterion = "c1" if mode == "graded" else None
    criteria = [{"id": "c1", "description": "d", "weight": 1,
                 "levels": [{"score": 0, "descriptor": "a"}, {"score": 1, "descriptor": "b"}]}] if mode == "graded" else []
    return {
        "id": "ex", "title": "Ex", "track": "cyber", "tool": tools[0], "scenario_id": "x", "world": "w", "mode": mode, "tools": list(tools),
        "steps": [
            {"id": "s1", "phase": "detect", "prompt": "What?", "response_type": "fact", "criterion_id": criterion},
            {"id": "s2", "phase": "defend", "prompt": "Act.", "response_type": "action", "criterion_id": criterion},
            {"id": "s3", "phase": "verify", "prompt": "Did it hold?", "response_type": "fact", "criterion_id": criterion},
        ],
        "rubric": {"criteria": criteria},
        "answer_key": {
            "s1": {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []},
            "s2": {"expected_answer": "x", "accept_terms": [], "leak_terms": [], "state_check": check},
            "s3": {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []},
        },
    }


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    write_world(root, capture=CAP_SPEC, vulns=VULN_SPEC, network=NET_SPEC)
    return root


def write_world(root, **sections):
    spec = {"id": "w", "events_file": "events.csv", **copy.deepcopy(sections)}
    (root / "data" / "worlds" / "w" / "world.json").write_text(json.dumps(spec), encoding="utf-8")


def load(project, data):
    path = project / "data" / "exercises" / "ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path), World.load(project / "data" / "worlds" / "w")


def start(project, data):
    ex, world = load(project, data)
    return LabSession.start(ex, world, TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(project / "logs", "s-1"),
                            "s-1", "college", "m", clock=lambda: 0.0)


def test_a_world_loads_its_capture_and_vulns_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert len(world.capture.packets) == 10 and world.vulns.finding("VS-101") and world.snapshot()["vuln_triage"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.capture is None and plain.vulns is None and "vuln_triage" not in plain.snapshot()


@pytest.mark.parametrize("section", ["capture", "vulns"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"packets": [], "assets": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(["pcap", "firewall"], FLOW_CHECK))) is None
    assert exercise_fits_world(*load(project, _exercise(["vuln"], VULN_CHECK))) is None
    assert "vuln" in exercise_fits_world(*load(project, _exercise(["pcap"], VULN_CHECK)))            # the check needs its tool
    assert "findings_first" in exercise_fits_world(*load(project, _exercise(["vuln"], {"findings_first": ["VS-999"]})))
    write_world(project, network=NET_SPEC)
    assert "has no capture section" in exercise_fits_world(*load(project, _exercise(["pcap", "firewall"], FLOW_CHECK)))
    assert "has no vulns section" in exercise_fits_world(*load(project, _exercise(["vuln"], VULN_CHECK)))


def test_the_packet_viewer_runs_in_every_phase_and_is_logged(project):
    s = start(project, _exercise(["pcap", "firewall"], FLOW_CHECK))
    result = s.run_tool("pcap", "packets dns")
    assert result.ok and result.count == 2
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command"][-1]
    assert (logged["tool"], logged["ok"], logged["total"]) == ("pcap", True, 2) and "dropzone" in logged["message"]
    assert not s.run_tool("pcap", "packets ip.adr == 1").ok
    assert s.run_tool("vuln", "show assets").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.run_tool("pcap", "summary").ok and s.run_tool("firewall", "disable rule 20").ok
    assert s.submit("done").evidence == {"exposure_closed": True, "needed_connections_kept": True}


def test_triage_is_locked_then_recorded_and_never_shown_in_a_graded_lab(project):
    s = start(project, _exercise(["vuln"], VULN_CHECK))
    assert "Defend phase" in s.run_tool("vuln", "triage VS-102 p1").text
    s.submit("yes")
    for command in ("triage VS-102 p1", "triage VS-103 fp", "triage VS-101 p1"):
        assert s.run_tool("vuln", command).ok
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"findings_first": True, "findings_not_first": False, "findings_dismissed": True, "findings_not_dismissed": True}
    assert "oscilloscope" in s.run_tool("vuln", "show events").text                     # Verify shows what followed
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert [row["finding"] for row in step.state_tables["Triage"]] == ["VS-101", "VS-102", "VS-103"]
    assert step.commands[0]["output"] and step.commands[0]["total"] is None


def test_practice_says_which_kind_of_triage_mistake_is_left(project):
    s = start(project, _exercise(["vuln"], VULN_CHECK, mode="practice"))
    s.submit("yes")
    s.run_tool("vuln", "triage VS-101 p1"), s.run_tool("vuln", "triage VS-102 fp")
    message = s.submit("done").message
    assert message.startswith("Not finished:")
    for words in ("is not set to p1", "should not be p1", "false positive has not been marked", "real finding is marked"):
        assert words in message, words
    for command in ("triage VS-101 p3", "triage VS-102 p1", "triage VS-103 fp"):
        s.run_tool("vuln", command)
    assert s.submit("done").accepted


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(["vuln"], VULN_CHECK))
    script = {"exercise_id": "ex", "actions": [{"do": "vuln", "text": "show findings"}, {"do": "submit", "text": "yes"},
                                               {"do": "vuln", "text": "triage VS-102 p1"}, {"do": "submit", "text": "done"},
                                               {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "v"))
    assert log[-1]["type"] == "session_end" and [e["ok"] for e in log if e["type"] == "tool_command"] == [True, True]
    load(project, _exercise(["pcap", "firewall"], FLOW_CHECK))
    script = {"exercise_id": "ex", "actions": [{"do": "pcap", "text": "conversations"}, {"do": "submit", "text": "yes"},
                                               {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "p"))
    assert log[-1]["type"] == "session_end" and [e["tool"] for e in log if e["type"] == "tool_command"] == ["pcap"]
