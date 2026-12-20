"""The alert queue and the AI agent console inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_agent_console import spec as agent_spec
from test_alerts import SPEC as ALERTS_SPEC

from core.evaluation.evidence import STATE_TABLES, step_evidence
from core.evaluation.replay import run_replay
from core.lab.agent import CHECKS as AGENT_CHECKS
from core.lab.alerts import CHECKS as ALERT_CHECKS
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

AGENT_SPEC = agent_spec()
ALERTS = copy.deepcopy(ALERTS_SPEC)
ALERTS["followups"] = [
    {"when": {"met": {"blocked_ips_include": ["203.0.113.9"]}},
     "event": {"time": "2026-12-01T16:00:00Z", "text": "The upload to 203.0.113.9 stopped."}},
]
ALERT_CHECK = {"alerts_decided": [["AL-101", ["escalated"]]]}
AGENT_CHECK = {"agent_tools_revoked": [["assistant", ["http_post"]]]}
BOTH = ["alerts", "agent"]


def _exercise(tools, fix=None, doc=None, mode="graded", phases=("setup", "defend", "verify")):
    steps = [(f"s{i}", phase, "action" if phase == "defend" else "fact") for i, phase in enumerate(phases, 1)]
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    answer_key = {sid: dict(key) for sid, _, _ in steps}
    for sid, phase, _ in steps:
        if phase == "defend":
            answer_key[sid]["state_check"] = fix
    return {
        "id": "ex", "title": "Ex", "track": "cyber", "tool": tools[0], "scenario_id": "x", "world": "w", "mode": mode, "tools": list(tools),
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []}, "answer_key": answer_key,
    }


def write_world(root, **sections):
    spec = {"id": "w", "events_file": "events.csv", **copy.deepcopy(sections)}
    (root / "data" / "worlds" / "w" / "world.json").write_text(json.dumps(spec), encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    write_world(root, alerts=ALERTS, agents=AGENT_SPEC)
    return root


def load(project, data):
    path = project / "data" / "exercises" / "ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path), World.load(project / "data" / "worlds" / "w")


def start(project, data):
    ex, world = load(project, data)
    return LabSession.start(ex, world, TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(project / "logs", "s-1"),
                            "s-1", "college", "m", clock=lambda: 0.0)


def test_both_tools_are_registered_with_every_check_labelled():
    assert {"alerts", "agent"} <= set(TOOLS) and TOOL_SECTIONS["alerts"] == "alerts" and TOOL_SECTIONS["agent"] == "agents"
    assert "alerts" in NOTEBOOK_TOOLS and "agent" not in NOTEBOOK_TOOLS
    for name in ALERT_CHECKS:
        assert CHECK_TOOLS[name] == "alerts" and STATE_CHECK_LABELS[name]
    for name in AGENT_CHECKS:
        assert CHECK_TOOLS[name] == "agent" and STATE_CHECK_LABELS[name]
    assert len(ALERT_CHECKS) + len(AGENT_CHECKS) == 15
    assert {STATE_TABLES[k] for k in ("alert_decisions", "agent_marks", "agent_settings", "agent_keys", "agent_preserved")} == {
        ("alerts", "Alert decisions"), ("agent", "Marked calls"), ("agent", "Agent settings"), ("agent", "Keys"),
        ("agent", "Preserved runs")}


def test_a_world_loads_both_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.alerts.alert("AL-101") and world.agents.agent("assistant")
    snap = world.snapshot()
    assert snap["alert_decisions"] == []
    assert {"agent_marks", "agent_settings", "agent_keys", "agent_preserved"} <= set(snap)
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.alerts is None and plain.agents is None
    assert not {"alert_decisions", "agent_marks", "agent_settings", "agent_keys", "agent_preserved"} & set(plain.snapshot())


@pytest.mark.parametrize("section", ["alerts", "agents"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"nonsense": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_an_alert_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    bad = copy.deepcopy(ALERTS)
    bad["followups"][0]["when"] = {"met": {"net_reaches": [["a", "b"]]}}
    write_world(project, alerts=bad)
    with pytest.raises(ValueError, match="alerts: .*net_reaches"):
        World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("alerts_not_closed", ["AL-102"]) and world.can_check("keys_rotated", ["payments-key"])
    assert not world.can_check("alerts_not_closed", ["AL-999"]) and not world.can_check("keys_rotated", ["nope"])


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(BOTH, ALERT_CHECK | AGENT_CHECK))) is None
    write_world(project, agents=AGENT_SPEC)
    assert "has no alerts section" in exercise_fits_world(*load(project, _exercise(BOTH)))
    write_world(project, alerts=ALERTS)
    assert "has no agents section" in exercise_fits_world(*load(project, _exercise(BOTH)))
    write_world(project, alerts=ALERTS, agents=AGENT_SPEC)
    assert "alerts_decided" in exercise_fits_world(*load(project, _exercise(["agent"], ALERT_CHECK)))
    assert "keys_rotated" in exercise_fits_world(*load(project, _exercise(BOTH, {"keys_rotated": ["nope"]})))


def test_alert_decisions_are_open_from_the_start_and_agent_settings_are_not(project):
    s = start(project, _exercise(BOTH, ALERT_CHECK | AGENT_CHECK))
    assert s.step.phase == "setup"
    assert s.run_tool("alerts", "show queue").ok and s.run_tool("agent", "show agents").ok
    assert s.run_tool("alerts", "escalate AL-101").ok
    assert not s.run_tool("agent", "revoke tool assistant http_post").ok
    assert s.run_tool("agent", "mark k9 outside it posted the data out").ok
    assert s.run_tool("backup", "show jobs").text == MSG_NO_TOOL


def test_both_lock_when_verify_begins_and_an_alert_follow_up_reads_the_response_console(project):
    s = start(project, _exercise(BOTH + ["response"], ALERT_CHECK | AGENT_CHECK))
    s.submit("yes")
    assert s.step.phase == "defend"
    assert s.run_action("block ip 203.0.113.9").ok
    assert s.run_tool("agent", "revoke tool assistant http_post").ok
    assert s.run_tool("alerts", "escalate AL-101").ok
    assert "stopped" not in s.run_tool("alerts", "show events").text
    done = s.submit("done")
    assert done.evidence["alerts_decided"] is True and done.evidence["agent_tools_revoked"] is True
    assert s.step.phase == "verify"
    assert "The upload to 203.0.113.9 stopped." in s.run_tool("alerts", "show events").text
    assert not s.run_tool("alerts", "close AL-102 it looked routine to me today").ok
    assert not s.run_tool("agent", "grant tool assistant http_post").ok
    assert not s.run_tool("agent", "mark k9 outside too late now").ok
    snap = s.world.snapshot()
    assert snap["alert_decisions"][0]["alert"] == "AL-101" and snap["agent_settings"]


def test_the_agent_console_in_an_exercise_with_no_defend_phase_is_read_only_apart_from_marks(project):
    s = start(project, _exercise(BOTH, phases=("setup", "verify")))
    assert s.run_tool("agent", "mark k9 outside it posted data out").ok
    assert not s.run_tool("agent", "pause agent assistant").ok
    assert s.world.snapshot()["agent_marks"]


def test_instructor_review_gets_the_new_tables(project):
    s = start(project, _exercise(BOTH, ALERT_CHECK | AGENT_CHECK))
    s.run_tool("agent", "mark k9 outside it posted data out")
    s.run_tool("alerts", "escalate AL-101")
    s.submit("yes")
    s.run_tool("agent", "revoke tool assistant http_post")
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    for title in ("Alert decisions", "Marked calls", "Agent settings"):
        assert step.state_tables[title], title


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(BOTH, ALERT_CHECK | AGENT_CHECK))
    script = {"exercise_id": "ex", "actions": [
        {"do": "alerts", "text": "show queue"}, {"do": "agent", "text": "show runs"}, {"do": "submit", "text": "yes"},
        {"do": "agent", "text": "pause agent assistant"}, {"do": "submit", "text": "done"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("alerts", True), ("agent", True), ("agent", True)]
