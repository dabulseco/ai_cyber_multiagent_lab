"""The mapping board and the timeline builder inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_attack import SPEC as ATTACK_SPEC
from test_timeline import SPEC as TIMELINE_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

MAP_CHECK = {"observations_mapped": [["O-2", ["T1078.004", "T1078"]], ["O-4", ["T1496"]]], "tactics_mapped": [["O-2", ["initial-access"]]],
             "observations_not_attack": ["O-1"], "observations_not_dismissed": ["O-2", "O-3", "O-4"]}
TIME_CHECK = {"clocks_corrected": [["dc", 600], ["backup", -7]], "timeline_includes": ["V-1", "D-1", "B-1"],
              "timeline_excludes": ["V-3"], "timeline_order": ["V-1", "D-1", "B-1", "D-2"]}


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
    write_world(root, attack=ATTACK_SPEC, timeline=TIMELINE_SPEC)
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


def test_a_world_loads_both_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    snap = world.snapshot()
    assert world.attack.observation("O-1") and world.timeline.record("V-1")
    assert snap["attack_map"] == [] and snap["timeline_entries"] == [] and len(snap["timeline_clocks"]) == 3
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.attack is None and plain.timeline is None and not {"attack_map", "timeline_entries", "timeline_clocks"} & set(plain.snapshot())


@pytest.mark.parametrize("section", ["attack", "timeline"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"observations": [], "sources": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(["attack"], MAP_CHECK))) is None
    assert exercise_fits_world(*load(project, _exercise(["timeline"], TIME_CHECK))) is None
    assert "timeline" in exercise_fits_world(*load(project, _exercise(["attack"], TIME_CHECK)))            # the check needs its tool
    assert "observations_mapped" in exercise_fits_world(*load(project, _exercise(["attack"], {"observations_mapped": [["O-9", ["T1496"]]]})))
    assert "timeline_order" in exercise_fits_world(*load(project, _exercise(["timeline"], {"timeline_order": ["V-1"]})))
    write_world(project)
    assert "has no attack section" in exercise_fits_world(*load(project, _exercise(["attack"], MAP_CHECK)))
    assert "has no timeline section" in exercise_fits_world(*load(project, _exercise(["timeline"], TIME_CHECK)))


def test_the_board_can_be_filled_in_from_the_first_step_and_is_fixed_at_verify(project):
    s = start(project, _exercise(["attack"], MAP_CHECK))
    assert s.step.phase == "detect" and s.run_tool("attack", "map O-1 none").ok        # notes, not containment: open in every phase
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command"][-1]
    assert (logged["tool"], logged["ok"], logged["delta"]) == ("attack", True, {"mapped": "O-1=none"})
    assert s.run_tool("timeline", "show sources").text == MSG_NO_TOOL
    s.submit("yes")
    for command in ("map O-2 T1078.004 persistence", "map O-4 T1496"):
        assert s.run_tool("attack", command).ok
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"observations_mapped": True, "tactics_mapped": False, "observations_not_attack": True,
                               "observations_not_dismissed": True}
    assert "spending alarm" in s.run_tool("attack", "show events").text                     # Verify shows what followed
    assert "can no longer be changed" in s.run_tool("attack", "map O-2 T1078.004 initial-access").text
    assert s.submit("yes").evidence["tactics_mapped"] is False
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert [row["observation"] for row in step.state_tables["ATT&CK map"]] == ["O-1", "O-2", "O-4"]
    assert step.state_tables["ATT&CK map"][1]["tactic"] == "Persistence" and "Timeline" not in step.state_tables


def test_the_timeline_is_recorded_with_its_clock_settings(project):
    s = start(project, _exercise(["timeline"], TIME_CHECK))
    for command in ("set zone dc UTC-10", "add V-1 D-1 B-1 D-2"):
        assert s.run_tool("timeline", command).ok
    s.submit("yes")
    result = s.submit("done")
    assert result.evidence == {"clocks_corrected": False, "timeline_includes": True, "timeline_excludes": True, "timeline_order": False}
    assert "lost its rights" in s.run_tool("timeline", "show events").text
    assert "can no longer be changed" in s.run_tool("timeline", "set clock backup fast 7").text
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert [row["record"] for row in step.state_tables["Timeline"]] == ["V-1", "D-1", "D-2", "B-1"]
    clocks = {row["source"]: (row["zone"], row["clock"]) for row in step.state_tables["Clock settings"]}
    assert clocks == {"vpn": ("not set", "not set"), "dc": ("UTC-10:00", "not set"), "backup": ("not set", "not set")}
    assert "ATT&CK map" not in step.state_tables


def test_practice_says_what_is_still_open(project):
    s = start(project, _exercise(["attack"], MAP_CHECK, mode="practice"))
    s.submit("yes")
    s.run_tool("attack", "map O-2 none")
    message = s.submit("done").message
    assert message.startswith("Not finished:")
    for words in ("not mapped to a technique that fits", "under the wrong tactic", "is not marked none", "attacker behaviour is marked none"):
        assert words in message, words
    for command in ("map O-1 none", "map O-2 T1078 initial-access", "map O-4 T1496"):
        s.run_tool("attack", command)
    assert s.submit("done").accepted
    t = start(project, _exercise(["timeline"], TIME_CHECK, mode="practice"))
    t.submit("yes")
    t.run_tool("timeline", "add V-3")
    message = t.submit("done").message
    for words in ("clock is not set", "is missing from the timeline", "not part of this incident", "not in the order"):
        assert words in message, words
    for command in ("remove V-3", "set zone dc UTC-10", "set clock backup fast 7", "add V-1 D-1 B-1 D-2"):
        t.run_tool("timeline", command)
    assert t.submit("done").accepted


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(["attack"], MAP_CHECK))
    script = {"exercise_id": "ex", "actions": [{"do": "attack", "text": "show observations"}, {"do": "attack", "text": "map O-1 none"},
                                               {"do": "submit", "text": "yes"}, {"do": "submit", "text": "done"},
                                               {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert log[-1]["type"] == "session_end" and [e["ok"] for e in log if e["type"] == "tool_command"] == [True, True]
    load(project, _exercise(["timeline"], TIME_CHECK))
    script = {"exercise_id": "ex", "actions": [{"do": "timeline", "text": "add V-1"}, {"do": "submit", "text": "yes"},
                                               {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "t"))
    assert log[-1]["type"] == "session_end" and [e["tool"] for e in log if e["type"] == "tool_command"] == ["timeline"]
