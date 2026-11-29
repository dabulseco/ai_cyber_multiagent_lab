"""The EDR console and the mail console inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_edr import BAD, HELPER
from test_edr import SPEC as EDR_SPEC
from test_mail import FAKE, REAL
from test_mail import SPEC as MAIL_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.evaluation.transcript import build
from core.lab.exercise import exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

CHECKS = {
    "edr": {"hosts_isolated": ["pc-1"], "hosts_kept_online": ["srv-1"], "processes_stopped": [["pc-1", BAD], ["pc-1", HELPER]]},
    "mail": {"senders_blocked": [FAKE], "senders_not_blocked": [REAL], "messages_quarantined": ["M-103"],
             "messages_not_quarantined": ["M-101"]},
}
GOOD = {
    "edr": ["isolate host pc-1", "kill process pc-1 2208", "kill process pc-1 3344"],
    "mail": [f"block sender {FAKE}", "quarantine M-103"],
}


def _exercise(tool, mode="graded", tools=None, check=None):
    graded = mode == "graded"
    criterion = "c1" if graded else None
    criteria = [{"id": "c1", "description": "d", "weight": 1,
                 "levels": [{"score": 0, "descriptor": "a"}, {"score": 1, "descriptor": "b"}]}] if graded else []
    return {
        "id": "ex", "title": "Ex", "track": "cyber", "tool": tool, "scenario_id": "x", "world": "w", "mode": mode,
        "tools": list(tools if tools is not None else [tool]),
        "steps": [
            {"id": "s1", "phase": "detect", "prompt": "What?", "response_type": "fact", "criterion_id": criterion},
            {"id": "s2", "phase": "defend", "prompt": "Contain it.", "response_type": "action", "criterion_id": criterion},
            {"id": "s3", "phase": "verify", "prompt": "Did it hold?", "response_type": "fact", "criterion_id": criterion},
        ],
        "rubric": {"criteria": criteria},
        "answer_key": {
            "s1": {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []},
            "s2": {"expected_answer": "x", "accept_terms": [], "leak_terms": [],
                   "state_check": CHECKS[tool] if check is None else check},
            "s3": {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []},
        },
    }


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    world_dir = root / "data" / "worlds" / "w"
    world_dir.mkdir(parents=True)
    (world_dir / "events.csv").write_text("timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    write_world(root, edr=EDR_SPEC, mail=MAIL_SPEC)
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


def events(session, kind):
    return [e for e in read_session(session.log.path) if e["type"] == kind]


# ---- world and exercise ---------------------------------------------------------------------

def test_a_world_loads_its_edr_and_mail_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.edr.host("pc-1") and world.mail.message("M-101") and world.network is None
    snap = world.snapshot()
    assert snap["edr_hosts"][0]["host"] == "pc-1" and snap["mail_state"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.edr is None and plain.mail is None and "edr_hosts" not in plain.snapshot() and "mail_state" not in plain.snapshot()


@pytest.mark.parametrize("section", ["edr", "mail"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"hosts": [], "messages": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


@pytest.mark.parametrize("tool", ["edr", "mail"])
def test_an_exercise_fits_a_world_that_has_its_section(project, tool):
    ex, world = load(project, _exercise(tool))
    assert ex.tools == [tool] and exercise_fits_world(ex, world) is None


@pytest.mark.parametrize("tool, other", [("edr", "mail"), ("mail", "edr")])
def test_an_exercise_does_not_fit_a_world_without_its_section(project, tool, other):
    write_world(project, **{other: {"edr": EDR_SPEC, "mail": MAIL_SPEC}[other]})
    ex, world = load(project, _exercise(tool))
    assert "has no" in exercise_fits_world(ex, world) and tool in exercise_fits_world(ex, world)


@pytest.mark.parametrize("tool, check", [
    ("edr", {"hosts_isolated": ["nosuch"]}),
    ("edr", {"hosts_isolated": "pc-1"}),
    ("edr", {"processes_stopped": [["pc-1", "C:\\nothing.exe"]]}),
    ("mail", {"senders_blocked": ["not a domain"]}),
    ("mail", {"messages_quarantined": ["M-999"]}),
    ("mail", {"messages_quarantined": []}),
])
def test_a_check_the_section_cannot_read_is_refused(project, tool, check):
    ex, world = load(project, _exercise(tool, check=check))
    assert next(iter(check)) in exercise_fits_world(ex, world)


def test_a_check_needs_the_tool_that_can_change_it(project):
    ex, world = load(project, _exercise("mail", check=CHECKS["edr"]))
    assert "hosts_isolated" in exercise_fits_world(ex, world) and "edr" in exercise_fits_world(ex, world)
    ex, world = load(project, _exercise("mail", tools=["mail", "edr"], check={**CHECKS["edr"], **CHECKS["mail"]}))
    assert exercise_fits_world(ex, world) is None


# ---- session --------------------------------------------------------------------------------

@pytest.mark.parametrize("tool, command, needle", [("edr", "show hosts", "pc-1"), ("mail", "list", "M-101")])
def test_commands_run_and_are_logged_with_their_output(project, tool, command, needle):
    s = start(project, _exercise(tool))
    result = s.run_tool(tool, command)
    assert result.ok and needle in result.text
    logged = events(s, "tool_command")[-1]
    assert (logged["tool"], logged["command"], logged["ok"], logged["error"]) == (tool, command, True, None)
    assert needle in logged["message"] and logged["total"] == result.count
    assert s.command_history[-1] == {"tool": tool, "step_id": "s1", "command": command, "error": None, "rows": result.count}


@pytest.mark.parametrize("tool", ["edr", "mail"])
def test_state_cannot_be_changed_before_the_defend_phase(project, tool):
    s = start(project, _exercise(tool))
    refused = s.run_tool(tool, GOOD[tool][0])
    assert not refused.ok and "Defend phase" in refused.text
    s.submit("yes")
    assert s.run_tool(tool, GOOD[tool][0]).ok


def test_a_tool_the_exercise_does_not_use_is_refused(project):
    s = start(project, _exercise("edr"))
    assert s.run_tool("mail", "list").text == MSG_NO_TOOL and s.run_tool("scan", "nmap 10.2.0.5").text == MSG_NO_TOOL
    assert s.run_tool("shell", "ls").text == MSG_NO_TOOL


@pytest.mark.parametrize("tool", ["edr", "mail"])
def test_graded_containment_is_recorded_and_never_shown(project, tool):
    s = start(project, _exercise(tool))
    s.submit("yes")
    partial = s.submit("done")
    assert partial.accepted and partial.message == "Recorded." and not all(partial.evidence.values())

    s = start(project, _exercise(tool))
    s.submit("yes")
    for command in GOOD[tool]:
        assert s.run_tool(tool, command).ok
    result = s.submit("done")
    assert result.evidence == {name: True for name in CHECKS[tool]}
    snapshot = events(s, "submission")[-1]["world_snapshot"]
    assert snapshot["edr_hosts" if tool == "edr" else "mail_state"]


@pytest.mark.parametrize("tool, harm, word", [
    ("edr", "isolate host srv-1", "cut off"),
    ("mail", f"block sender {REAL}", "depends on"),
])
def test_practice_says_what_is_still_open_in_plain_words(project, tool, harm, word):
    s = start(project, _exercise(tool, mode="practice"))
    s.submit("yes")
    s.run_tool(tool, harm)
    first = s.submit("done")
    assert not first.accepted and first.message.startswith("Not finished:") and word in first.message
    undo = harm.replace("isolate", "release").replace("block", "unblock")
    for command in [undo] + GOOD[tool]:
        assert s.run_tool(tool, command).ok, command
    assert s.submit("done").accepted


def test_the_verify_phase_shows_what_followed_from_the_containment(project):
    s = start(project, _exercise("edr"))
    s.submit("yes")
    s.submit("done")                                                     # nothing was contained
    assert "A-200" in s.run_tool("edr", "show alerts").text

    m = start(project, _exercise("mail"))
    m.submit("yes")
    m.run_tool("mail", f"block sender {FAKE}")
    m.submit("done")
    listing = m.run_tool("mail", "list").text
    assert "M-201" in listing and "rejected" in listing


def test_the_state_is_checked_again_after_containment(project):
    s = start(project, _exercise("edr"))
    s.submit("yes")
    for command in GOOD["edr"]:
        s.run_tool("edr", command)
    s.submit("done")
    s.run_tool("edr", "release host pc-1")
    later = s.submit("yes")
    assert later.evidence["hosts_isolated"] is False and later.evidence["processes_stopped"] is True


# ---- evidence and replay --------------------------------------------------------------------

@pytest.mark.parametrize("tool, table", [("edr", "Machines"), ("mail", "Mail")])
def test_the_instructor_sees_the_output_and_the_state_the_student_left(project, tool, table):
    s = start(project, _exercise(tool))
    s.submit("yes")
    for command in GOOD[tool]:
        s.run_tool(tool, command)
    s.submit("done")
    log = read_session(s.log.path)
    step = step_evidence(log, s.exercise)["s2"]
    assert step.commands[0]["output"] and step.commands[0]["total"] is None
    assert list(step.state_tables) == [table] and step.state_tables[table]
    assert step.firewall_rules == []
    assert next(t for t in build(log, s.exercise) if t["step_id"] == "s2")["state_tables"] == step.state_tables


def test_state_tables_from_a_tampered_file_are_cut_down_to_plain_values(project):
    s = start(project, _exercise("edr"))
    log = read_session(s.log.path)
    log.append({"type": "submission", "step_id": "s1", "accepted": False, "answer": "x", "world_snapshot": {
        "edr_hosts": [{"host": "h" * 500, "isolated": True, "killed": {"a": 1}}, "junk"] + [{"host": "x"}] * 500, "mail_state": "junk"}})
    tables = step_evidence(log, s.exercise)["s1"].state_tables
    assert list(tables) == ["Machines"] and len(tables["Machines"]) <= 100
    assert len(tables["Machines"][0]["host"]) <= 1000 and isinstance(tables["Machines"][0]["killed"], str)


def test_a_replay_can_drive_both_tools(project, tmp_path):
    for tool in ("edr", "mail"):
        load(project, _exercise(tool))
        script = {"exercise_id": "ex", "actions": [{"do": "submit", "text": "yes"}]
                  + [{"do": tool, "text": command} for command in GOOD[tool]]
                  + [{"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"}]}
        log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / tool))
        assert log[-1]["type"] == "session_end"
        assert [e["ok"] for e in log if e["type"] == "tool_command"] == [True] * len(GOOD[tool])


def test_a_step_where_nothing_had_been_changed_shows_no_table(project):
    s = start(project, _exercise("edr"))
    s.submit("yes")                                                     # answered before touching any machine
    s.run_tool("edr", "isolate host pc-1")
    s.submit("done")
    steps = step_evidence(read_session(s.log.path), s.exercise)
    assert steps["s1"].state_tables == {}
    assert [row["host"] for row in steps["s2"].state_tables["Machines"]] == ["pc-1", "srv-1"]    # every machine, once one changed
