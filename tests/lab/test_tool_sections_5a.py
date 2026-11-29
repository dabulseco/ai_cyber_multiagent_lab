"""The directory console and the ticket queue inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_directory import SPEC as DIRECTORY_SPEC
from test_tickets import SPEC as TICKETS_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.directory import CHECKS as DIRECTORY_CHECKS
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_TOOL, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.tickets import CHECKS as TICKET_CHECKS
from core.lab.world import World
from core.tutor.agent import TutorAgent

FIX_CHECK = {"dir_unlocked": ["ann.lee"], "dir_disabled": ["LT-0147"], "dir_password_not_reset": ["ann.lee"]}
DOC_CHECK = {"tickets_resolved": ["T-1"], "tickets_noted": ["T-1"], "tickets_assigned": [["T-2", ["Network"]]]}


def _exercise(tools, fix=None, doc=None, mode="graded"):
    steps = [("s1", "diagnose", "fact"), ("s2", "fix", "action"), ("s3", "verify", "fact"), ("s4", "document", "action"),
             ("s5", "document", "fact")]
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    return {
        "id": "ex", "title": "Ex", "track": "it", "tool": tools[0], "scenario_id": "x", "world": "w", "mode": mode, "tools": list(tools),
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []},
        "answer_key": {"s1": key, "s2": {**key, "state_check": fix}, "s3": key, "s4": {**key, "state_check": doc}, "s5": key},
    }


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    write_world(root, directory=DIRECTORY_SPEC, tickets=TICKETS_SPEC)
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


def test_both_tools_are_registered_with_every_check_labelled():
    assert {"directory", "tickets"} <= set(TOOLS) and TOOL_SECTIONS["directory"] == "directory" and TOOL_SECTIONS["tickets"] == "tickets"
    assert "tickets" in NOTEBOOK_TOOLS and "directory" not in NOTEBOOK_TOOLS
    for name in DIRECTORY_CHECKS:
        assert CHECK_TOOLS[name] == "directory" and STATE_CHECK_LABELS[name]
    for name in TICKET_CHECKS:
        assert CHECK_TOOLS[name] == "tickets" and STATE_CHECK_LABELS[name]


def test_a_world_loads_both_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.directory.user("ann.lee") and world.tickets.ticket("T-1")
    assert world.snapshot()["directory_changes"] == [] and world.snapshot()["ticket_state"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.directory is None and plain.tickets is None and not {"directory_changes", "ticket_state"} & set(plain.snapshot())


@pytest.mark.parametrize("section", ["directory", "tickets"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"users": [], "tickets": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_a_ticket_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    write_world(project, tickets=TICKETS_SPEC)  # the follow-up needs the directory, and this world has none
    with pytest.raises(ValueError, match="dir_unlocked"):
        World.load(project / "data" / "worlds" / "w")
    for name, value in (("no_such_check", ["x"]), ("dir_unlocked", ["nobody"]), ("tickets_resolved", ["T-99"])):
        tickets = copy.deepcopy(TICKETS_SPEC)
        tickets["followups"][0]["when"] = {"met": {name: value}}
        write_world(project, directory=DIRECTORY_SPEC, tickets=tickets)
        with pytest.raises(ValueError, match=name):
            World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("dir_unlocked", ["ann.lee"]) and world.can_check("tickets_resolved", ["T-1"])
    assert world.can_check("blocked_ips_include", ["203.0.113.9"]) and world.can_check("accounts_disabled", ["x"])
    assert not world.can_check("hosts_isolated", ["pc1"]) and not world.can_check("exposure_closed", [["tcp", "any", "any", 80]])
    assert not world.can_check("blocked_ips_include", "203.0.113.9") and not world.can_check("nonsense", ["x"])


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK))) is None
    assert "directory" in exercise_fits_world(*load(project, _exercise(["tickets"], FIX_CHECK, DOC_CHECK)))
    assert "dir_unlocked" in exercise_fits_world(*load(project, _exercise(["tickets", "directory"], {"dir_unlocked": ["nobody"]})))
    assert "tickets_resolved" in exercise_fits_world(*load(project, _exercise(["tickets", "directory"], None, {"tickets_resolved": ["T-9"]})))
    tickets = copy.deepcopy(TICKETS_SPEC)
    tickets["followups"] = []
    write_world(project, tickets=tickets)
    assert "has no directory section" in exercise_fits_world(*load(project, _exercise(["tickets", "directory"])))


def test_the_directory_is_read_only_until_fix_and_fixed_at_verify_while_the_queue_stays_open(project):
    s = start(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK))
    assert s.step.phase == "diagnose" and s.run_tool("directory", "Get-ADUser ann.lee -Properties *").ok
    assert "Fix phase" in s.run_tool("directory", "Unlock-ADAccount ann.lee").text
    assert s.run_tool("tickets", "note T-1 Account is locked; the lockouts come from LT-0147.").ok  # the queue is open from the start
    assert s.run_tool("edr", "show hosts").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.run_tool("directory", "Unlock-ADAccount ann.lee").ok and s.run_tool("tickets", "assign T-2 Network").ok
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command" and e["tool"] == "directory"][-1]
    assert (logged["ok"], logged["delta"]) == (True, {"unlocked": "ann.lee"})
    assert s.submit("done").evidence == {"dir_unlocked": True, "dir_disabled": False, "dir_password_not_reset": True}
    # Verify: the old laptop was left enabled, so the account locks again, and the Network team answers the routed ticket.
    assert s.step.phase == "verify" and "can no longer be changed" in s.run_tool("directory", "Disable-ADAccount LT-0147$").text
    assert s.run_tool("directory", "Search-ADAccount -LockedOut").count == 1
    assert "Annex switch has failed" in s.run_tool("tickets", "show ticket T-2").text
    assert "already acted" in s.run_tool("tickets", "set priority T-2 p1").text
    assert s.submit("yes").evidence["dir_unlocked"] is False
    assert s.step.phase == "document" and s.run_tool("tickets", "resolve T-1 Unlocked the account; it locked again from LT-0147.").ok
    assert s.submit("done").evidence == {"tickets_resolved": True, "tickets_noted": True, "tickets_assigned": True}
    assert s.submit("yes").evidence == {"dir_unlocked": False, "dir_disabled": False, "dir_password_not_reset": True,
                                        "tickets_resolved": True, "tickets_noted": True, "tickets_assigned": True}
    assert s.finished and s.run_tool("tickets", "note T-1 too late for this one").text == "Error: this session has ended."


def test_ticket_replies_are_decided_on_the_state_the_student_left_before_the_directory_moves_on(project):
    s = start(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK))
    s.submit("yes")
    s.run_tool("directory", "Unlock-ADAccount ann.lee")
    s.run_tool("tickets", "resolve T-1 Unlocked the account for the user.")
    s.submit("done")
    # The reply 'it still does not work' is for an account left locked. It was unlocked when the student finished,
    # so the reply is not sent, even though the old laptop locks the account again a moment later.
    assert "still does not work" not in s.run_tool("tickets", "show ticket T-1").text
    assert s.world.directory.user("ann.lee").locked is True


def test_instructor_review_gets_the_directory_changes_and_the_tickets(project):
    s = start(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK))
    s.submit("yes")
    s.run_tool("directory", "Disable-ADAccount LT-0147$")
    s.run_tool("tickets", "note T-1 Retired the old laptop that kept locking the account.")
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert step.state_tables["Directory changes"] == [{"object": "LT-0147$", "change": "disabled"}]
    assert step.state_tables["Tickets"][0]["ticket"] == "T-1" and "Retired the old laptop" in step.state_tables["Tickets"][0]["notes"]


def test_practice_says_what_is_still_open(project):
    s = start(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK, mode="practice"))
    s.submit("yes")
    s.run_tool("directory", "Set-ADAccountPassword ann.lee -Reset")
    message = s.submit("done").message
    assert message.startswith("Not finished:")
    for words in ("still locked out", "should be disabled", "did not need a new password"):
        assert words in message, words
    assert "ticket" not in message  # the Document step's checks are not this step's business


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(["tickets", "directory"], FIX_CHECK, DOC_CHECK))
    script = {"exercise_id": "ex", "actions": [
        {"do": "tickets", "text": "show queue"}, {"do": "directory", "text": "Search-ADAccount -LockedOut"}, {"do": "submit", "text": "yes"},
        {"do": "directory", "text": "Unlock-ADAccount ann.lee"}, {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"},
        {"do": "tickets", "text": "resolve T-1 Unlocked the account for the user."}, {"do": "submit", "text": "done"},
        {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert log[-1]["type"] == "session_end"
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("tickets", True), ("directory", True), ("directory", True), ("tickets", True)]
