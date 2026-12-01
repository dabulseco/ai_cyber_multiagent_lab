"""The network configuration console and the backup console inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_backup import BIDS, FEE, HARBOUR, PLAN
from test_backup import SPEC as BACKUP_SPEC
from test_netconfig import SPEC as NET_SPEC
from test_tickets import SPEC as OLD_TICKETS_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.backup import CHECKS as BACKUP_CHECKS
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.netconfig import CHECKS as NET_CHECKS
from core.lab.session import MSG_NO_TOOL, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

TICKETS_SPEC = {**copy.deepcopy(OLD_TICKETS_SPEC), "followups": [
    {"when": {"met": {"net_reaches": [["CAD-1", "10.1.20.15"]]}}, "ticket": "T-2", "from": "Bo Diaz", "time": "2026-12-09 09:05:00",
     "text": "The drawings server opens again. Thank you."},
    {"when": {"not_met": {"backup_not_overwritten": [PLAN]}}, "ticket": "T-3", "from": "Cy Okoro", "time": "2026-12-09 09:10:00",
     "text": "The drawing I saved this morning is gone."},
    {"when": {"not_met": {"net_addressed": ["PC-3"]}}, "ticket": "T-1", "from": "Ann Lee", "time": "2026-12-09 09:15:00",
     "text": "Still no network on my PC."},
]}
FIX_CHECK = {"net_reaches": [["CAD-1", "10.1.20.15"]], "net_addressed": ["PC-3"], "backup_restored": [[FEE, ["P-2"]]],
             "backup_not_overwritten": [PLAN]}
DOC_CHECK = {"tickets_noted": ["T-1"]}
ALL_TOOLS = ["tickets", "netconfig", "backup"]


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
    write_world(root, netconfig=NET_SPEC, backup=BACKUP_SPEC, tickets=TICKETS_SPEC)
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
    assert {"netconfig", "backup"} <= set(TOOLS) and TOOL_SECTIONS["netconfig"] == "netconfig" and TOOL_SECTIONS["backup"] == "backup"
    assert not {"netconfig", "backup"} & set(NOTEBOOK_TOOLS)
    for name in NET_CHECKS:
        assert CHECK_TOOLS[name] == "netconfig" and STATE_CHECK_LABELS[name]
    for name in BACKUP_CHECKS:
        assert CHECK_TOOLS[name] == "backup" and STATE_CHECK_LABELS[name]


def test_a_world_loads_both_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.netconfig.host("PC-1") and world.backup.point("P-2")
    assert world.snapshot()["network_changes"] == [] and world.snapshot()["backup_changes"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.netconfig is None and plain.backup is None and not {"network_changes", "backup_changes"} & set(plain.snapshot())


@pytest.mark.parametrize("section", ["netconfig", "backup"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"hosts": [], "jobs": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_a_ticket_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    write_world(project, backup=BACKUP_SPEC, tickets=TICKETS_SPEC)  # the follow-ups need the network section too
    with pytest.raises(ValueError, match="net_reaches"):
        World.load(project / "data" / "worlds" / "w")
    for name, value in (("net_addressed", ["NOBODY"]), ("backup_verified", ["P-99"]), ("backup_restored", [[BIDS, ["P-2"]]])):
        tickets = copy.deepcopy(TICKETS_SPEC)
        tickets["followups"][0]["when"] = {"met": {name: value}}
        write_world(project, netconfig=NET_SPEC, backup=BACKUP_SPEC, tickets=tickets)
        with pytest.raises(ValueError, match=name):
            World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("net_addressed", ["PC-3"]) and world.can_check("backup_protects", [BIDS])
    assert not world.can_check("net_addressed", ["NOBODY"]) and not world.can_check("dir_unlocked", ["ann.lee"])


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))) is None
    assert "netconfig" in exercise_fits_world(*load(project, _exercise(["tickets", "backup"], FIX_CHECK, DOC_CHECK)))
    assert "backup" in exercise_fits_world(*load(project, _exercise(["tickets", "netconfig"], FIX_CHECK, DOC_CHECK)))
    assert "net_addressed" in exercise_fits_world(*load(project, _exercise(ALL_TOOLS, {"net_addressed": ["NOBODY"]})))
    assert "backup_verified" in exercise_fits_world(*load(project, _exercise(ALL_TOOLS, {"backup_verified": ["P-99"]})))
    tickets = copy.deepcopy(TICKETS_SPEC)
    tickets["followups"] = []
    write_world(project, tickets=tickets)
    assert "has no netconfig section" in exercise_fits_world(*load(project, _exercise(["tickets", "netconfig"])))
    assert "has no backup section" in exercise_fits_world(*load(project, _exercise(["tickets", "backup"])))


def test_both_consoles_are_read_only_until_fix_and_fixed_at_verify(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    assert s.step.phase == "diagnose" and s.run_tool("netconfig", "on PC-3 ipconfig /all").ok and s.run_tool("backup", "find fee").ok
    assert s.run_tool("netconfig", "on PC-3 ipconfig /renew").ok and s.run_tool("backup", "verify P-2").ok  # neither is a change
    assert "Fix phase" in s.run_tool("netconfig", "remove lease Office 10.1.10.102").text
    assert "Fix phase" in s.run_tool("backup", f"restore P-2 {FEE} to original").text
    assert s.run_tool("edr", "show hosts").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.run_tool("netconfig", "set host CAD-1 gateway 10.1.10.1").ok and s.run_tool("backup", f"restore P-2 {HARBOUR} to original").ok
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command"]
    assert (logged[-2]["tool"], logged[-2]["delta"]) == ("netconfig", {"host": "CAD-1", "gateway": "10.1.10.1"})
    assert logged[-1]["tool"] == "backup" and logged[-1]["delta"]["newer_replaced"] == 2
    assert s.submit("done").evidence == {"net_reaches": True, "net_addressed": False, "backup_restored": True, "backup_not_overwritten": False}
    assert s.step.phase == "verify"
    assert "can no longer be changed" in s.run_tool("netconfig", "remove lease Office 10.1.10.102").text
    assert "can no longer be changed" in s.run_tool("backup", f"restore P-3 {PLAN} to original").text
    assert "The drawings server opens again" in s.run_tool("tickets", "show ticket T-2").text
    assert "saved this morning is gone" in s.run_tool("tickets", "show ticket T-3").text
    assert "Still no network" in s.run_tool("tickets", "show ticket T-1").text
    assert "still no free address" in s.run_tool("netconfig", "show log").text
    s.submit("yes")
    assert s.run_tool("tickets", "note T-1 PC-3 has no address: the Office scope has no free address left.").ok
    assert s.submit("done").evidence == {"tickets_noted": True}
    assert s.submit("yes").evidence == {"net_reaches": True, "net_addressed": False, "backup_restored": True, "backup_not_overwritten": False,
                                        "tickets_noted": True}
    assert s.finished


def test_machines_renew_when_verify_begins(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    s.submit("yes")
    s.run_tool("netconfig", "remove lease Office 10.1.10.102")
    assert "169.254.7.33" in s.run_tool("netconfig", "on PC-3 ipconfig").text  # the machine has not asked again yet
    assert s.submit("done").evidence["net_addressed"] is True
    assert "10.1.10.102" in s.run_tool("netconfig", "on PC-3 ipconfig").text
    assert "Still no network" not in s.run_tool("tickets", "show ticket T-1").text


def test_instructor_review_gets_the_network_changes_and_the_backup_actions(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    s.submit("yes")
    s.run_tool("netconfig", "set host CAD-1 gateway 10.1.10.1")
    s.run_tool("backup", f"restore P-2 {FEE} to original")
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert step.state_tables["Network changes"] == [{"object": "CAD-1", "change": "gateway set to 10.1.10.1"}]
    assert step.state_tables["Backup changes"][0]["action"] == "restore" and "fee.xlsx" in step.state_tables["Backup changes"][0]["detail"]


def test_practice_says_what_is_still_open(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK, mode="practice"))
    s.submit("yes")
    s.run_tool("backup", f"restore P-2 {HARBOUR} to original")
    message = s.submit("done").message
    assert message.startswith("Not finished:")
    for words in ("cannot reach", "no address from DHCP", "replaced a file that was not part of the request"):
        assert words in message, words
    assert "brought back" not in message and "ticket" not in message


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    script = {"exercise_id": "ex", "actions": [
        {"do": "netconfig", "text": "show dhcp"}, {"do": "backup", "text": "show points"}, {"do": "submit", "text": "yes"},
        {"do": "netconfig", "text": "remove lease Office 10.1.10.102"}, {"do": "backup", "text": f"restore P-2 {FEE} to original"},
        {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"},
        {"do": "tickets", "text": "note T-1 Freed an address in the Office scope so PC-3 could get one."}, {"do": "submit", "text": "done"},
        {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert log[-1]["type"] == "session_end"
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("netconfig", True), ("backup", True), ("netconfig", True), ("backup", True), ("tickets", True)]
