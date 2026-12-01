"""The patch manager and the MDM console inside a lab session, on small made-up worlds."""
import copy
import json

import pytest
from test_mdm import SAM, TAB
from test_mdm import spec as mdm_spec
from test_patch import CUM, NET, SSU
from test_patch import spec as patch_spec
from test_tickets import SPEC as OLD_TICKETS_SPEC

from core.evaluation.evidence import step_evidence
from core.evaluation.replay import run_replay
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.mdm import CHECKS as MDM_CHECKS
from core.lab.patch import CHECKS as PATCH_CHECKS
from core.lab.session import MSG_NO_FIX, MSG_NO_TOOL, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

PATCH_SPEC, MDM_SPEC = patch_spec(), mdm_spec()
TICKETS_SPEC = {**copy.deepcopy(OLD_TICKETS_SPEC), "followups": [
    {"when": {"met": {"patch_installed": [[CUM, "PC-01"]]}}, "ticket": "T-2", "from": "Bo Diaz", "time": "2026-12-09 09:05:00",
     "text": "The scanner shows PC-01 patched. Thank you."},
    {"when": {"not_met": {"mdm_personal_data_kept": [SAM]}}, "ticket": "T-3", "from": "Cy Okoro", "time": "2026-12-09 09:10:00",
     "text": "Every photo on my own phone is gone."},
    {"when": {"not_met": {"patch_apps_working": ["PC-01"]}}, "ticket": "T-1", "from": "Ann Lee", "time": "2026-12-09 09:15:00",
     "text": "Ledger will not start this morning."},
]}
FIX_CHECK = {"patch_installed": [[CUM, "PC-01"]], "patch_apps_working": ["PC-01"], "mdm_company_data_removed": [SAM],
             "mdm_personal_data_kept": [SAM]}
DOC_CHECK = {"tickets_noted": ["T-1"]}
ALL_TOOLS = ["tickets", "patch", "mdm"]
PATCH_CHANGES = (f"approve {SSU} Pilot", f"install {SSU} PC-01", "restart PC-01", "move PC-01 Hold", "cleanup PC-02", f"decline {CUM} Pilot")


def _exercise(tools, fix=None, doc=None, mode="graded", no_fix=False):
    steps = [("s1", "diagnose", "fact"), ("s2", "fix", "action"), ("s3", "verify", "fact"), ("s4", "document", "action"),
             ("s5", "document", "fact")]
    if no_fix:
        steps[1] = ("s2", "diagnose", "fact")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    return {
        "id": "ex", "title": "Ex", "track": "it", "tool": tools[0], "scenario_id": "x", "world": "w", "mode": mode, "tools": list(tools),
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []},
        "answer_key": {"s1": key, "s2": {**key, "state_check": None if no_fix else fix}, "s3": key, "s4": {**key, "state_check": doc}, "s5": key},
    }


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    write_world(root, patch=PATCH_SPEC, mdm=MDM_SPEC, tickets=TICKETS_SPEC)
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
    assert {"patch", "mdm"} <= set(TOOLS) and TOOL_SECTIONS["patch"] == "patch" and TOOL_SECTIONS["mdm"] == "mdm"
    assert not {"patch", "mdm"} & set(NOTEBOOK_TOOLS)
    for name in PATCH_CHECKS:
        assert CHECK_TOOLS[name] == "patch" and STATE_CHECK_LABELS[name]
    for name in MDM_CHECKS:
        assert CHECK_TOOLS[name] == "mdm" and STATE_CHECK_LABELS[name]


def test_a_world_loads_both_sections_and_old_worlds_have_neither(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.patch.machine("PC-01") and world.mdm.device(TAB)
    assert world.snapshot()["patch_changes"] == [] and world.snapshot()["device_changes"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.patch is None and plain.mdm is None and not {"patch_changes", "device_changes"} & set(plain.snapshot())


@pytest.mark.parametrize("section", ["patch", "mdm"])
def test_a_malformed_section_stops_the_world_loading(project, section):
    write_world(project, **{section: {"machines": [], "devices": []}})
    with pytest.raises(ValueError):
        World.load(project / "data" / "worlds" / "w")


def test_a_ticket_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    write_world(project, mdm=MDM_SPEC, tickets=TICKETS_SPEC)  # the follow-ups need the patch section too
    with pytest.raises(ValueError, match="patch_installed"):
        World.load(project / "data" / "worlds" / "w")
    for name, value in (("patch_apps_working", ["NOBODY"]), ("mdm_wiped", ["D-9999"]), ("mdm_profiles", [[TAB, ["Nothing"]]])):
        tickets = copy.deepcopy(TICKETS_SPEC)
        tickets["followups"][0]["when"] = {"met": {name: value}}
        write_world(project, patch=PATCH_SPEC, mdm=MDM_SPEC, tickets=tickets)
        with pytest.raises(ValueError, match=name):
            World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("patch_unchanged", ["PC-01"]) and world.can_check("mdm_compliant", [TAB])
    assert not world.can_check("patch_unchanged", ["NOBODY"]) and not world.can_check("net_addressed", ["PC-01"])


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))) is None
    assert "patch" in exercise_fits_world(*load(project, _exercise(["tickets", "mdm"], FIX_CHECK, DOC_CHECK)))
    assert "mdm" in exercise_fits_world(*load(project, _exercise(["tickets", "patch"], FIX_CHECK, DOC_CHECK)))
    assert "patch_apps_working" in exercise_fits_world(*load(project, _exercise(ALL_TOOLS, {"patch_apps_working": ["NOBODY"]})))
    assert "mdm_wiped" in exercise_fits_world(*load(project, _exercise(ALL_TOOLS, {"mdm_wiped": ["D-9999"]})))
    tickets = copy.deepcopy(TICKETS_SPEC)
    tickets["followups"] = []
    write_world(project, tickets=tickets)
    assert "has no patch section" in exercise_fits_world(*load(project, _exercise(["tickets", "patch"])))
    assert "has no mdm section" in exercise_fits_world(*load(project, _exercise(["tickets", "mdm"])))


def test_both_consoles_are_read_only_until_fix_and_the_night_passes_when_verify_begins(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    assert s.step.phase == "diagnose" and s.run_tool("patch", "show compliance").ok and s.run_tool("mdm", f"show device {SAM}").ok
    assert s.run_tool("mdm", f"sync {TAB}").ok  # asking a device to check in is not a change
    assert "Fix phase" in s.run_tool("patch", f"approve {SSU} Pilot").text and "Fix phase" in s.run_tool("mdm", f"retire {SAM}").text
    assert s.run_tool("backup", "show jobs").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.run_tool("patch", f"approve {SSU} Pilot").ok and s.run_tool("mdm", f"wipe {SAM}").ok
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command"]
    assert (logged[-2]["tool"], logged[-2]["delta"]) == ("patch", {"patch": SSU, "ring": "Pilot", "state": "approved"})
    assert (logged[-1]["tool"], logged[-1]["delta"]) == ("mdm", {"device": SAM, "action": "wipe", "queued": True})
    assert CUM not in s.world.patch.machine("PC-01").installed and s.world.mdm.device(SAM).state == "managed"  # not yet
    assert s.submit("done").evidence == {"patch_installed": True, "patch_apps_working": True, "mdm_company_data_removed": True,
                                         "mdm_personal_data_kept": False}
    assert s.step.phase == "verify"
    assert CUM in s.world.patch.machine("PC-01").installed and s.world.mdm.device(SAM).state == "wiped"
    assert "nothing can be changed any more" in s.run_tool("patch", f"decline {CUM} Pilot").text.lower()
    assert "any more" in s.run_tool("mdm", f"cancel {SAM}").text
    assert "PC-01 patched" in s.run_tool("tickets", "show ticket T-2").text
    assert "photo on my own phone is gone" in s.run_tool("tickets", "show ticket T-3").text
    assert "Ledger will not start" not in s.run_tool("tickets", "show ticket T-1").text
    s.submit("yes")
    assert s.run_tool("tickets", "note T-1 The cumulative update needed its servicing stack update, which nobody had approved.").ok
    assert s.submit("done").evidence == {"tickets_noted": True}
    assert s.submit("yes").evidence == {"patch_installed": True, "patch_apps_working": True, "mdm_company_data_removed": True,
                                        "mdm_personal_data_kept": False, "tickets_noted": True}
    assert s.finished


def test_instructor_review_gets_the_patch_changes_and_the_device_actions(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    s.submit("yes")
    s.run_tool("patch", f"approve {SSU} Pilot")
    s.run_tool("mdm", f"retire {SAM}")
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s2"]
    assert step.state_tables["Patch changes"] == [{"object": SSU, "change": "approved for Pilot"}]
    assert step.state_tables["Device changes"] == [{"object": SAM, "change": "retire: queued"}]


def test_practice_says_what_is_still_open(project):
    s = start(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK, mode="practice"))
    s.submit("yes")
    s.run_tool("patch", f"install {NET} PC-01")
    s.run_tool("mdm", f"wipe {SAM}")
    message = s.submit("done").message
    assert message.startswith("Not finished:")
    for words in ("still not installed", "does not start", "with its owner's own things on it"):
        assert words in message, words
    assert "data is still on a device" not in message and "ticket" not in message


def test_a_replay_can_drive_both_tools(project, tmp_path):
    load(project, _exercise(ALL_TOOLS, FIX_CHECK, DOC_CHECK))
    script = {"exercise_id": "ex", "actions": [
        {"do": "patch", "text": "show patches"}, {"do": "mdm", "text": "show devices"}, {"do": "submit", "text": "yes"},
        {"do": "patch", "text": f"approve {SSU} Pilot"}, {"do": "mdm", "text": f"retire {SAM}"},
        {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"},
        {"do": "tickets", "text": "note T-1 Approved the servicing stack update the cumulative update was waiting for."},
        {"do": "submit", "text": "done"}, {"do": "submit", "text": "yes"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert log[-1]["type"] == "session_end"
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("patch", True), ("mdm", True), ("patch", True), ("mdm", True), ("tickets", True)]


# ---- Review Focus 5: an exercise with no Fix step ------------------------------------------------------

def test_in_an_exercise_with_no_fix_step_every_change_is_refused_on_every_step_and_says_why(project):
    s = start(project, _exercise(ALL_TOOLS, doc=DOC_CHECK, no_fix=True))
    seen = []
    while not s.finished:
        seen.append(s.step.phase)
        for text in PATCH_CHANGES:
            out = s.run_tool("patch", text)
            assert not out.ok and out.text == MSG_NO_FIX, (s.step.id, text, out.text)
        assert s.run_tool("mdm", f"wipe {SAM}").text == MSG_NO_FIX
        assert s.run_tool("patch", "show schedule").ok
        assert s.run_tool("tickets", "note T-1 The plan is written down here for the change board to read.").ok
        s.submit("done" if s.step.response_type == "action" else "yes")
    assert seen == ["diagnose", "diagnose", "verify", "document", "document"]
    assert s.world.patch.snapshot() == [] and s.world.mdm.snapshot() == []
    assert "no Fix phase" in MSG_NO_FIX


def test_an_exercise_with_no_fix_step_that_opens_on_verify_is_read_only_from_its_first_command(project):
    data = _exercise(ALL_TOOLS, doc=DOC_CHECK, no_fix=True)
    data["steps"] = data["steps"][2:]  # verify, document, document: nothing has ended the changes yet
    data["answer_key"] = {step["id"]: data["answer_key"][step["id"]] for step in data["steps"]}
    s = start(project, data)
    assert s.step.phase == "verify"
    for text in PATCH_CHANGES:
        assert s.run_tool("patch", text).text == MSG_NO_FIX, text
    assert s.run_tool("mdm", f"wipe {SAM}").text == MSG_NO_FIX
    assert s.world.patch.snapshot() == [] and s.world.mdm.snapshot() == []
