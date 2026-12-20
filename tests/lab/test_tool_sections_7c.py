"""The connected apps console inside a lab session, on a small made-up world."""
import copy
import hashlib
import json
from pathlib import Path

import pytest
from test_apps_console import ADD_KEYS, CAREFUL, MAILBOXES, SUPPLIER_RANGE
from test_apps_console import spec as apps_spec
from test_network import SPEC as NETWORK_SPEC

from core.evaluation.evidence import STATE_TABLES, step_evidence
from core.evaluation.replay import TOOL_ACTIONS, load_script, run_replay
from core.lab.apps import ACTED_ON, CHECKS, LOCKED
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_FIX, MSG_NO_TOOL, PHASE_REFUSALS, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
OPEN_FLOW = ["tcp", "10.1.0.7", "10.9.0.5", 7000]  # rule 20 of the small firewall lets this through
APPS = apps_spec()
APPS["followups"][2]["when"] = {"not_met": {"exposure_closed": [OPEN_FLOW]}}
NEW_KEYS = {"app_marks", "app_settings", "app_preserved"}
FIX = {"app_keys_removed": [["LoadPlan", ["k2"]]], "app_permissions_removed": [["LoadPlan", [MAILBOXES, ADD_KEYS]]],
       "apps_restricted": [["LoadPlan", SUPPLIER_RANGE]], "app_attempts_stopped": ["T-1", "T-2", "T-3", "T-4", "T-5"],
       "app_work_done": ["LoadPlan"], "apps_on": ["LoadPlan"]}
MARK = "mark S-103 outside An address it never used, in the middle of the day."


def _exercise(tools=("apps",), fix=None, mode="graded", phases=("setup", "detect", "defend", "verify")):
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
    write_world(root, apps=APPS, network=NETWORK_SPEC)
    return root


def load(project, data):
    path = project / "data" / "exercises" / "ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path), World.load(project / "data" / "worlds" / "w")


def start(project, data):
    ex, world = load(project, data)
    return LabSession.start(ex, world, TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(project / "logs", "s-1"),
                            "s-1", "college", "m", clock=lambda: 0.0)


def test_the_tool_is_registered_with_every_check_labelled():
    assert "apps" in TOOLS and TOOL_SECTIONS["apps"] == "apps" and "apps" not in NOTEBOOK_TOOLS and "apps" in TOOL_ACTIONS
    for name in CHECKS:
        assert CHECK_TOOLS[name] == "apps" and STATE_CHECK_LABELS[name], name
    assert len(set(STATE_CHECK_LABELS[name] for name in CHECKS)) == len(CHECKS) == 13
    assert {STATE_TABLES[k] for k in NEW_KEYS} == {("apps", "Marked sign-ins"), ("apps", "App settings"), ("apps", "Preserved records")}
    assert LOCKED in PHASE_REFUSALS


def test_a_world_loads_the_section_and_old_worlds_have_none(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.apps.app("LoadPlan") is not None
    snap = world.snapshot()
    assert NEW_KEYS <= set(snap) and snap["app_marks"] == [] and snap["app_preserved"] == [] and len(snap["app_settings"]) == 3
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.apps is None and set(plain.snapshot()) == {"blocked_ips", "disabled_accounts", "active_sessions"}
    assert plain.reveal_followups() == 0 and plain.check_state({"apps_on": ["LoadPlan"]}) == {"apps_on": False}
    assert not plain.can_check("apps_on", ["LoadPlan"])


@pytest.mark.parametrize("bad", [{"nonsense": []}, [], "apps", None])
def test_a_malformed_section_stops_the_world_loading(project, bad):
    write_world(project, apps=bad)
    with pytest.raises(ValueError, match="^apps: "):
        World.load(project / "data" / "worlds" / "w")


def test_an_oversized_section_stops_the_world_loading(project):
    big = copy.deepcopy(APPS)
    big["signins"] = [dict(big["signins"][1], id=f"X-{n}") for n in range(601)]
    write_world(project, apps=big, network=NETWORK_SPEC)
    with pytest.raises(ValueError, match="^apps: signins"):
        World.load(project / "data" / "worlds" / "w")


def test_a_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    write_world(project, apps=APPS)  # no network section, so no firewall check can be read
    with pytest.raises(ValueError, match="apps: .*exposure_closed"):
        World.load(project / "data" / "worlds" / "w")
    bad = copy.deepcopy(APPS)
    bad["followups"][2]["when"] = {"met": {"net_reaches": [["a", "b"]]}}
    write_world(project, apps=bad, network=NETWORK_SPEC)
    with pytest.raises(ValueError, match="apps: .*net_reaches"):
        World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("apps_on", ["LoadPlan"]) and world.can_check("app_keys_removed", [["LoadPlan", ["k2"]]])
    assert not world.can_check("apps_on", ["Ghost"]) and not world.can_check("app_attempts_stopped", ["W-1"])
    assert world.check_state({"apps_off": ["OldPoll"], "app_work_done": ["LoadPlan"]}) == {"apps_off": True, "app_work_done": True}


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(fix=FIX))) is None
    assert "apps_on" in exercise_fits_world(*load(project, _exercise(["firewall"], {"apps_on": ["LoadPlan"]})))
    assert "apps_on" in exercise_fits_world(*load(project, _exercise(fix={"apps_on": ["Ghost"]})))
    assert "app_keys_kept" in exercise_fits_world(*load(project, _exercise(fix={"app_keys_kept": [["LoadPlan", ["k3"]]]})))
    write_world(project, network=NETWORK_SPEC)
    assert "has no apps section" in exercise_fits_world(*load(project, _exercise()))
    assert "has no apps section" in exercise_fits_world(*load(project, _exercise(["firewall", "apps"], FIX)))


def test_marks_are_open_from_the_start_and_changes_wait_for_defend(project):
    s = start(project, _exercise(fix=FIX))
    assert s.step.phase == "setup"
    assert s.run_tool("apps", "show apps").ok and s.run_tool("apps", "show signins LoadPlan").ok
    assert s.run_tool("apps", MARK).ok
    for command in CAREFUL:
        refused = s.run_tool("apps", command)
        assert not refused.ok and refused.text == LOCKED, command
    s.submit("yes")
    assert s.step.phase == "detect" and s.run_tool("apps", "turn off app LoadPlan").text == LOCKED
    assert s.run_tool("apps", "mark S-104 inside").ok and s.run_tool("apps", "unmark S-104").ok
    assert s.run_tool("agent", "show agents").text == MSG_NO_TOOL and s.run_tool("firewall", "show rules").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.step.phase == "defend"
    for command in CAREFUL:
        assert s.run_tool("apps", command).ok, command
    assert "Nothing has followed yet." == s.run_tool("apps", "show events").text
    done = s.submit("done")
    assert done.accepted and done.evidence == dict.fromkeys(FIX, True)
    assert s.step.phase == "verify"
    events = s.run_tool("apps", "show events").text
    assert "T-3  LoadPlan from 198.51.100.9 with key k1" in events and "Result: denied (permission)." in events
    assert "Nothing more was read, and the vans went out on time." in events and "The long connection is still open." in events
    for command in ("turn off app LoadPlan", "unmark S-103", f"grant permission LoadPlan {MAILBOXES}"):
        late = s.run_tool("apps", command)
        assert not late.ok and late.text == ACTED_ON, command
    snap = s.world.snapshot()
    assert snap["app_marks"] == [{"signin": "S-103", "mark": "outside", "reason": "An address it never used, in the middle of the day."}]
    assert snap["app_settings"][0]["keys"] == ["k1 (replaced)", "k2 (removed)"] and snap["app_preserved"] == [{"app": "LoadPlan"}]
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command" and e["tool"] == "apps"]
    assert logged[2]["command"] == MARK and logged[2]["ok"] and logged[3]["error"] == LOCKED


def test_a_graded_lab_accepts_a_poor_fix_and_verify_shows_what_it_cost(project):
    s = start(project, _exercise(fix=FIX))
    s.submit("yes")
    s.submit("yes")
    assert s.run_tool("apps", "turn off app LoadPlan").ok
    done = s.submit("done")
    assert done.accepted and done.message == "Recorded."
    assert done.evidence["app_attempts_stopped"] is True and done.evidence["app_work_done"] is False and done.evidence["apps_on"] is False
    events = s.run_tool("apps", "show events").text
    assert "The crews had no job list this morning." in events and "Result: not run (app is off)." in events
    assert "The service keeps" not in events and "no longer listed" not in events  # it keeps 30 days and nothing here is that old


def test_a_practice_says_what_is_still_open(project):
    s = start(project, _exercise(fix=FIX, mode="practice"))
    s.submit("yes")
    s.submit("yes")
    early = s.submit("done")
    assert not early.accepted
    for name in ("app_keys_removed", "app_permissions_removed", "apps_restricted", "app_attempts_stopped"):
        assert STATE_CHECK_LABELS[name] in early.message, name
    assert STATE_CHECK_LABELS["app_work_done"] not in early.message
    for command in CAREFUL:
        s.run_tool("apps", command)
    assert s.submit("done").accepted


def test_a_follow_up_reads_the_firewall_through_the_world(project):
    s = start(project, _exercise(["apps", "firewall"], FIX))
    s.submit("yes")
    s.submit("yes")
    assert s.run_tool("firewall", "disable rule 20").ok
    s.submit("done")
    events = s.run_tool("apps", "show events").text
    assert "The long connection is still open." not in events and "T-1  LoadPlan from 203.0.113.77" in events


def test_with_no_defend_phase_the_refusal_does_not_promise_one_and_marks_still_work(project):
    s = start(project, _exercise(phases=("setup", "investigate", "verify")))
    refused = s.run_tool("apps", "remove key LoadPlan k2")
    assert not refused.ok and refused.text == MSG_NO_FIX and "not open yet" not in refused.text
    assert s.run_tool("apps", MARK).ok and s.run_tool("apps", "show marks").count == 1
    s.submit("yes")
    assert s.run_tool("apps", "turn off app LoadPlan").text == MSG_NO_FIX
    s.submit("yes")
    assert s.step.phase == "verify" and s.run_tool("apps", "turn off app LoadPlan").text == ACTED_ON
    assert s.world.snapshot()["app_marks"] and s.world.snapshot()["app_settings"][0]["state"] == "on"


def test_instructor_review_gets_the_new_tables(project):
    s = start(project, _exercise(fix=FIX))
    s.run_tool("apps", MARK)
    s.submit("yes")
    first = step_evidence(read_session(s.log.path), s.exercise)["s1"]
    assert list(first.state_tables) == ["Marked sign-ins", "App settings"]  # nothing preserved yet, so that table is left out
    s.submit("yes")
    for command in CAREFUL:
        s.run_tool("apps", command)
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s3"]
    assert list(step.state_tables) == ["Marked sign-ins", "App settings", "Preserved records"]
    assert step.state_tables["Marked sign-ins"][0]["signin"] == "S-103"
    row = step.state_tables["App settings"][0]
    assert row["app"] == "LoadPlan" and row["state"] == "on" and row["restricted_to"] == SUPPLIER_RANGE
    assert "k1 (replaced)" in row["keys"] and "k2 (removed)" in row["keys"] and MAILBOXES not in row["permissions"]
    assert step.state_tables["Preserved records"] == [{"app": "LoadPlan"}]
    assert step.commands[0]["tool"] == "apps" and "saved" in step.commands[0]["output"]


def test_a_replay_can_drive_the_tool(project, tmp_path):
    load(project, _exercise(fix=FIX))
    script = {"exercise_id": "ex", "actions": [
        {"do": "apps", "text": "show apps"}, {"do": "apps", "text": MARK}, {"do": "apps", "text": "turn off app LoadPlan"},
        {"do": "submit", "text": "yes"}, {"do": "submit", "text": "yes"}, {"do": "apps", "text": "remove key LoadPlan k2"},
        {"do": "submit", "text": "done"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("apps", True), ("apps", True), ("apps", False), ("apps", True)]


# What three shipped replays came to before the apps console was wired in: every answer's verdict, evidence and snapshot, and
# every tool command's outcome and output. A deliberate change to one of those exercises means recording its line again.
BEFORE = {
    "agent_injection_careful": "ccf418b98ee05d58c95b7cb749e515328479c7e3f298fd41751a06d7dd3e58c4",
    "alert_tuning_careful": "6d52a205363a5ddf3dbcc4bc47adac1bc84b97dfeee1ac3c49fc1d07efadd63b",
    "ot_exposure_careful": "d8e437eec27af414e9c944e2f87cfa9c1a00f8ba33430cb0675e076c08441aa0",
}


@pytest.mark.parametrize("name", sorted(BEFORE))
def test_a_replay_written_before_this_console_comes_to_the_same_result(name, tmp_path):
    script = load_script(ROOT / "data" / "replays" / f"{name}.json")
    events = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path))
    answers = [e for e in events if e["type"] == "submission"]
    commands = [(e["tool"], e.get("ok"), e.get("message")) for e in events if e["type"] == "tool_command"]
    assert not NEW_KEYS & set(answers[-1]["world_snapshot"])
    told = json.dumps([[a["accepted"], a["evidence"], a["world_snapshot"]] for a in answers] + commands, sort_keys=True)
    assert hashlib.sha256(told.encode()).hexdigest() == BEFORE[name]
