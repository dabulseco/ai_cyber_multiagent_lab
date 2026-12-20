"""The payments console inside a lab session, on a small made-up world."""
import copy
import hashlib
import json
from pathlib import Path

import pytest
from test_network import SPEC as NETWORK_SPEC
from test_payments_console import BASE, CAREFUL, EMAIL, MET, PHONE

from core.evaluation.evidence import STATE_TABLES, step_evidence
from core.evaluation.replay import TOOL_ACTIONS, load_script, run_replay
from core.lab.exercise import CHECK_TOOLS, NOTEBOOK_TOOLS, TOOL_SECTIONS, TOOLS, exercise_fits_world, load_exercise
from core.lab.payments import ACTED_ON, CHECKS, LOCKED
from core.lab.session import MSG_NO_FIX, MSG_NO_TOOL, PHASE_REFUSALS, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
OPEN_FLOW = ["tcp", "10.1.0.7", "10.9.0.5", 7000]  # rule 20 of the small firewall lets this through
STILL_OPEN = "The long connection is still open."
PAYMENTS = copy.deepcopy(BASE)
PAYMENTS["followups"][2] = {"when": {"not_met": {"exposure_closed": [OPEN_FLOW]}},
                            "event": {"time": "2026-12-18T14:00:00Z", "text": STILL_OPEN}}
NEW_KEYS = {"payment_groups", "payment_holds", "payee_changes"}
FIX = {name: value for name, value in MET}
LINK = "link C-1 C-3"
CHANGES = [c for c in CAREFUL if not c.startswith(("link", "note"))]  # what waits for Defend
PAID_WELL = "Every rider was paid, and each to an account of their own."
NOT_PAID = "Bo Lind rang the office: her pay has not come."


def _exercise(tools=("payments",), fix=None, mode="graded", phases=("setup", "detect", "defend", "verify")):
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
    write_world(root, payments=PAYMENTS, network=NETWORK_SPEC)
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
    assert "payments" in TOOLS and TOOL_SECTIONS["payments"] == "payments" and "payments" not in NOTEBOOK_TOOLS
    assert "payments" in TOOL_ACTIONS
    for name in CHECKS:
        assert CHECK_TOOLS[name] == "payments" and STATE_CHECK_LABELS[name], name
    assert len(set(STATE_CHECK_LABELS[name] for name in CHECKS)) == len(CHECKS) == 9
    assert {k: STATE_TABLES[k] for k in NEW_KEYS} == {"payment_groups": ("payments", "Groups"), "payment_holds": ("payments", "Payments"),
                                                       "payee_changes": ("payments", "Payees")}
    titles = [title for _, title in STATE_TABLES.values()]
    assert len(titles) == len(set(titles))  # no heading in Instructor Review is used by two tables
    assert LOCKED in PHASE_REFUSALS


def test_a_world_loads_the_section_and_old_worlds_have_none(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.payments.payee("R-1") is not None
    snap = world.snapshot()
    assert NEW_KEYS <= set(snap) and snap["payment_groups"] == [] and snap["payment_holds"] == [] and snap["payee_changes"] == []
    write_world(project)
    plain = World.load(project / "data" / "worlds" / "w")
    assert plain.payments is None and set(plain.snapshot()) == {"blocked_ips", "disabled_accounts", "active_sessions"}
    assert plain.reveal_followups() == 0 and plain.check_state({"payees_locked": ["R-1"]}) == {"payees_locked": False}
    assert not plain.can_check("payees_locked", ["R-1"])


@pytest.mark.parametrize("bad", [{"nonsense": []}, [], "payments", None])
def test_a_malformed_section_stops_the_world_loading(project, bad):
    write_world(project, payments=bad)
    with pytest.raises(ValueError, match="^payments: "):
        World.load(project / "data" / "worlds" / "w")


def test_an_oversized_section_stops_the_world_loading(project):
    big = copy.deepcopy(PAYMENTS)
    big["changes"] = [dict(big["changes"][0], id=f"X-{n}") for n in range(301)]
    write_world(project, payments=big, network=NETWORK_SPEC)
    with pytest.raises(ValueError, match="^payments: changes"):
        World.load(project / "data" / "worlds" / "w")


def test_a_follow_up_that_names_a_check_the_world_cannot_read_stops_the_world_loading(project):
    write_world(project, payments=PAYMENTS)  # no network section, so no firewall check can be read
    with pytest.raises(ValueError, match="payments: .*exposure_closed"):
        World.load(project / "data" / "worlds" / "w")
    write_world(project, payments=BASE, network=NETWORK_SPEC)  # its last follow-up reads the alert queue, and there is none
    with pytest.raises(ValueError, match="payments: .*alerts_grouped"):
        World.load(project / "data" / "worlds" / "w")
    bad = copy.deepcopy(PAYMENTS)
    bad["followups"][2]["when"] = {"met": {"net_reaches": [["a", "b"]]}}
    write_world(project, payments=bad, network=NETWORK_SPEC)
    with pytest.raises(ValueError, match="payments: .*net_reaches"):
        World.load(project / "data" / "worlds" / "w")


def test_the_world_can_say_which_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("payees_locked", ["R-1"]) and world.can_check("payees_contacted", [["R-1", [PHONE]]])
    assert not world.can_check("payees_locked", ["R-9"]) and not world.can_check("payments_safe", ["A-1"])
    assert not world.can_check("payees_restored", ["R-4"])  # no change to put back
    assert world.check_state({"payees_not_restored": ["R-2"], "payments_paid": ["P-2", "P-4"], "payments_safe": ["P-1"]}) == {
        "payees_not_restored": True, "payments_paid": True, "payments_safe": False}


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(fix=FIX))) is None
    assert "payees_locked" in exercise_fits_world(*load(project, _exercise(["firewall"], {"payees_locked": ["R-1"]})))
    assert "payees_locked" in exercise_fits_world(*load(project, _exercise(fix={"payees_locked": ["R-9"]})))
    assert "changes_grouped" in exercise_fits_world(*load(project, _exercise(fix={"changes_grouped": ["C-1"]})))
    write_world(project, network=NETWORK_SPEC)
    assert "has no payments section" in exercise_fits_world(*load(project, _exercise()))
    assert "has no payments section" in exercise_fits_world(*load(project, _exercise(["firewall", "payments"], FIX)))


def test_groups_and_notes_are_open_from_the_start_and_changes_wait_for_defend(project):
    s = start(project, _exercise(fix=FIX))
    assert s.step.phase == "setup"
    assert s.run_tool("payments", "show payees").ok and s.run_tool("payments", "show change C-1").ok
    assert s.run_tool("payments", LINK).ok
    for command in CHANGES:
        refused = s.run_tool("payments", command)
        assert not refused.ok and refused.text == LOCKED, command
    s.submit("yes")
    assert s.step.phase == "detect" and s.run_tool("payments", "hold payment P-1").text == LOCKED
    assert s.run_tool("payments", "unlink C-3").ok and s.run_tool("payments", "note C-2 she rang the office").ok
    assert s.run_tool("apps", "show apps").text == MSG_NO_TOOL and s.run_tool("firewall", "show rules").text == MSG_NO_TOOL
    s.submit("yes")
    assert s.step.phase == "defend"
    for command in CAREFUL:
        assert s.run_tool("payments", command).ok, command
    assert "Nothing has followed yet." == s.run_tool("payments", "show events").text
    done = s.submit("done")
    assert done.accepted and done.evidence == dict.fromkeys(FIX, True)
    assert s.step.phase == "verify"
    events = s.run_tool("payments", "show events").text
    assert "A-1  A change to the bank details of R-1 (Asha Verma)" in events and "Result: refused: payee is locked." in events
    assert "P-1, 412.60 for R-1 (Asha Verma), was sent to Harbour Mutual ending 4471." in events
    assert "said they did not ask for change C-3." in events and PAID_WELL in events and STILL_OPEN in events
    assert NOT_PAID not in events and "Tidewater Bank" in events  # the attempts' bank is named only now
    for command in ("unlock payee R-1", "unlink C-1", "note C-1 late", "hold payment P-4"):
        late = s.run_tool("payments", command)
        assert not late.ok and late.text == ACTED_ON, command
    snap = s.world.snapshot()
    # unlinked in Detect and linked again in Defend, so the group is the second one made
    assert snap["payment_groups"] == [{"group": "G-2", "changes": ["C-1", "C-3"]}] and snap["payment_holds"] == []
    assert snap["payee_changes"] == [
        {"payee": "R-1", "restored": True, "locked": True, "contacted": [PHONE]},
        {"payee": "R-2", "restored": False, "locked": False, "contacted": [PHONE]},
        {"payee": "R-3", "restored": True, "locked": True, "contacted": [EMAIL]}]
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command" and e["tool"] == "payments"]
    assert logged[2]["command"] == LINK and logged[2]["ok"] and logged[3]["error"] == LOCKED


def test_nothing_from_the_later_attempts_is_shown_before_verify(project):
    s = start(project, _exercise(fix=FIX))
    s.submit("yes")
    s.submit("yes")
    for command in ("show payees", "show changes", "show payments", "show run", "show events", "search tidewater", "search A-1",
                    "show change A-1", "search 203.0.113.99"):
        text = s.run_tool("payments", command).text
        assert "Tidewater" not in text and "5512" not in text and "203.0.113.99" not in text and "laptop" not in text, command


def test_a_graded_lab_accepts_a_poor_fix_and_verify_shows_what_it_cost(project):
    s = start(project, _exercise(fix=FIX))
    s.submit("yes")
    s.submit("yes")
    for command in ("hold payment P-2", "restore payee R-1", "contact payee R-3 by number in the change"):
        assert s.run_tool("payments", command).ok, command
    done = s.submit("done")
    assert done.accepted and done.message == "Recorded."
    assert done.evidence == {"changes_grouped": False, "payments_safe": False, "payments_paid": False, "payees_restored": False,
                             "payees_not_restored": True, "payees_locked": False, "payees_contacted": False}
    events = s.run_tool("payments", "show events").text
    assert "Result: made. R-1 is now paid to Tidewater Bank ending 5512." in events  # restored but not locked
    assert "P-1, 412.60 for R-1 (Asha Verma), was sent to Tidewater Bank ending 5512." in events
    assert "P-2, 388.00 for R-2 (Bo Lind), was held and not sent. R-2 was not paid in this run." in events
    assert "by the number given in change C-3: the person who answered confirmed the change." in events
    assert NOT_PAID in events and PAID_WELL not in events
    assert s.world.snapshot()["payment_holds"] == [{"payment": "P-2", "payee": "R-2", "state": "held"}]


def test_reading_a_check_before_verify_changes_nothing(project):
    s = start(project, _exercise(fix=FIX, mode="practice"))
    s.submit("yes")
    s.submit("yes")
    s.run_tool("payments", "restore payee R-1")
    before = (s.world.snapshot(), s.run_tool("payments", "show payments").text, s.run_tool("payments", "show payees").text)
    first = s.submit("done")
    second = s.submit("done")
    assert not first.accepted and first.evidence == second.evidence and first.evidence["payments_safe"] is False
    assert s.step.phase == "defend" and "Nothing has followed yet." == s.run_tool("payments", "show events").text
    assert before == (s.world.snapshot(), s.run_tool("payments", "show payments").text, s.run_tool("payments", "show payees").text)


def test_a_practice_says_what_is_still_open(project):
    s = start(project, _exercise(fix=FIX, mode="practice"))
    s.submit("yes")
    s.submit("yes")
    early = s.submit("done")
    assert not early.accepted
    for name in ("changes_grouped", "payments_safe", "payments_paid", "payees_restored", "payees_locked", "payees_contacted"):
        assert STATE_CHECK_LABELS[name] in early.message, name
    assert STATE_CHECK_LABELS["payees_not_restored"] not in early.message
    for command in CAREFUL:
        s.run_tool("payments", command)
    assert s.submit("done").accepted


def test_the_two_newer_checks_have_labels_that_name_no_one(project):
    not_locked, reached = STATE_CHECK_LABELS["payees_not_locked"], STATE_CHECK_LABELS["payees_reached"]
    for label in (not_locked, reached):
        for word in ("honest", "fraud", "genuine", "real", "attack", "stolen", "innocent", "own change"):
            assert word not in label.lower(), (label, word)
    fix = {"payees_not_locked": ["R-2", "R-4"], "payees_reached": [["R-2", [PHONE, EMAIL]], ["R-3", [PHONE, EMAIL]]]}
    s = start(project, _exercise(fix=fix, mode="practice"))
    assert exercise_fits_world(s.exercise, s.world) is None
    s.submit("yes")
    s.submit("yes")
    for command in ("lock payee R-2", "contact payee R-2 by phone on file", "contact payee R-3 by number in the change"):
        assert s.run_tool("payments", command).ok, command
    early = s.submit("done")
    assert not early.accepted and early.evidence == {"payees_not_locked": False, "payees_reached": False}
    assert early.message == f"Not finished: {not_locked}; {reached}."
    assert s.run_tool("payments", "unlock payee R-2").ok
    half = s.submit("done")
    assert not half.accepted and half.message == f"Not finished: {reached}."
    assert s.run_tool("payments", "contact payee R-3 by email on file").ok  # the mistaken call is mended by a right one
    done = s.submit("done")
    assert done.accepted and done.evidence == {"payees_not_locked": True, "payees_reached": True}


def test_the_two_newer_checks_must_name_what_the_world_has(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("payees_not_locked", ["R-4"]) and world.can_check("payees_reached", [["R-1", [PHONE]]])
    assert not world.can_check("payees_not_locked", ["R-9"]) and not world.can_check("payees_reached", [["R-1", ["number in the change"]]])
    assert "payees_not_locked" in exercise_fits_world(*load(project, _exercise(fix={"payees_not_locked": ["R-9"]})))
    assert "payees_reached" in exercise_fits_world(*load(project, _exercise(fix={"payees_reached": [["R-1", []]]})))
    assert "payees_reached" in exercise_fits_world(*load(project, _exercise(["firewall"], {"payees_reached": [["R-1", [PHONE]]]})))


def test_undo_restore_waits_for_defend_and_is_fixed_once_verify_begins(project):
    s = start(project, _exercise(fix={"payees_not_restored": ["R-2"], "payees_restored": ["R-1"]}, mode="practice"))
    for phase in ("setup", "detect"):
        assert s.step.phase == phase
        refused = s.run_tool("payments", "undo restore payee R-2")
        assert not refused.ok and refused.text == LOCKED
        s.submit("yes")
    assert s.step.phase == "defend"
    assert s.run_tool("payments", "restore payee R-2").ok and s.run_tool("payments", "restore payee R-1").ok  # R-2 by mistake
    stuck = s.submit("done")
    assert not stuck.accepted and stuck.message == f"Not finished: {STATE_CHECK_LABELS['payees_not_restored']}."
    undone = s.run_tool("payments", "undo restore payee R-2")
    assert undone.ok and undone.delta == {"payee": "R-2", "restored": False, "change": "Y-3"}
    assert s.run_tool("payments", "lock payee R-1").ok
    done = s.submit("done")
    assert done.accepted and done.evidence == {"payees_not_restored": True, "payees_restored": True}
    assert s.step.phase == "verify"
    late = s.run_tool("payments", "undo restore payee R-1")
    assert not late.ok and late.text == ACTED_ON
    assert s.world.payments.payee("R-1").restored and s.world.payments.payee("R-1").details == "D-1"
    events = s.run_tool("payments", "show events").text
    assert "P-2, 388.00 for R-2 (Bo Lind), was sent to Larchmont Credit Union ending 0387." in events
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command" and e["tool"] == "payments"]
    assert [e["command"] for e in logged if e["ok"]][:3] == ["restore payee R-2", "restore payee R-1", "undo restore payee R-2"]
    assert s.world.snapshot()["payee_changes"] == [{"payee": "R-1", "restored": True, "locked": True, "contacted": []}]


def test_with_no_defend_phase_undo_restore_is_never_open(project):
    s = start(project, _exercise(phases=("setup", "detect", "verify")))
    assert s.run_tool("payments", "undo restore payee R-1").text == MSG_NO_FIX


def test_a_follow_up_reads_the_firewall_through_the_world(project):
    s = start(project, _exercise(["payments", "firewall"], FIX))
    s.submit("yes")
    s.submit("yes")
    assert s.run_tool("firewall", "disable rule 20").ok
    s.submit("done")
    events = s.run_tool("payments", "show events").text
    assert STILL_OPEN not in events and "A-1  A change to the bank details of R-1" in events


def test_with_no_defend_phase_the_refusal_does_not_promise_one_and_groups_still_work(project):
    s = start(project, _exercise(phases=("setup", "investigate", "verify")))
    refused = s.run_tool("payments", "hold payment P-1")
    assert not refused.ok and refused.text == MSG_NO_FIX and "not open yet" not in refused.text
    assert s.run_tool("payments", LINK).ok and s.run_tool("payments", "show groups").count == 1
    s.submit("yes")
    assert s.run_tool("payments", "lock payee R-1").text == MSG_NO_FIX
    s.submit("yes")
    assert s.step.phase == "verify" and s.run_tool("payments", "lock payee R-1").text == ACTED_ON
    snap = s.world.snapshot()
    assert snap["payment_groups"] and snap["payment_holds"] == [] and snap["payee_changes"] == []


def test_instructor_review_gets_the_new_tables(project):
    s = start(project, _exercise(fix=FIX))
    s.run_tool("payments", LINK)
    s.submit("yes")
    first = step_evidence(read_session(s.log.path), s.exercise)["s1"]
    assert list(first.state_tables) == ["Groups"]  # nothing held and no payee touched yet, so those tables are left out
    s.submit("yes")
    for command in CAREFUL + ["hold payment P-4"]:
        s.run_tool("payments", command)
    s.submit("done")
    step = step_evidence(read_session(s.log.path), s.exercise)["s3"]
    assert list(step.state_tables) == ["Groups", "Payments", "Payees"]
    assert step.state_tables["Groups"] == [{"group": "G-1", "changes": "['C-1', 'C-3']"}]
    assert step.state_tables["Payments"] == [{"payment": "P-4", "payee": "R-4", "state": "held"}]
    row = step.state_tables["Payees"][0]
    assert row == {"payee": "R-1", "restored": True, "locked": True, "contacted": "['phone on file']"}
    assert step.commands[0]["tool"] == "payments" and "Group G-1" in step.commands[0]["output"]


def test_a_replay_can_drive_the_tool(project, tmp_path):
    load(project, _exercise(fix=FIX))
    script = {"exercise_id": "ex", "actions": [
        {"do": "payments", "text": "show payees"}, {"do": "payments", "text": LINK}, {"do": "payments", "text": "lock payee R-1"},
        {"do": "submit", "text": "yes"}, {"do": "submit", "text": "yes"}, {"do": "payments", "text": "lock payee R-1"},
        {"do": "submit", "text": "done"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert [(e["tool"], e["ok"]) for e in log if e["type"] == "tool_command"] == [
        ("payments", True), ("payments", True), ("payments", False), ("payments", True)]


# What three shipped replays came to before the payments console was wired in: every answer's verdict, evidence and snapshot,
# and every tool command's outcome and output. A deliberate change to one of those exercises means recording its line again.
BEFORE = {
    "alert_tuning_careful": "6d52a205363a5ddf3dbcc4bc47adac1bc84b97dfeee1ac3c49fc1d07efadd63b",
    "quiet_hunt_careful": "062cca88aa527f3b513e3935d0aeb4e0a22dd0f4669200525c31a28f9055352d",
    "vendor_app_careful": "5d0b032a35be1337b39fce747a3590f4ecf68836c4348cbad49e991a0bff8a52",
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
