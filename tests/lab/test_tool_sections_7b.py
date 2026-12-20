"""Rule tuning inside a lab session, on a small made-up world, and the old alert queue left as it was."""
import copy
import hashlib
import json
from pathlib import Path

import pytest
from test_alerts import SPEC as PLAIN_ALERTS
from test_alerts_tuning import ACCOUNTS, FAILED, ODD, RULE
from test_alerts_tuning import SPEC as TUNED_ALERTS

from core.evaluation.evidence import STATE_TABLES, step_evidence
from core.evaluation.replay import load_script, run_replay
from core.lab.alerts import ACTED_ON, CHECKS, NOT_TUNABLE, SETTINGS_LOCKED, TUNING_CHECKS
from core.lab.exercise import CHECK_TOOLS, exercise_fits_world, load_exercise
from core.lab.session import MSG_NO_FIX, PHASE_REFUSALS, STATE_CHECK_LABELS, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
PLAIN = copy.deepcopy(PLAIN_ALERTS)
PLAIN["followups"] = []
WANTED = {"rules_set": [[RULE, ACCOUNTS, 4, 6]], "rules_unchanged": [ODD]}
NEW_KEYS = {"rule_settings", "rule_trials"}
SET = f"set rule {RULE} counting {ACCOUNTS} at 5"
# What the careful replay of round 1's alert queue lab logged before rule tuning existed: every command, its output,
# every answer, the checks and the world snapshot. The world has no tuning part, so none of it may move.
OLD_REPLAY = (50, "5fe0e0bbce1aa6be4a15f3f87d90c5dc15d9a2d8f611ec1d850f3de556e0ec88")
REPLAY_FIELDS = ("type", "tool", "step_id", "command", "ok", "error", "message", "total", "delta", "accepted", "evidence",
                 "world_snapshot")


def _exercise(fix=None, mode="graded", phases=("detect", "defend", "verify"), tools=("alerts",)):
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
    write_world(root, alerts=TUNED_ALERTS)
    return root


def load(project, data):
    path = project / "data" / "exercises" / "ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path), World.load(project / "data" / "worlds" / "w")


def start(project, data):
    ex, world = load(project, data)
    return LabSession.start(ex, world, TutorAgent(lambda m: "Hm?", lambda q: []), SessionLog.create(project / "logs", "s-1"),
                            "s-1", "college", "m", clock=lambda: 0.0)


def test_the_new_checks_and_tables_are_registered_and_the_old_ones_are_as_they_were():
    for name in TUNING_CHECKS:
        assert CHECK_TOOLS[name] == "alerts" and STATE_CHECK_LABELS[name]
    assert CHECKS == ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")
    assert STATE_TABLES["rule_settings"] == ("alerts", "Rule settings") and STATE_TABLES["rule_trials"] == ("alerts", "Settings tried")
    assert STATE_TABLES["alert_decisions"] == ("alerts", "Alert decisions")
    assert SETTINGS_LOCKED in PHASE_REFUSALS


def test_the_world_can_say_which_of_the_new_checks_it_can_read(project):
    world = World.load(project / "data" / "worlds" / "w")
    assert world.can_check("rules_set", WANTED["rules_set"]) and world.can_check("rules_unchanged", [ODD])
    assert not world.can_check("rules_set", [["Large upload", "bytes", 1, 5]])
    assert not world.can_check("rules_set", [[RULE, "bytes", 1, 5]]) and not world.can_check("rules_unchanged", ["Large upload"])
    assert world.check_state(WANTED) == {"rules_set": False, "rules_unchanged": True}
    write_world(project, alerts=PLAIN)
    plain = World.load(project / "data" / "worlds" / "w")
    assert not plain.can_check("rules_set", WANTED["rules_set"]) and not plain.can_check("rules_unchanged", [RULE])
    assert plain.check_state({"rules_unchanged": [RULE]}) == {"rules_unchanged": False}
    write_world(project)
    assert not World.load(project / "data" / "worlds" / "w").can_check("rules_unchanged", [RULE])


@pytest.mark.parametrize("fix,word", [
    ({"rules_set": [["Large upload", "bytes", 1, 5]]}, "rules_set"),   # a rule the world has but cannot tune
    ({"rules_set": [["No such rule", FAILED, 1, 5]]}, "rules_set"),
    ({"rules_set": [[RULE, "bytes", 1, 5]]}, "rules_set"),             # a measure that is not one of the rule's
    ({"rules_set": [[RULE, ACCOUNTS, 6, 4]]}, "rules_set"),
    ({"rules_unchanged": ["Large upload"]}, "rules_unchanged"),
    ({"rules_unchanged": []}, "rules_unchanged"),
])
def test_an_exercise_whose_check_the_world_cannot_read_is_refused(project, fix, word):
    reason = exercise_fits_world(*load(project, _exercise(fix)))
    assert reason and word in reason


def test_exercises_fit_or_do_not_fit_their_world(project):
    assert exercise_fits_world(*load(project, _exercise(WANTED))) is None
    assert "needs the alerts console" in exercise_fits_world(*load(project, _exercise(WANTED, tools=("siem",))))
    write_world(project, alerts=PLAIN)
    assert "rules_set" in exercise_fits_world(*load(project, _exercise(WANTED)))
    assert "rules_unchanged" in exercise_fits_world(*load(project, _exercise({"rules_unchanged": [RULE]})))


def test_a_follow_up_may_wait_on_a_rule_setting_and_a_rule_that_cannot_be_tuned_stops_the_world_loading(project):
    alerts = copy.deepcopy(TUNED_ALERTS)
    alerts["followups"] = [{"when": {"met": {"rules_set": WANTED["rules_set"]}},
                            "event": {"time": "2026-12-30T09:00:00Z", "text": "The lead agreed with the setting."}}]
    write_world(project, alerts=alerts)
    s = start(project, _exercise(WANTED))
    s.submit("yes")
    s.run_tool("alerts", SET)
    s.submit("done")
    assert "The lead agreed with the setting." in s.run_tool("alerts", "show events").text
    alerts["followups"][0]["when"] = {"met": {"rules_unchanged": ["Large upload"]}}
    write_world(project, alerts=alerts)
    with pytest.raises(ValueError, match="alerts: .*rules_unchanged"):
        World.load(project / "data" / "worlds" / "w")


def test_a_malformed_tuning_part_stops_the_world_loading(project):
    bad = copy.deepcopy(TUNED_ALERTS)
    bad["tuning"][0]["setting"]["number"] = 0
    write_world(project, alerts=bad)
    with pytest.raises(ValueError, match="^alerts:"):
        World.load(project / "data" / "worlds" / "w")


@pytest.mark.parametrize("mode", ["graded", "practice"])
def test_set_rule_is_refused_in_detect_accepted_in_defend_and_fixed_at_verify(project, mode):
    s = start(project, _exercise(WANTED, mode=mode))
    assert s.step.phase == "detect"
    assert s.run_tool("alerts", "show history " + RULE).ok and s.run_tool("alerts", "show setting " + RULE).ok
    assert s.run_tool("alerts", f"try rule {RULE} counting {ACCOUNTS} at 5").ok
    assert s.run_tool("alerts", "escalate AL-101").ok  # the analyst's own record is open from the first step
    refused = s.run_tool("alerts", SET)
    assert not refused.ok and refused.text == SETTINGS_LOCKED and "Defend" in refused.text
    assert s.world.check_state(WANTED) == {"rules_set": False, "rules_unchanged": True}
    s.submit("yes")
    assert s.step.phase == "defend"
    if mode == "practice":  # a walk-through says what is still open
        early = s.submit("done")
        assert not early.accepted and STATE_CHECK_LABELS["rules_set"] in early.message
    done = s.run_tool("alerts", SET)
    assert done.ok and done.delta == {"rule": RULE, "measure": ACCOUNTS, "number": 5}
    assert "Over the next four weeks" not in s.run_tool("alerts", "show events").text
    result = s.submit("done")
    assert result.accepted and result.evidence == {"rules_set": True, "rules_unchanged": True}
    assert s.step.phase == "verify"
    events = s.run_tool("alerts", "show events").text
    assert f"'{RULE}' (counting {ACCOUNTS}, at 5) raised 2 alerts. 2 had an incident opened." in events
    late = s.run_tool("alerts", f"set rule {RULE} at 9")
    assert not late.ok and late.text == ACTED_ON
    assert s.run_tool("alerts", f"try rule {RULE} at 9").ok
    assert s.world.snapshot()["rule_settings"][0]["now"] == f"counting {ACCOUNTS} at 5"


def test_a_student_who_changes_a_rule_that_should_be_left_alone_fails_that_check(project):
    s = start(project, _exercise(WANTED))
    s.submit("yes")
    s.run_tool("alerts", f"set rule {ODD} at 9")
    assert s.submit("done").evidence == {"rules_set": False, "rules_unchanged": False}


def test_with_no_defend_phase_the_refusal_does_not_promise_one(project):
    s = start(project, _exercise(phases=("detect", "investigate")))
    refused = s.run_tool("alerts", SET)
    assert not refused.ok and refused.text == MSG_NO_FIX and "Defend" not in refused.text
    assert s.run_tool("alerts", f"try rule {RULE} at 5").ok and s.run_tool("alerts", "escalate AL-101").ok
    assert s.world.check_state({"rules_unchanged": [RULE]}) == {"rules_unchanged": True}
    logged = [e for e in read_session(s.log.path) if e["type"] == "tool_command"]
    assert logged[0]["ok"] is False and logged[0]["error"] == MSG_NO_FIX


def test_a_world_without_tuning_has_no_new_snapshot_key_and_answers_the_new_commands_with_an_error(project):
    tuned = World.load(project / "data" / "worlds" / "w").snapshot()
    assert NEW_KEYS <= set(tuned) and tuned["rule_trials"] == [] and len(tuned["rule_settings"]) == 2
    write_world(project, alerts=PLAIN)
    s = start(project, _exercise())
    assert set(s.world.snapshot()) == {"blocked_ips", "disabled_accounts", "active_sessions", "alert_decisions"}
    for command in ("show history " + RULE, f"try rule {RULE} at 5", SET):
        out = s.run_tool("alerts", command)
        assert not out.ok and out.text == NOT_TUNABLE
    s.submit("yes")
    assert s.run_tool("alerts", SET).text == NOT_TUNABLE
    assert not NEW_KEYS & set(s.world.snapshot())
    write_world(project)
    assert not NEW_KEYS & set(World.load(project / "data" / "worlds" / "w").snapshot())


def test_instructor_review_gets_the_settings_and_every_setting_tried(project):
    s = start(project, _exercise(WANTED))
    s.run_tool("alerts", f"try rule {RULE} at 20")
    s.run_tool("alerts", f"try rule {RULE} counting {ACCOUNTS} at 5")
    s.submit("yes")
    s.run_tool("alerts", SET)
    s.submit("done")
    steps = step_evidence(read_session(s.log.path), s.exercise)
    assert steps["s1"].state_tables["Rule settings"][0] == {
        "rule": RULE, "started": "counting failed sign-ins at 10", "now": "counting failed sign-ins at 10"}
    assert steps["s2"].state_tables["Rule settings"][0]["now"] == f"counting {ACCOUNTS} at 5"
    assert steps["s2"].state_tables["Settings tried"] == [
        {"rule": RULE, "measure": FAILED, "number": 20, "raised": 2, "incidents": 2, "no_incident": 0, "missed": 1},
        {"rule": RULE, "measure": ACCOUNTS, "number": 5, "raised": 3, "incidents": 3, "no_incident": 0, "missed": 0}]
    assert "Alert decisions" not in steps["s2"].state_tables  # nothing was decided, so there is nothing to show


def test_a_replay_can_try_and_set_a_rule(project, tmp_path):
    load(project, _exercise(WANTED))
    script = {"exercise_id": "ex", "actions": [
        {"do": "alerts", "text": f"try rule {RULE} at 20"}, {"do": "alerts", "text": SET}, {"do": "submit", "text": "yes"},
        {"do": "alerts", "text": SET}, {"do": "submit", "text": "done"}, {"do": "alerts", "text": "show events"}]}
    log = read_session(run_replay(script, project, TutorAgent(lambda m: "Hm?", lambda q: []), tmp_path / "a"))
    assert [e["ok"] for e in log if e["type"] == "tool_command"] == [True, False, True, True]
    assert next(e for e in log if e["type"] == "submission" and e["step_id"] == "s2")["evidence"] == {
        "rules_set": True, "rules_unchanged": True}


def test_the_old_careful_replay_logs_exactly_what_it_logged_before_rule_tuning(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "alert_queue_careful.json")
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the SIEM say?", lambda q: []), tmp_path))
    kept = [{k: e.get(k) for k in REPLAY_FIELDS} for e in logged if e["type"] in ("tool_command", "submission")]
    digest = hashlib.sha256(json.dumps(kept, sort_keys=True).encode("utf-8")).hexdigest()
    assert (len(kept), digest) == OLD_REPLAY
    assert not any(NEW_KEYS & set(e["world_snapshot"]) for e in logged if e["type"] == "submission")
    exercise = load_exercise(ROOT / "data" / "exercises" / f"{script['exercise_id']}.json")
    tables = [title for step in step_evidence(logged, exercise).values() for title in step.state_tables]
    assert "Alert decisions" in tables and "Rule settings" not in tables and "Settings tried" not in tables
