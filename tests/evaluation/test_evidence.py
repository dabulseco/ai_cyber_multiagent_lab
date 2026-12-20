from eval_helpers import load

from core.evaluation.evidence import MAX_ANSWER_CHARS, MAX_COMMANDS, criterion_evidence, step_evidence
from core.lab.session_log import read_bundle


def by_step(evidence):
    return {s.step_id: s for steps in evidence.values() for s in steps}


def test_evidence_is_grouped_by_rubric_criterion_in_step_order(play):
    ev = criterion_evidence(read_bundle(play()).events, load())
    assert list(ev) == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert [s.step_id for s in ev["c_detect"]] == ["s1_orient", "s2_detect"]
    assert all(s.reached for steps in ev.values() for s in steps)


def test_attempts_help_and_commands_are_recorded_per_step(play):
    steps = by_step(criterion_evidence(read_bundle(play()).events, load()))
    assert steps["s1_orient"].attempts == [
        {"answer": "web only", "accepted": False}, {"answer": "web vpn auth fileshare", "accepted": True}]
    s2 = steps["s2_detect"]
    assert (s2.help_requests, s2.commands_run, s2.revealed) == (1, 1, False)
    assert s2.commands[0] == {"tool": "siem", "command": "search index=* | head 5", "error": None, "total": 5, "output": ""}
    assert s2.expected_answer.startswith("The anomalous login came from")
    assert s2.seconds is not None and s2.seconds >= 0


def test_containment_checks_are_carried_as_evidence(play):
    full = by_step(criterion_evidence(read_bundle(play()).events, load()))["s5_contain"]
    assert full.state_evidence and all(full.state_evidence.values())
    assert [c["tool"] for c in full.commands] == ["response"] * 3


def test_partial_containment_shows_what_was_missed(play):
    part = by_step(criterion_evidence(read_bundle(play(contain=False)).events, load()))["s5_contain"]
    assert part.state_evidence["blocked_ips_include"] is True and part.state_evidence["accounts_disabled"] is False


def test_steps_never_reached_have_no_evidence(play):
    ev = criterion_evidence(read_bundle(play(stop_after="s2_detect")).events, load())
    assert all(not s.reached and not s.attempts and s.seconds is None for s in ev["c_contain"] + ev["c_verify"])
    assert ev["c_evidence"][0].reached and not ev["c_evidence"][0].attempts      # posed, not answered


def _events(n_queries, answer):
    events = [{"seq": 1, "ts": "2026-11-28T10:00:00", "type": "prompt_posed", "step_id": "s1_orient"}]
    for i in range(n_queries):
        events.append({"seq": 2 + i, "ts": "2026-11-28T10:00:05", "type": "tool_command", "tool": "siem",
                       "step_id": "s1_orient", "command": f"search q{i}", "error": None, "total": i})
    events.append({"seq": 900, "ts": "2026-11-28T10:01:30", "type": "submission", "step_id": "s1_orient",
                   "answer": answer, "accepted": True, "evidence": {}})
    return events


def test_long_sessions_are_capped_and_time_is_measured():
    s1 = by_step(criterion_evidence(_events(100, "y" * 5000), load()))["s1_orient"]
    assert len(s1.commands) == MAX_COMMANDS == 80 and s1.commands_run == 100
    assert s1.commands[-1]["command"] == "search q99"
    assert len(s1.attempts[0]["answer"]) == MAX_ANSWER_CHARS == 2000
    assert s1.seconds == 90


def test_reveal_and_outage_turns_are_told_apart():
    events = _events(0, "web") + [
        {"seq": 5, "type": "tutor_turn", "step_id": "s1_orient", "level": 2, "source": "model"},
        {"seq": 6, "type": "tutor_turn", "step_id": "s1_orient", "level": 0, "source": "error"},
        {"seq": 7, "type": "tutor_turn", "step_id": "s1_orient", "level": 5, "source": "reveal"},
    ]
    s1 = by_step(criterion_evidence(events, load()))["s1_orient"]
    assert (s1.help_requests, s1.highest_level, s1.revealed) == (2, 5, True)


def _snapshot_events(step_id, snapshot):
    return [{"seq": 1, "ts": "2026-12-19T10:00:00", "type": "prompt_posed", "step_id": step_id},
            {"seq": 2, "ts": "2026-12-19T10:01:00", "type": "submission", "step_id": step_id, "answer": "done", "accepted": True,
             "evidence": {}, "world_snapshot": snapshot}]


def test_rule_settings_and_settings_tried_are_shown_for_an_alert_queue_exercise():
    trial = {"rule": "Many failed sign-ins", "measure": "failed sign-ins", "number": 12, "raised": 4, "incidents": 2,
             "no_incident": 2, "missed": 1}
    snapshot = {
        "alert_decisions": [],
        "rule_settings": [{"rule": "Many failed sign-ins", "started": "counting failed sign-ins at 10",
                           "now": "counting different accounts tried at 5"}],
        "rule_trials": [dict(trial, number=n) for n in range(1, 201)],
    }
    exercise = load("alert_queue_morning")
    first = exercise.steps[0].id
    tables = step_evidence(_snapshot_events(first, snapshot), exercise)[first].state_tables
    assert list(tables) == ["Rule settings", "Settings tried"]  # no decisions yet, so that table is left out
    assert tables["Rule settings"] == snapshot["rule_settings"]
    assert len(tables["Settings tried"]) == 200 and tables["Settings tried"][11] == trial  # every trial, in order
    # A session file written before rule tuning has neither key, and an exercise without the alert queue shows neither table.
    old = step_evidence(_snapshot_events(first, {"alert_decisions": [{"alert": "A-106", "decision": "escalated"}]}), exercise)
    assert list(old[first].state_tables) == ["Alert decisions"]
    assert step_evidence(_snapshot_events("s1_orient", snapshot), load())["s1_orient"].state_tables == {}
    assert step_evidence(_snapshot_events(first, {"rule_trials": "x", "rule_settings": [5, None]}), exercise)[first].state_tables == {}


def _apps_exercise(tmp_path):
    import json

    from core.lab.exercise import load_exercise
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    data = {"id": "apps_ex", "title": "Apps", "track": "cyber", "tool": "apps", "scenario_id": "x", "world": "w", "tools": ["apps", "siem"],
            "steps": [{"id": "a1", "phase": "defend", "prompt": "What?", "response_type": "fact", "criterion_id": None}],
            "rubric": {"criteria": []}, "answer_key": {"a1": key}}
    path = tmp_path / "apps_ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path)


def test_marked_sign_ins_app_settings_and_preserved_records_are_shown_for_a_connected_apps_exercise(tmp_path):
    snapshot = {
        "app_marks": [{"signin": "S-103", "mark": "outside", "reason": "An address it never used."}],
        "app_settings": [{"app": "LoadPlan", "state": "on", "permissions": ["read the job calendar", "read the shared drive"],
                          "keys": ["k1 (replaced)", "k2 (removed)"], "restricted_to": "198.51.100.0/28"},
                         {"app": "OldPoll", "state": "off", "permissions": [], "keys": [], "restricted_to": ""}],
        "app_preserved": [{"app": "LoadPlan"}],
    }
    exercise = _apps_exercise(tmp_path)
    tables = step_evidence(_snapshot_events("a1", snapshot), exercise)["a1"].state_tables
    assert list(tables) == ["Marked sign-ins", "App settings", "Preserved records"]
    assert tables["Marked sign-ins"] == snapshot["app_marks"] and tables["Preserved records"] == snapshot["app_preserved"]
    assert tables["App settings"][0] == {"app": "LoadPlan", "state": "on", "permissions": "['read the job calendar', 'read the shared drive']",
                                         "keys": "['k1 (replaced)', 'k2 (removed)']", "restricted_to": "198.51.100.0/28"}
    assert len(tables["App settings"]) == 2
    # Before anything is marked or preserved only the settings are shown.
    early = step_evidence(_snapshot_events("a1", dict(snapshot, app_marks=[], app_preserved=[])), exercise)["a1"].state_tables
    assert list(early) == ["App settings"]
    # A session file written before the console has none of the keys, and an exercise without the console shows none of the tables.
    assert step_evidence(_snapshot_events("a1", {"blocked_ips": []}), exercise)["a1"].state_tables == {}
    assert step_evidence(_snapshot_events("s1_orient", snapshot), load())["s1_orient"].state_tables == {}
    assert step_evidence(_snapshot_events("a1", {"app_marks": "x", "app_settings": [5, None], "app_preserved": None}),
                         exercise)["a1"].state_tables == {}


def test_groups_payments_and_payees_are_shown_for_a_payments_console_exercise(tmp_path):
    import json

    from core.lab.exercise import load_exercise
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    data = {"id": "pay_ex", "title": "Payments", "track": "cyber", "tool": "payments", "scenario_id": "x", "world": "w",
            "tools": ["payments", "siem"],
            "steps": [{"id": "p1", "phase": "defend", "prompt": "What?", "response_type": "fact", "criterion_id": None}],
            "rubric": {"criteria": []}, "answer_key": {"p1": key}}
    path = tmp_path / "pay_ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    exercise = load_exercise(path)
    snapshot = {
        "payment_groups": [{"group": "G-1", "changes": ["C-1", "C-3"]}],
        "payment_holds": [{"payment": "P-2", "payee": "R-2", "state": "held"}, {"payment": "P-4", "payee": "R-4", "state": "released"}],
        "payee_changes": [{"payee": "R-1", "restored": True, "locked": True, "contacted": ["phone on file", "email on file"]},
                          {"payee": "R-2", "restored": False, "locked": False, "contacted": ["phone on file"]}],
    }
    tables = step_evidence(_snapshot_events("p1", snapshot), exercise)["p1"].state_tables
    assert list(tables) == ["Groups", "Payments", "Payees"]
    assert tables["Groups"] == [{"group": "G-1", "changes": "['C-1', 'C-3']"}] and tables["Payments"] == snapshot["payment_holds"]
    assert tables["Payees"][0] == {"payee": "R-1", "restored": True, "locked": True, "contacted": "['phone on file', 'email on file']"}
    assert len(tables["Payees"]) == 2
    # Before anything is held and before any payee is touched only the groups are shown.
    early = step_evidence(_snapshot_events("p1", dict(snapshot, payment_holds=[], payee_changes=[])), exercise)["p1"].state_tables
    assert list(early) == ["Groups"]
    # A session file written before the console has none of the keys, and an exercise without the console shows none of the tables.
    assert step_evidence(_snapshot_events("p1", {"blocked_ips": []}), exercise)["p1"].state_tables == {}
    assert step_evidence(_snapshot_events("s1_orient", snapshot), load())["s1_orient"].state_tables == {}
    assert step_evidence(_snapshot_events("p1", {"payment_groups": "x", "payment_holds": [5, None], "payee_changes": None}),
                         exercise)["p1"].state_tables == {}
