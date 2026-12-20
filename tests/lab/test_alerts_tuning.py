"""Tuning a detection rule in the alert queue: its history, trying a setting, changing it, and what Verify then shows."""
import copy

import pytest
from test_alerts import SPEC as PLAIN_SPEC

from core.lab.alerts import (ACTED_ON, CHECKS, HELP_TEXT, LOCKED, MAX_TRIALS, NOT_TUNABLE, SETTINGS_LOCKED, TUNING_CHECKS,
                             AlertQueue, run_alerts)

RULE = "Many failed sign-ins"
ODD = "Sign-ins at night counting twice"  # a name that holds both separators
FAILED, ACCOUNTS = "failed sign-ins", "different accounts tried"
FALSE_ALARM = "The help desk rings the member, about ten minutes."
MISSED = "An account is used by a stranger until someone notices"  # no full stop: the engine ends the sentence


def _past(eid, time, entity, failed, accounts, incident, closed):
    return {"id": eid, "time": time, "entity": entity, "values": {FAILED: failed, ACCOUNTS: accounts},
            "incident": incident, "closed": closed}


#          id      failed  accounts  incident
HISTORY = [
    _past("H-01", "2026-11-03T08:00:00Z", "10.0.0.11", 14, 1, False, "Closed: a member forgot a new password."),
    _past("H-02", "2026-11-04T08:00:00Z", "10.0.0.12", 12, 1, False, "Closed: caps lock."),
    _past("H-03", "2026-11-05T08:00:00Z", "198.51.100.7", 30, 9, True, "Incident opened: many accounts tried from outside."),
    _past("H-04", "2026-11-06T08:00:00Z", "198.51.100.8", 8, 6, True, "No alert. Found two days later when a member rang."),
    _past("H-05", "2026-11-07T08:00:00Z", "10.0.0.13", 5, 1, False, "No alert."),
    _past("H-06", "2026-11-08T08:00:00Z", "10.0.0.14", 11, 2, False, "Closed: a shared tablet at the desk."),
    _past("H-07", "2026-11-09T08:00:00Z", "203.0.113.20", 25, 12, True, "Incident opened: password guessing."),
    _past("H-08", "2026-11-10T08:00:00Z", "10.0.0.15", 3, 1, False, "No alert."),
]
NEXT = [
    _past("N-01", "2026-12-03T08:00:00Z", "10.0.0.21", 16, 1, False, "Closed: a member forgot a password."),
    _past("N-02", "2026-12-04T08:00:00Z", "198.51.100.99", 9, 7, True, "Found nine days later in a monthly review."),
    _past("N-03", "2026-12-05T08:00:00Z", "203.0.113.77", 40, 15, True, "Incident opened: password guessing"),
    _past("N-04", "2026-12-06T08:00:00Z", "10.0.0.22", 10, 1, False, "Closed: caps lock."),
    _past("N-05", "2026-12-07T08:00:00Z", "10.0.0.23", 2, 1, False, "No alert."),
]
ENTRY = {
    "rule": RULE, "measures": [FAILED, ACCOUNTS], "setting": {"measure": FAILED, "number": 10},
    "costs": {"false alarm": FALSE_ALARM, "missed incident": MISSED},
    "review_time": "2026-12-29T09:00:00Z", "review_period": "the next four weeks",
    "history": HISTORY, "next": NEXT,
}
ODD_ENTRY = {
    "rule": ODD, "measures": ["sign-ins"], "setting": {"measure": "sign-ins", "number": 3},
    "costs": {"false alarm": "A guard checks the door.", "missed incident": "Nobody looks."},
    "review_time": "2026-12-29T10:00:00Z", "review_period": "the next four weeks",
    "history": [{"id": "O-1", "time": "2026-11-03T02:00:00Z", "entity": "night desk", "values": {"sign-ins": 4},
                 "incident": False, "closed": "Closed: the night shift."}],
}
SPEC = copy.deepcopy(PLAIN_SPEC)
SPEC["rules"].append({"name": ODD, "about": "sign-ins outside working hours", "counts": "sign-ins", "window": "one night",
                      "threshold": "3 or more"})
SPEC["followups"] = []
SPEC["tuning"] = [ENTRY, ODD_ENTRY]

FOUR = ("Alerts it would have raised: {}\n  with an incident opened: {}\n  with no incident: {}\n"
        "Incidents it would not have alerted on: {}")


@pytest.fixture
def q():
    return AlertQueue.from_spec(copy.deepcopy(SPEC))


@pytest.fixture
def plain():
    return AlertQueue.from_spec(copy.deepcopy(PLAIN_SPEC))


def run(q, text, **kw):
    return run_alerts(text, q, **kw)


def entry(**change):
    spec = copy.deepcopy(SPEC)
    spec["tuning"] = [{**copy.deepcopy(ENTRY), **change}]
    return spec


def event(**change):
    return entry(history=[{**copy.deepcopy(HISTORY[0]), **change}], next=[])


def without(part):
    return entry(**{}) | {"tuning": [{k: v for k, v in copy.deepcopy(ENTRY).items() if k != part}]}


# ---- loading -------------------------------------------------------------------------------------

def test_a_world_without_tuning_loads_with_none(plain):
    assert plain.tuning == [] and plain.trials == []
    assert AlertQueue.from_spec({**copy.deepcopy(PLAIN_SPEC), "tuning": []}).tuning == []


def test_a_world_with_tuning_loads_it(q):
    assert [t.rule for t in q.tuning] == [RULE, ODD]
    first = q.tuning[0]
    assert (first.measure, first.number, first.measures) == (FAILED, 10, [FAILED, ACCOUNTS])
    assert len(first.history) == 8 and len(first.next) == 5 and q.tuning[1].next == []


@pytest.mark.parametrize("spec", [
    {**copy.deepcopy(SPEC), "tuning": "x"}, {**copy.deepcopy(SPEC), "tuning": {}}, {**copy.deepcopy(SPEC), "tuning": ["x"]},
    {**copy.deepcopy(SPEC), "tuning": [ENTRY, ENTRY]},
    entry(rule="No such rule"), entry(rule=5),
    entry(measures=[]), entry(measures="failed sign-ins"), entry(measures=[FAILED, ACCOUNTS, "a", "b", "c"]),
    entry(measures=[FAILED, "x" * 41]), entry(measures=[FAILED, "FAILED SIGN-INS"]), entry(measures=[FAILED, ""]),
    entry(measures=[FAILED, 5]), entry(measures=[FAILED, "sign-ins counting twice"]), entry(measures=[FAILED, " padded "]),
    entry(setting=None), entry(setting={"measure": "bytes", "number": 10}), entry(setting={"measure": FAILED}),
    entry(setting={"measure": FAILED, "number": 0}), entry(setting={"measure": FAILED, "number": 1_000_001}),
    entry(setting={"measure": FAILED, "number": 2.5}), entry(setting={"measure": FAILED, "number": "10"}),
    entry(setting={"measure": FAILED, "number": True}),
    entry(costs=None), entry(costs={"false alarm": "x"}), entry(costs={"false alarm": "x", "missed incident": ""}),
    entry(costs={"false alarm": 5, "missed incident": "x"}),
    entry(review_time="next month"), without("review_time"), entry(review_period=""), without("review_period"),
    entry(history=[]), entry(history="x"), without("history"), entry(next="x"),
    entry(history=[dict(HISTORY[0], id=f"H-{i}") for i in range(81)]),
    entry(next=[dict(HISTORY[0], id=f"N-{i}") for i in range(81)]),
    entry(history=HISTORY + [dict(HISTORY[0], id="h-01")]),
    entry(next=NEXT + [dict(HISTORY[0])]),  # an id may not be used in both lists
    event(id="H 1"), event(id=""), event(id=5), event(time="yesterday"), event(entity=""),
    event(values=None), event(values={FAILED: 14}), event(values={FAILED: 14, ACCOUNTS: 1, "bytes": 3}),
    event(values={FAILED: 14, ACCOUNTS: -1}), event(values={FAILED: 14, ACCOUNTS: 1.5}),
    event(values={FAILED: 14, ACCOUNTS: "1"}), event(values={FAILED: 14, ACCOUNTS: 1_000_001}),
    event(values={FAILED: 14, ACCOUNTS: True}),
    event(incident="no"), event(incident=0), event(incident=None), event(closed=""), event(closed=5), event(closed="x" * 161),
    entry(history=["x"]),
])
def test_a_malformed_tuning_part_is_refused(spec):
    with pytest.raises(ValueError, match="^alerts:"):
        AlertQueue.from_spec(spec)


def test_the_limits_are_accepted_at_their_edge():
    wide = entry(
        measures=[FAILED, ACCOUNTS, "c", "m" * 40], setting={"measure": "FAILED sign-ins", "number": 1_000_000},
        history=[{**HISTORY[0], "id": f"H-{i}", "values": {FAILED: 0, ACCOUNTS: 1_000_000, "c": 1, "m" * 40: 2}, "closed": "x" * 160}
                 for i in range(80)],
        next=[{**HISTORY[0], "id": f"N-{i}", "values": {FAILED: 0, ACCOUNTS: 0, "c": 1, "m" * 40: 2}} for i in range(80)])
    t = AlertQueue.from_spec(wide).tuning[0]
    assert (t.measure, t.number, len(t.history), len(t.next)) == (FAILED, 1_000_000, 80, 80)
    ten = copy.deepcopy(SPEC)
    ten["rules"] = [dict(SPEC["rules"][0], name=f"r{i}") for i in range(10)]
    ten["alerts"] = [dict(SPEC["alerts"][0], rule="r0")]
    ten["tuning"] = [dict(ODD_ENTRY, rule=f"r{i}") for i in range(10)]
    assert len(AlertQueue.from_spec(ten).tuning) == 10
    ten["rules"].append(dict(SPEC["rules"][0], name="r10"))
    ten["tuning"].append(dict(ODD_ENTRY, rule="r10"))
    with pytest.raises(ValueError, match="^alerts:"):
        AlertQueue.from_spec(ten)


# ---- reading -------------------------------------------------------------------------------------

def test_help_lists_the_new_commands_only_where_a_rule_can_be_tuned(q, plain):
    out = run(q, "help")
    assert out.ok
    for word in ("show history", "show setting", "try rule", "set rule", "counting", "show queue", "escalate"):
        assert word in out.text
    assert run(plain, "help").text == HELP_TEXT
    assert "try rule" not in HELP_TEXT and "set rule" not in HELP_TEXT


def test_show_history_is_a_table_of_the_month_with_how_each_was_closed(q):
    out = run(q, "show history many FAILED sign-ins")
    assert out.ok and out.count == 8
    lines = out.text.splitlines()
    header = next(i for i, line in enumerate(lines) if line.startswith("ID"))
    assert lines[header].split("  ")[0] == "ID"
    for column in ("TIME", "ENTITY", "FAILED SIGN-INS", "DIFFERENT ACCOUNTS TRIED", "ALERTED", "INCIDENT", "CLOSED AS"):
        assert column in lines[header]
    rows = {line.split()[0]: line for line in lines[header + 1:]}
    assert list(rows) == [f"H-0{i}" for i in range(1, 9)]
    assert rows["H-01"].split()[1:7] == ["2026-11-03T08:00:00Z", "10.0.0.11", "14", "1", "yes", "no"]
    assert rows["H-01"].endswith("Closed: a member forgot a new password.")
    assert rows["H-03"].split()[3:7] == ["30", "9", "yes", "yes"]
    assert rows["H-04"].split()[3:7] == ["8", "6", "no", "yes"]
    assert rows["H-08"].split()[3:7] == ["3", "1", "no", "no"]


def test_the_history_keeps_the_setting_the_world_started_with(q):
    before = run(q, "show history " + RULE).text
    assert run(q, f"set rule {RULE} counting {ACCOUNTS} at 5").ok
    assert run(q, "show history " + RULE).text == before


def test_show_history_has_no_ratio_and_never_names_precision_or_recall(q):
    for command in ("show history " + RULE, "show setting " + RULE, f"try rule {RULE} at 12", "help"):
        text = run(q, command).text.lower()
        assert "%" not in text and "precision" not in text and "recall" not in text and "ratio" not in text


def test_show_setting_says_what_it_counts_and_what_each_mistake_costs(q):
    out = run(q, "show setting " + RULE)
    assert out.ok and out.count == 1
    assert FAILED in out.text and "10" in out.text and ACCOUNTS in out.text
    assert FALSE_ALARM in out.text and MISSED in out.text
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    after = run(q, "show setting " + RULE).text
    assert f"Counts now:   {ACCOUNTS}" in after and "5" in after
    assert "nothing else" in run(q, "show setting " + ODD).text


def test_show_rule_gives_the_setting_in_force_for_a_rule_that_can_be_tuned(q, plain):
    assert run(q, "show rule Large upload").text == run(plain, "show rule Large upload").text
    assert run(plain, "show rule " + RULE).text.count("\n") == 4
    assert "counting failed sign-ins at 10" in run(q, "show rule " + RULE).text
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    assert f"counting {ACCOUNTS} at 5" in run(q, "show rule " + RULE).text


@pytest.mark.parametrize("command,counts", [
    (f"try rule {RULE} at 10", (5, 2, 3, 1)),
    (f"try rule {RULE} counting {FAILED} at 10", (5, 2, 3, 1)),
    (f"try rule {RULE} counting {ACCOUNTS} at 5", (3, 3, 0, 0)),
    (f"try rule {RULE} at 20", (2, 2, 0, 1)),
    (f"try rule {RULE} at 1", (8, 3, 5, 0)),
    (f"try rule {RULE} at 1000000", (0, 0, 0, 3)),
    (f"TRY RULE  many failed SIGN-INS   COUNTING  Different Accounts Tried  AT  6", (3, 3, 0, 0)),
])
def test_try_rule_prints_exactly_four_counts(q, command, counts):
    out = run(q, command)
    assert out.ok and out.text == FOUR.format(*counts) and out.delta == {}


def test_try_rule_changes_nothing_and_is_kept_for_the_instructor(q):
    start = q.tuning_snapshot()["settings"]
    run(q, f"try rule {RULE} counting {ACCOUNTS} at 5")
    run(q, f"try rule {RULE} at 20")
    snap = q.tuning_snapshot()
    assert snap["settings"] == start == [
        {"rule": RULE, "started": "counting failed sign-ins at 10", "now": "counting failed sign-ins at 10"},
        {"rule": ODD, "started": "counting sign-ins at 3", "now": "counting sign-ins at 3"}]
    assert snap["trials"] == [
        {"rule": RULE, "measure": ACCOUNTS, "number": 5, "raised": 3, "incidents": 3, "no_incident": 0, "missed": 0},
        {"rule": RULE, "measure": FAILED, "number": 20, "raised": 2, "incidents": 2, "no_incident": 0, "missed": 1}]
    assert q.check("rules_unchanged", [RULE, ODD]) is True


def test_the_two_hundred_and_first_trial_still_prints_its_counts_and_is_not_kept(q):
    for number in range(1, MAX_TRIALS + 1):
        assert run(q, f"try rule {RULE} at {number}").ok
    out = run(q, f"try rule {RULE} at 20")
    assert out.ok and out.text == FOUR.format(2, 2, 0, 1)
    assert len(q.trials) == len(q.tuning_snapshot()["trials"]) == MAX_TRIALS == 200
    assert q.trials[-1]["number"] == 200


def test_trying_works_in_every_phase_and_after_the_follow_ups(q):
    assert run(q, f"try rule {RULE} at 12", changes_allowed=False, settings_allowed=False).ok
    assert run(q, "show history " + RULE, changes_allowed=False, settings_allowed=False).ok
    q.reveal_followups(lambda name, value: False)
    assert run(q, f"try rule {RULE} at 12").ok and run(q, "show setting " + RULE).ok


# ---- a name that holds the separators ----------------------------------------------------------------

def test_a_rule_whose_name_holds_at_and_counting_uses_the_last_separators(q):
    assert run(q, "show history " + ODD).count == 1
    assert run(q, f"try rule {ODD} at 3").text == FOUR.format(1, 0, 1, 0)
    assert run(q, f"try rule {ODD} counting sign-ins at 5").text == FOUR.format(0, 0, 0, 0)
    out = run(q, f"set rule {ODD.upper()} counting SIGN-INS at 4")
    assert out.ok and out.delta == {"rule": ODD, "measure": "sign-ins", "number": 4}


# ---- mistakes ------------------------------------------------------------------------------------

@pytest.mark.parametrize("verb", ["try", "set"])
@pytest.mark.parametrize("tail", [
    "", " " + RULE, f" {RULE} at", f" {RULE} at at 5", f" {RULE} at -3", f" {RULE} at 5.5", f" {RULE} at 0",
    f" {RULE} at 1000001", f" {RULE} at 99999999999999999999", f" {RULE} at five", f" {RULE} at 5 6", f" {RULE} at ٥",
    f" {RULE} counting bytes at 5", f" {RULE} counting at 5", f" {RULE} counting  at 5", " at 5", " counting at 5",
    " Large upload at 5", " No such rule at 5", f" {RULE} at 1e3", f" {RULE} at +5", f" {RULE} at 0x10",
    " " + "r" * 900 + " at 5", " " + "r" * 880 + " at 5", f" {RULE} counting {'m' * 800} at 5", " \x00\x1b[31m at 5",
])
def test_a_mistake_is_an_error_line_and_changes_nothing(q, verb, tail):
    out = run(q, f"{verb} rule{tail}")
    assert not out.ok and out.text.startswith("Error:") and "\n" not in out.text and len(out.text) <= 400
    assert out.delta == {} and q.trials == [] and q.check("rules_unchanged", [RULE, ODD]) is True


@pytest.mark.parametrize("command", ["show history", "show setting", "show history Large upload", "show setting nope",
                                     "show history " + "x" * 880, "try rule Large upload at 5", "set rule nope at 5"])
def test_a_rule_that_cannot_be_tuned_says_so(q, command):
    out = run(q, command)
    assert not out.ok and out.text == NOT_TUNABLE == NEW_NOT_TUNABLE


@pytest.mark.parametrize("command", ["show history " + RULE, "show setting " + RULE, f"try rule {RULE} at 5",
                                     f"set rule {RULE} at 5", "show history", "try rule", "set rule"])
def test_a_world_without_tuning_answers_the_new_commands_with_an_error_line(plain, command):
    before = plain.snapshot()
    out = run(plain, command)
    assert not out.ok and out.text == NOT_TUNABLE and out.delta == {}
    assert plain.snapshot() == before and plain.tuning_snapshot() == {"settings": [], "trials": []}


def test_a_rule_name_with_no_number_gets_the_usage_line_and_other_words_stay_unknown(q, plain):
    for verb in ("try", "set"):
        assert run(q, f"{verb} rule {ODD}").text == f"Error: Usage: {verb} rule <rule> [counting <measure>] at <number>"
        for queue in (q, plain):
            assert run(queue, f"{verb} harder at 5").text == run(queue, "nonsense").text
            assert run(queue, verb).text == run(queue, "nonsense").text


def test_a_measure_the_rule_cannot_count_names_the_ones_it_can(q):
    out = run(q, f"try rule {RULE} counting bytes at 5")
    assert not out.ok and FAILED in out.text and ACCOUNTS in out.text


def test_wrong_types_never_raise(q):
    for text in (None, 5, b"try rule", ["set rule"], "x" * 901):
        assert not run_alerts(text, q).ok


# ---- changing ------------------------------------------------------------------------------------

def test_set_rule_changes_the_setting_and_says_so_on_one_line(q):
    out = run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    assert out.ok and out.count == 1 and "\n" not in out.text and ACCOUNTS in out.text and "5" in out.text
    assert out.delta == {"rule": RULE, "measure": ACCOUNTS, "number": 5}
    assert (q.tuning[0].measure, q.tuning[0].number) == (ACCOUNTS, 5)
    kept = run(q, f"set rule {RULE} at 7")  # without counting, the measure in force stays
    assert kept.ok and kept.delta == {"rule": RULE, "measure": ACCOUNTS, "number": 7}
    assert run(q, f"try rule {RULE} at 6").text == FOUR.format(3, 3, 0, 0)  # and a trial uses it too
    assert q.tuning_snapshot()["settings"][0] == {"rule": RULE, "started": "counting failed sign-ins at 10",
                                                  "now": "counting different accounts tried at 7"}


def test_set_rule_is_refused_before_defend(q):
    out = run(q, f"set rule {RULE} at 5", settings_allowed=False)
    assert not out.ok and out.delta == {}
    assert out.text == SETTINGS_LOCKED == ("Error: rule settings are read-only until the Defend phase. "
                                           "You can use show and try now.")
    assert q.tuning[0].number == 10
    assert run(q, "escalate AL-101", settings_allowed=False).ok  # the analyst's own record is still open


def test_set_rule_is_refused_when_the_queue_is_read_only(q):
    out = run(q, f"set rule {RULE} at 5", changes_allowed=False)
    assert not out.ok and out.text == LOCKED and q.tuning[0].number == 10


def test_set_rule_is_refused_once_the_follow_ups_are_in(q):
    q.reveal_followups(lambda name, value: False)
    out = run(q, f"set rule {RULE} at 5")
    assert not out.ok and out.text == ACTED_ON and q.tuning[0].number == 10


def test_the_old_way_of_calling_still_works(q):
    assert run_alerts("show queue", q).ok and run_alerts("show queue", q, False).ok
    assert run_alerts(f"set rule {RULE} at 5", q, True).ok


# ---- checks --------------------------------------------------------------------------------------

def test_the_old_checks_keep_their_names_and_the_new_ones_have_their_own():
    assert CHECKS == ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")
    assert TUNING_CHECKS == ("rules_set", "rules_unchanged")


@pytest.mark.parametrize("name,value", [
    ("rules_set", []), ("rules_set", "x"), ("rules_set", [RULE]), ("rules_set", [[RULE, ACCOUNTS, 4]]),
    ("rules_set", [["Large upload", "bytes", 1, 5]]), ("rules_set", [[RULE, "bytes", 1, 5]]),
    ("rules_set", [[RULE, ACCOUNTS, 6, 4]]), ("rules_set", [[RULE, ACCOUNTS, 0, 4]]), ("rules_set", [[RULE, ACCOUNTS, "4", 6]]),
    ("rules_set", [[RULE, ACCOUNTS, 4, 1_000_001]]), ("rules_set", [[RULE, ACCOUNTS, 4.0, 6]]),
    ("rules_set", [[RULE, ACCOUNTS, True, 6]]), ("rules_set", [[5, ACCOUNTS, 4, 6]]), ("rules_set", [[RULE, 5, 4, 6]]),
    ("rules_set", [[RULE, ACCOUNTS, 4, 6], [RULE, "bytes", 1, 2]]),
    ("rules_unchanged", []), ("rules_unchanged", RULE), ("rules_unchanged", ["Large upload"]), ("rules_unchanged", [5]),
    ("rules_unchanged", [RULE, "nope"]), ("rules_unknown", [RULE]),
])
def test_a_check_that_cannot_be_read_is_invalid(q, name, value):
    assert q.valid_check(name, value) is False and q.check(name, value) is None


def test_the_new_checks_are_invalid_on_a_world_without_tuning(plain):
    assert plain.valid_check("rules_set", [[RULE, FAILED, 1, 20]]) is False
    assert plain.valid_check("rules_unchanged", [RULE]) is False and plain.check("rules_unchanged", [RULE]) is None
    assert plain.valid_check("alerts_not_closed", ["AL-102"]) is True


def test_rules_set_needs_the_measure_and_a_number_in_the_range(q):
    wanted = [[RULE.upper(), ACCOUNTS.upper(), 4, 6]]
    assert q.valid_check("rules_set", wanted) and q.check("rules_set", wanted) is False
    run(q, f"set rule {RULE} at 5")  # the right number on the wrong measure
    assert q.check("rules_set", wanted) is False
    for number, met in ((3, False), (4, True), (5, True), (6, True), (7, False)):
        run(q, f"set rule {RULE} counting {ACCOUNTS} at {number}")
        assert q.check("rules_set", wanted) is met
    assert q.check("rules_set", wanted + [[ODD, "sign-ins", 3, 3]]) is False
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    assert q.check("rules_set", wanted + [[ODD, "sign-ins", 3, 3]]) is True


def test_rules_unchanged_is_met_until_a_rule_is_changed_and_again_when_it_is_put_back(q):
    assert q.check("rules_unchanged", [RULE, ODD]) is True
    run(q, f"set rule {RULE} at 11")
    assert q.check("rules_unchanged", [RULE]) is False and q.check("rules_unchanged", [ODD]) is True
    assert q.check("rules_unchanged", [ODD, RULE]) is False
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 10")
    assert q.check("rules_unchanged", [RULE]) is False
    run(q, f"set rule {RULE} counting {FAILED} at 10")
    assert q.check("rules_unchanged", [RULE]) is True


# ---- Verify --------------------------------------------------------------------------------------

def _review(q, rule=RULE):
    q.reveal_followups(lambda name, value: False)
    return next(e for e in q.events if f"'{rule}'" in e["text"])


def test_verify_at_the_setting_the_world_started_with(q):
    event = _review(q)
    assert event["time"] == "2026-12-29T09:00:00Z"
    assert event["text"] == (
        "Over the next four weeks, 'Many failed sign-ins' (counting failed sign-ins, at 10) raised 3 alerts. "
        "1 had an incident opened. "
        "2 did not; each one: The help desk rings the member, about ten minutes. "
        "1 incident raised no alert; each one: An account is used by a stranger until someone notices. "
        "N-02: Found nine days later in a monthly review.")


def test_verify_when_the_student_counts_something_else(q):
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    assert _review(q)["text"] == ("Over the next four weeks, 'Many failed sign-ins' (counting different accounts tried, at 5) "
                                  "raised 2 alerts. 2 had an incident opened.")


def test_verify_when_the_number_is_set_too_high_to_alert_on_anything(q):
    run(q, f"set rule {RULE} at 50")
    assert _review(q)["text"] == (
        "Over the next four weeks, 'Many failed sign-ins' (counting failed sign-ins, at 50) raised 0 alerts. "
        "2 incidents raised no alert; each one: An account is used by a stranger until someone notices. "
        "N-02: Found nine days later in a monthly review. N-03: Incident opened: password guessing.")


def test_verify_at_a_higher_number_and_at_the_lowest(q):
    run(q, f"set rule {RULE} at 16")
    assert _review(q)["text"] == (
        "Over the next four weeks, 'Many failed sign-ins' (counting failed sign-ins, at 16) raised 2 alerts. "
        "1 had an incident opened. 1 did not; each one: The help desk rings the member, about ten minutes. "
        "1 incident raised no alert; each one: An account is used by a stranger until someone notices. "
        "N-02: Found nine days later in a monthly review.")
    again = AlertQueue.from_spec(copy.deepcopy(SPEC))
    run(again, f"set rule {RULE} at 1")
    assert _review(again)["text"].startswith(
        "Over the next four weeks, 'Many failed sign-ins' (counting failed sign-ins, at 1) raised 5 alerts. "
        "2 had an incident opened. 3 did not; each one: The help desk")
    assert "raised no alert" not in again.events[0]["text"]


def test_verify_says_so_plainly_when_no_alert_led_to_an_incident():
    q = AlertQueue.from_spec(entry(next=[NEXT[0], NEXT[3]]))
    assert _review(q)["text"] == ("Over the next four weeks, 'Many failed sign-ins' (counting failed sign-ins, at 10) raised 2 alerts. "
                                  "2 had no incident opened; each one: The help desk rings the member, about ten minutes.")


def test_every_tuned_rule_gets_one_event_once_and_a_rule_with_nothing_next_says_zero(q):
    assert q.reveal_followups(lambda name, value: False) == 2
    assert q.reveal_followups(lambda name, value: False) == 0 and len(q.events) == 2
    assert _review(q, ODD) == {"time": "2026-12-29T10:00:00Z",
                               "text": f"Over the next four weeks, '{ODD}' (counting sign-ins, at 3) raised 0 alerts."}
    shown = run(q, "show events")
    assert shown.ok and shown.count == 2 and "raised 3 alerts" in shown.text


def test_the_worlds_own_follow_ups_still_work_and_can_read_the_new_checks():
    spec = copy.deepcopy(SPEC)
    spec["followups"] = [
        {"when": {"met": {"rules_unchanged": [RULE]}}, "event": {"time": "2026-12-30T09:00:00Z", "text": "Nothing was changed."}},
        {"when": {"met": {"rules_set": [[RULE, ACCOUNTS, 4, 6]]}}, "event": {"time": "2026-12-30T09:00:00Z", "text": "Well chosen."}},
    ]
    q = AlertQueue.from_spec(spec)
    assert q.conditions() == [("rules_unchanged", [RULE]), ("rules_set", [[RULE, ACCOUNTS, 4, 6]])]
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 5")
    assert q.reveal_followups(lambda name, value: q.check(name, value) is True) == 3
    texts = [e["text"] for e in q.events]
    assert "Well chosen." in texts and "Nothing was changed." not in texts


def test_a_world_without_tuning_reveals_only_its_own_follow_ups(plain):
    assert plain.reveal_followups(lambda name, value: False) == 1  # the one that waits on a check not being met
    assert [e["text"] for e in plain.events] == ['The shift lead reopened AL-102.']


def test_a_long_list_of_missed_incidents_is_cut_short_with_a_count():
    q = AlertQueue.from_spec(entry(next=[dict(NEXT[1], id=f"N-{i:02d}") for i in range(40)]))
    text = _review(q)["text"]
    assert "40 incidents raised no alert" in text and "N-00:" in text and "N-39:" not in text and "more" in text
    assert len(text) < 3000


# ---- next is never shown before Verify ---------------------------------------------------------------

def test_nothing_from_next_is_shown_by_any_command_before_verify(q):
    commands = ["help", "show queue", "show queue all", "show rules", "show cases", "show events", "search 198.51.100.99",
                "search found", "search n-02", "search review", "show case N-02"]
    for rule in (RULE, ODD, "Large upload"):
        commands += [f"show rule {rule}", f"show history {rule}", f"show setting {rule}", f"try rule {rule} at 1",
                     f"try rule {rule} counting {ACCOUNTS} at 1", f"set rule {rule} at 9", f"set rule {rule} counting {ACCOUNTS} at 2"]
    commands += [f"show alert {a['id']}" for a in SPEC["alerts"]]
    hidden = [e["id"] for e in NEXT] + [e["entity"] for e in NEXT] + [e["time"] for e in NEXT] + ["nine days later", "monthly review"]
    for command in commands:
        text = run(q, command).text
        assert not [word for word in hidden if word in text], command
    assert "N-02" not in str(q.snapshot()) + str(q.tuning_snapshot())


def test_the_snapshot_of_decisions_is_unchanged_by_tuning(q, plain):
    run(q, f"set rule {RULE} at 12")
    run(q, f"try rule {RULE} at 12")
    assert q.snapshot() == plain.snapshot() == []
    run(q, "escalate AL-101")
    run(plain, "escalate AL-101")
    assert q.snapshot() == plain.snapshot()


# ---- review fixes --------------------------------------------------------------------------------

NEW_NOT_TUNABLE = "Error: no rule of that name can be tuned here. Check the spelling; 'show rules' lists the rules."


@pytest.mark.parametrize("command", [f"try rule 'Portal failed sign-ins' at 5", f"try rule {RULE} counting at 5",
                                     f"try rule {RULE} at at 5", "show history", "show setting", "show history Large upload"])
def test_a_typo_and_an_untunable_rule_get_a_line_true_for_both(q, plain, command):
    assert NOT_TUNABLE == NEW_NOT_TUNABLE
    assert run(q, command).text == NOT_TUNABLE
    assert run(plain, command).text == NOT_TUNABLE


def test_show_rule_after_a_change_states_one_current_setting(q, plain):
    before = run(q, "show rule " + RULE).text
    assert before.splitlines()[:5] == run(plain, "show rule " + RULE).text.splitlines()
    run(q, f"set rule {RULE} counting {ACCOUNTS} at 7")
    after = run(q, "show rule " + RULE).text.splitlines()
    counts = next(line for line in after if line.strip().startswith("Counts:"))
    threshold = next(line for line in after if line.strip().startswith("Threshold:"))
    assert counts.split("Counts:")[1].strip().startswith(ACCOUNTS)
    assert threshold.split("Threshold:")[1].strip().startswith("7 or more")
    assert "when the review began" in counts.lower() and "when the review began" in threshold.lower()
    assert any(f"counting {ACCOUNTS} at 7 or more now" in line for line in after)
    run(q, f"set rule {RULE} counting {FAILED} at 10")  # put back: the screen is as it began
    assert run(q, "show rule " + RULE).text == before


@pytest.mark.parametrize("number", ["5", "05", "0000005", "00000005", "0" * 30 + "5", "01000000"])
def test_leading_zeros_are_accepted_whatever_their_number(q, number):
    out = run(q, f"try rule {RULE} at {number}")
    assert out.ok and q.trials[-1]["number"] == int(number)


@pytest.mark.parametrize("number", ["0", "00000000", "0" * 20, "01000001", "٥", "+5", "-5", "5.0", "5e0", "５"])
def test_a_number_out_of_range_or_not_in_ascii_digits_is_refused(q, number):
    out = run(q, f"try rule {RULE} at {number}")
    assert not out.ok and out.text.startswith("Error:") and "1,000,000" in out.text and q.trials == []


def _two_measures(second):
    return entry(measures=[FAILED, second], setting={"measure": FAILED, "number": 10},
                 history=[{**HISTORY[0], "values": {FAILED: 1, second: 2}}], next=[])


@pytest.mark.parametrize("bad", ["hits at 3", "AT the door", "hits At", "Counting sheep", "COUNTING"])
def test_a_measure_holding_the_word_at_or_counting_is_refused_at_load(bad):
    with pytest.raises(ValueError, match="^alerts:.*'at'"):
        AlertQueue.from_spec(_two_measures(bad))


def test_a_measure_holding_at_inside_a_word_still_loads():
    assert AlertQueue.from_spec(_two_measures("hits")).tuning[0].measures == [FAILED, "hits"]
    assert AlertQueue.from_spec(_two_measures("attempts at-night")).tuning[0].measures == [FAILED, "attempts at-night"]
