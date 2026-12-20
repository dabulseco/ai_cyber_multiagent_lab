"""The alert queue."""
import copy

import pytest

from core.lab.alerts import CHECKS, AlertQueue, run_alerts

LONG = "the same laptop was in the office all day"


def _alert(aid, time, rule, severity, entity, summary, **fields):
    return {"id": aid, "time": time, "rule": rule, "severity": severity, "entity": entity, "summary": summary, "fields": fields}


SPEC = {
    "rules": [
        {"name": "Many failed sign-ins", "about": "failed sign-ins for one account", "counts": "failed sign-ins",
         "window": "10 minutes", "threshold": "10 or more"},
        {"name": "Large upload", "about": "data sent out", "counts": "bytes sent to one address", "window": "1 hour",
         "threshold": "500 MB or more"},
        {"name": "New admin account", "about": "an account added to Administrators", "counts": "additions", "window": "1 minute",
         "threshold": "1"},
    ],
    "alerts": [
        _alert("AL-101", "2026-12-01T09:00:00Z", "Many failed sign-ins", "high", "j.ortiz", "14 failed sign-ins", count="14", source="10.0.0.9"),
        _alert("AL-102", "2026-12-01T09:20:00Z", "Large upload", "low", "LAPTOP-07", "600 MB sent to 203.0.113.9", bytes="600 MB"),
        _alert("AL-103", "2026-12-01T09:05:00Z", "New admin account", "medium", "svc-backup", "svc-backup added to Administrators"),
        _alert("AL-104", "2026-12-01T09:05:00Z", "Large upload", "critical", "FILESRV-1", "2 GB sent to backup vendor", bytes="2 GB"),
    ],
    "followups": [
        {"when": {"not_met": {"alerts_not_closed": ["AL-102"]}}, "quote": "AL-102",
         "event": {"time": "2026-12-01T16:00:00Z", "text": "The shift lead reopened AL-102."}},
        {"when": [{"met": {"alerts_not_escalated": ["AL-101"]}}, {"met": {"containment": ["x"]}}],
         "event": {"time": "2026-12-01T15:00:00Z", "text": "A user was locked out."}},
        {"when": {"met": {"alerts_decided": [["AL-103", ["escalated"]]]}}, "quote": "AL-103",
         "event": {"time": "2026-12-01T17:00:00Z", "text": "On-call paged."}},
    ],
}


@pytest.fixture
def q():
    return AlertQueue.from_spec(copy.deepcopy(SPEC))


def run(q, text, **kw):
    return run_alerts(text, q, **kw)


def bad(**change):
    spec = copy.deepcopy(SPEC)
    spec.update(change)
    return spec


def alert(**change):
    return bad(alerts=[{**SPEC["alerts"][0], **change}], followups=[])


def rule(**change):
    return bad(rules=[{**SPEC["rules"][0], **change}] + SPEC["rules"][1:])


@pytest.mark.parametrize("spec", [
    None, [], {}, bad(alerts=[]), bad(rules=[]), bad(rules="x"),
    rule(name=""), rule(about=5), rule(threshold=None), rule(window=""), rule(counts=""),
    bad(rules=SPEC["rules"] + [dict(SPEC["rules"][0], name="MANY FAILED SIGN-INS")]),
    bad(rules=[dict(SPEC["rules"][0], name=f"r{i}") for i in range(41)], alerts=[]),
    alert(id="AL 1"), alert(id=""), alert(id=5), alert(time="yesterday"), alert(time="2026-12-01 09:00:00"),
    alert(rule="Unknown rule"), alert(severity="urgent"), alert(severity=3), alert(entity=""), alert(summary=""),
    alert(fields=[["a", "b"]]), alert(fields={"a": 5}), alert(fields={"": "x"}),
    alert(fields={f"k{i}": "v" for i in range(21)}),
    bad(alerts=SPEC["alerts"] + [dict(SPEC["alerts"][0], id="al-101")]),
    bad(alerts=[dict(SPEC["alerts"][0], id=f"A-{i}") for i in range(201)], followups=[]),
    bad(followups="x"), bad(followups=[SPEC["followups"][0]] * 21),
    bad(followups=[{"when": [], "event": {"time": "2026-12-01T16:00:00Z", "text": "x"}}]),
    bad(followups=[{"when": {"maybe": {"alerts_decided": []}}, "event": {"time": "2026-12-01T16:00:00Z", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"a": 1, "b": 2}}, "event": {"time": "2026-12-01T16:00:00Z", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"a": 1}}, "event": {"time": "later", "text": "x"}}]),
    bad(followups=[{"when": {"met": {"a": 1}}, "event": {"time": "2026-12-01T16:00:00Z", "text": ""}}]),
    bad(followups=[{"when": {"met": {"a": 1}}}]),
    bad(followups=[{"when": {"met": {"a": 1}}, "quote": "AL-999", "event": {"time": "2026-12-01T16:00:00Z", "text": "x"}}]),
])
def test_a_malformed_section_is_refused(spec):
    with pytest.raises(ValueError):
        AlertQueue.from_spec(spec)


def test_the_limits_are_accepted_at_their_edge():
    many = bad(alerts=[dict(SPEC["alerts"][0], id=f"A-{i}") for i in range(200)], followups=[SPEC["followups"][1]] * 20)
    assert len(AlertQueue.from_spec(many).alerts) == 200
    assert AlertQueue.from_spec(alert(fields={f"k{i}": "v" for i in range(20)})).alerts[0].fields


def test_conditions_are_listed_for_the_world_to_check(q):
    assert q.conditions() == [("alerts_not_closed", ["AL-102"]), ("alerts_not_escalated", ["AL-101"]), ("containment", ["x"]),
                              ("alerts_decided", [["AL-103", ["escalated"]]])]


def test_the_checks_are_named():
    assert CHECKS == ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned")


# ---- reading -------------------------------------------------------------------------------------

def test_help_lists_every_command_and_says_severity_is_the_rules(q):
    out = run(q, "help")
    assert out.ok
    for word in ("show queue", "show alert", "show rules", "show rule", "show cases", "show case", "search", "show events",
                 "close", "watch", "escalate", "act", "reopen", "link", "unlink", "note"):
        assert word in out.text
    assert "severity" in out.text.lower() and "rule" in out.text.lower()


def test_the_open_queue_is_new_and_watching_in_time_order(q):
    run(q, "close AL-102 laptop was patched")
    out = run(q, "show queue")
    assert out.ok and out.count == 3
    ids = [line.split()[0] for line in out.text.splitlines()[1:]]
    assert ids == ["AL-101", "AL-103", "AL-104"]  # equal times are ordered by id
    assert "high" in out.text and "new" in out.text


@pytest.mark.parametrize("view,expected", [("all", 4), ("new", 4), ("closed", 0), ("watching", 0), ("escalated", 0)])
def test_queue_views(q, view, expected):
    out = run(q, f"show queue {view}")
    assert out.ok and out.count == expected
    if not expected:
        assert "No alerts" in out.text


def test_queue_views_follow_decisions(q):
    run(q, "close AL-101 a test account")
    run(q, "watch AL-102 does the laptop belong to the CFO")
    run(q, "escalate AL-103")
    assert [line.split()[0] for line in run(q, "show queue closed").text.splitlines()[1:]] == ["AL-101"]
    assert [line.split()[0] for line in run(q, "show queue watching").text.splitlines()[1:]] == ["AL-102"]
    assert [line.split()[0] for line in run(q, "show queue escalated").text.splitlines()[1:]] == ["AL-103"]
    assert run(q, "show queue").count == 2  # AL-102 watching, AL-104 new


def test_a_queue_view_that_does_not_exist_is_an_error(q):
    out = run(q, "show queue maybe")
    assert not out.ok and "Usage" in out.text


def test_show_alert_gives_the_facts_and_no_verdict(q):
    out = run(q, "show alert al-101")
    assert out.ok and out.count == 1
    for part in ("AL-101", "2026-12-01T09:00:00Z", "high", "Many failed sign-ins", "j.ortiz", "14 failed sign-ins", "count", "10.0.0.9", "new"):
        assert part in out.text
    for word in ("real", "false positive", "malicious", "innocent", "benign"):
        assert word not in out.text.lower()


def test_show_alert_errors(q):
    assert not run(q, "show alert AL-999").ok
    assert not run(q, "show alert").ok
    assert not run(q, "show alert AL-101 AL-102").ok


def test_show_rules_and_a_rule(q):
    out = run(q, "show rules")
    assert out.ok and out.count == 3 and "Large upload" in out.text and "New admin account" in out.text
    one = run(q, "show rule large upload")
    assert one.ok and "bytes sent to one address" in one.text and "1 hour" in one.text and "500 MB or more" in one.text
    assert not run(q, "show rule nothing like it").ok
    assert not run(q, "show rule").ok


def test_show_cases_before_and_after_a_link(q):
    assert "No cases" in run(q, "show cases").text
    run(q, "link AL-101 AL-102")
    out = run(q, "show cases")
    assert out.count == 1 and "C-1" in out.text and "AL-101" in out.text and "AL-102" in out.text
    one = run(q, "show case c-1")
    assert one.ok and "AL-101" in one.text and "AL-102" in one.text and "AL-103" not in one.text
    assert not run(q, "show case C-9").ok
    assert not run(q, "show case").ok


def test_search_matches_every_word_in_any_part(q):
    assert [line.split()[0] for line in run(q, "search upload").text.splitlines()[1:]] == ["AL-104", "AL-102"]
    assert run(q, "search UPLOAD gb").count == 1
    assert run(q, "search 10.0.0.9").count == 1  # a field value
    assert run(q, "search j.ortiz failed").count == 1  # entity and summary
    assert run(q, "search al-103").count == 1
    nothing = run(q, "search upload zebra")
    assert nothing.ok and nothing.count == 0 and "Nothing" in nothing.text
    assert not run(q, "search").ok


def test_events_are_silent_until_the_follow_ups_are_revealed(q):
    out = run(q, "show events")
    assert out.ok and "nothing has followed" in out.text.lower()


# ---- deciding ------------------------------------------------------------------------------------

def test_close_records_the_reason(q):
    out = run(q, "close al-101 The account was a known test user")
    assert out.ok and "AL-101" in out.text and "closed" in out.text
    assert out.delta == {"alert": "AL-101", "decision": "closed", "reason": "The account was a known test user"}
    shown = run(q, "show alert AL-101").text
    assert "closed" in shown and "The account was a known test user" in shown


def test_close_and_watch_need_what_they_need(q):
    for text in ("close AL-101", "watch AL-101", "close AL-101    ", "close"):
        out = run(q, text)
        assert not out.ok
    assert "reason" in run(q, "close AL-101").text.lower()
    assert "fact" in run(q, "watch AL-101").text.lower()
    assert run(q, "show alert AL-101").text.count("new") >= 1


def test_watch_records_the_fact(q):
    out = run(q, "watch AL-102 Is the laptop on the finance asset list?")
    assert out.ok and out.delta["decision"] == "watching"
    assert "Is the laptop on the finance asset list?" in run(q, "show alert AL-102").text


def test_escalate_and_act_are_one_command(q):
    assert run(q, "escalate AL-103").ok
    assert run(q, "act AL-104").ok
    assert run(q, "show queue escalated").count == 2
    assert not run(q, "escalate").ok
    assert not run(q, "escalate AL-101 AL-102").ok


def test_unknown_ids_are_refused_in_every_command(q):
    for text in ("close AL-999 because", "watch AL-999 something", "escalate AL-999", "act AL-999", "reopen AL-999",
                 "note AL-999 hello", "unlink AL-999", "link AL-101 AL-999"):
        out = run(q, text)
        assert not out.ok and "AL-999" in out.text


def test_a_decision_can_be_changed_and_a_reopen_clears_it(q):
    run(q, "close AL-101 a known test account")
    run(q, "escalate AL-101")
    assert q.alert("AL-101").decision == "escalated" and q.alert("AL-101").reason == ""
    assert "a known test account" not in run(q, "show alert AL-101").text
    run(q, "watch AL-101 who owns the account")
    assert run(q, "reopen AL-101").ok
    assert run(q, "show queue new").count == 4
    assert not run(q, "reopen AL-101").ok  # already new


def test_notes_are_kept_and_shown(q):
    assert run(q, "note AL-101 checked the badge log").ok
    assert not run(q, "note AL-101").ok
    assert "checked the badge log" in run(q, "show alert AL-101").text


def test_odd_input_never_raises(q):
    for text in ("", "   ", "frobnicate", "show", "show nothing", "close \x00", "x" * 2000, "show queue all extra", "help me",
                 "link", "link AL-101", "unlink", "reopen", "note"):
        out = run(q, text)
        assert not out.ok and out.text.startswith("Error")
    assert not run_alerts(None, q).ok


# ---- links ---------------------------------------------------------------------------------------

def test_link_makes_a_case_and_changes_no_decision(q):
    run(q, "close AL-101 a known test account")
    out = run(q, "link al-101 AL-102 AL-103")
    assert out.ok and "C-1" in out.text
    assert "closed" in run(q, "show alert AL-101").text and "C-1" in run(q, "show alert AL-103").text
    assert run(q, "show queue all").text.count("C-1") == 3
    assert run(q, "show queue new").count == 3


def test_link_joins_an_existing_case_and_merges_cases(q):
    run(q, "link AL-101 AL-102")
    assert "C-1" in run(q, "link AL-103 AL-101").text
    run(q, "unlink AL-103")
    run(q, "link AL-103 AL-104")  # a second case
    assert "C-2" in run(q, "show cases").text
    out = run(q, "link AL-101 AL-104")
    assert out.ok
    cases = run(q, "show cases")
    assert cases.count == 1 and "C-1" in cases.text and "C-2" not in cases.text
    assert all(a.case == "C-1" for a in q.alerts)


def test_unlink_dissolves_a_case_down_to_one(q):
    run(q, "link AL-101 AL-102")
    assert run(q, "unlink AL-101").ok
    assert "No cases" in run(q, "show cases").text
    assert q.alert("AL-102").case == ""
    assert not run(q, "unlink AL-101").ok  # not in a case
    run(q, "link AL-101 AL-102 AL-103")
    run(q, "unlink AL-101")
    assert run(q, "show cases").count == 1


def test_link_needs_two_different_alerts(q):
    assert not run(q, "link AL-101").ok
    assert not run(q, "link AL-101 al-101").ok
    assert "No cases" in run(q, "show cases").text


def test_a_bad_id_in_a_link_changes_nothing(q):
    assert not run(q, "link AL-101 AL-102 AL-999").ok
    assert "No cases" in run(q, "show cases").text


def test_new_case_numbers_are_not_reused(q):
    run(q, "link AL-101 AL-102")
    run(q, "unlink AL-101")
    run(q, "link AL-103 AL-104")
    assert "C-2" in run(q, "show cases").text


# ---- locks ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["close AL-101 because", "watch AL-101 a fact", "escalate AL-101", "act AL-101", "reopen AL-101",
                                  "link AL-101 AL-102", "unlink AL-101", "note AL-101 hi"])
def test_changes_are_refused_when_not_allowed_but_reading_is_not(q, text):
    out = run(q, text, changes_allowed=False)
    assert not out.ok and "read-only" in out.text
    assert q.snapshot() == [] and q.alert("AL-101").notes == []
    for read in ("show queue", "show alert AL-101", "show rules", "show cases", "search upload", "show events", "help"):
        assert run(q, read, changes_allowed=False).ok


def test_after_the_reveal_decisions_and_links_are_fixed_but_notes_are_not(q):
    run(q, "link AL-101 AL-102")
    q.reveal_followups(lambda name, value: False)
    for text in ("close AL-103 because", "watch AL-103 a fact", "escalate AL-103", "reopen AL-103", "link AL-103 AL-104", "unlink AL-101"):
        out = run(q, text)
        assert not out.ok and "already" in out.text
    assert run(q, "note AL-103 still writing").ok
    assert run(q, "show alert AL-103").text.count("still writing") == 1
    assert run(q, "show cases").count == 1


# ---- checks --------------------------------------------------------------------------------------

def test_alerts_decided(q):
    value = [["AL-101", ["escalated"]], ["AL-102", ["watching", "escalated"]]]
    assert q.check("alerts_decided", value) is False
    run(q, "escalate AL-101")
    assert q.check("alerts_decided", value) is False
    run(q, "watch AL-102 which user owns it")
    assert q.check("alerts_decided", value) is True
    assert q.check("alerts_decided", [["al-103", ["new"]]]) is True


def test_alerts_not_closed_and_not_escalated(q):
    assert q.check("alerts_not_closed", ["AL-101", "AL-102"]) is True
    run(q, "close AL-102 because of a long enough reason")
    assert q.check("alerts_not_closed", ["AL-101", "AL-102"]) is False
    assert q.check("alerts_not_escalated", ["AL-101"]) is True
    run(q, "act AL-101")
    assert q.check("alerts_not_escalated", ["al-101", "AL-103"]) is False
    assert q.check("alerts_not_escalated", ["AL-103"]) is True


def test_alerts_grouped_is_exact(q):
    assert q.check("alerts_grouped", ["AL-101", "AL-102"]) is False
    run(q, "link AL-101 AL-102 AL-103")
    assert q.check("alerts_grouped", ["AL-101", "AL-102"]) is False  # AL-103 is in the case too
    assert q.check("alerts_grouped", ["AL-101", "AL-102", "AL-103"]) is True
    assert q.check("alerts_grouped", ["AL-101", "AL-102", "AL-103", "AL-104"]) is False
    run(q, "unlink AL-103")
    assert q.check("alerts_grouped", ["al-102", "AL-101"]) is True


def test_alerts_grouped_across_two_cases_is_false(q):
    run(q, "link AL-101 AL-102")
    run(q, "link AL-103 AL-104")
    assert q.check("alerts_grouped", ["AL-101", "AL-102", "AL-103", "AL-104"]) is False


def test_alerts_reasoned_needs_twenty_characters_and_a_close_or_watch(q):
    run(q, "close AL-101 too short")
    run(q, "watch AL-102 " + LONG)
    run(q, "escalate AL-103")
    assert q.check("alerts_reasoned", ["AL-102"]) is True
    assert q.check("alerts_reasoned", ["AL-101"]) is False
    assert q.check("alerts_reasoned", ["AL-103"]) is False  # escalated, no reason
    assert q.check("alerts_reasoned", ["AL-104"]) is False  # undecided
    assert q.check("alerts_reasoned", ["AL-102", "AL-101"]) is False
    run(q, "close AL-101 " + "x" * 20)
    assert q.check("alerts_reasoned", ["AL-101", "AL-102"]) is True


@pytest.mark.parametrize("name,value", [
    ("alerts_decided", []), ("alerts_decided", "AL-101"), ("alerts_decided", [["AL-999", ["closed"]]]),
    ("alerts_decided", [["AL-101", ["maybe"]]]), ("alerts_decided", [["AL-101", []]]), ("alerts_decided", [["AL-101"]]),
    ("alerts_decided", [["AL-101", "closed"]]), ("alerts_decided", [["AL-101", [3]]]),
    ("alerts_not_closed", []), ("alerts_not_closed", ["AL-999"]), ("alerts_not_closed", [5]), ("alerts_not_closed", "AL-101"),
    ("alerts_not_escalated", ["AL-999"]), ("alerts_reasoned", ["AL-999"]), ("alerts_reasoned", []),
    ("alerts_grouped", ["AL-101"]), ("alerts_grouped", ["AL-101", "AL-999"]), ("alerts_grouped", []),
    ("alerts_nonsense", ["AL-101"]), ("dir_unlocked", ["x"]),
])
def test_valid_check_refuses_what_cannot_be_read(q, name, value):
    assert q.valid_check(name, value) is False
    assert q.check(name, value) is None


def test_valid_check_accepts_what_can_be_read(q):
    assert q.valid_check("alerts_decided", [["al-101", ["Closed", "escalated"]]])
    assert q.valid_check("alerts_grouped", ["AL-101", "AL-102"])
    assert q.valid_check("alerts_reasoned", ["AL-101"])


# ---- follow-ups ----------------------------------------------------------------------------------

def test_follow_ups_are_revealed_once_by_their_conditions(q):
    run(q, "close AL-102 " + LONG)
    run(q, "escalate AL-103")
    holds_log = []

    def holds(name, value):
        holds_log.append(name)
        return q.check(name, value) if name.startswith("alerts_") else False

    assert q.reveal_followups(holds) == 2  # the not_met one (AL-102 closed) and the escalated one; containment is not met
    assert q.reveal_followups(holds) == 0
    text = run(q, "show events").text
    assert "The shift lead reopened AL-102." in text and "On-call paged." in text and "A user was locked out." not in text
    assert text.index("2026-12-01T16:00:00Z") < text.index("2026-12-01T17:00:00Z")


def test_a_quote_appends_the_recorded_reason(q):
    run(q, "close AL-102 " + LONG)
    run(q, "escalate AL-103")
    q.reveal_followups(lambda name, value: bool(q.check(name, value)))
    text = run(q, "show events").text
    assert f'The shift lead reopened AL-102. {LONG}' in text or LONG in text
    assert LONG in text
    # an escalated alert has no reason to quote, so the event reads as written
    assert "On-call paged." in text


def test_the_events_do_not_depend_on_a_met_condition_when_none_hold(q):
    assert q.reveal_followups(lambda name, value: False) == 1  # only the not_met one holds
    assert "reopened" in run(q, "show events").text


def test_nothing_due_still_reveals_and_says_so():
    spec = bad(followups=[{"when": {"met": {"alerts_not_closed": ["AL-101"]}}, "event": {"time": "2026-12-01T16:00:00Z", "text": "x"}}])
    queue = AlertQueue.from_spec(spec)
    assert queue.reveal_followups(lambda n, v: False) == 0
    assert queue.followups_revealed
    out = run_alerts("show events", queue)
    assert out.ok and "nothing" in out.text.lower() and "followed" in out.text.lower()
    assert not run_alerts("close AL-101 a reason", queue).ok


# ---- the instructor's evidence -------------------------------------------------------------------

def test_the_snapshot_holds_decided_or_linked_alerts_only(q):
    assert q.snapshot() == []
    run(q, "close AL-101 a known test account")
    run(q, "link AL-102 AL-103")
    run(q, "note AL-104 only a note")
    rows = {row["alert"]: row for row in q.snapshot()}
    assert set(rows) == {"AL-101", "AL-102", "AL-103"}
    assert rows["AL-101"] == {"alert": "AL-101", "decision": "closed", "reason": "a known test account", "case": ""}
    assert rows["AL-102"] == {"alert": "AL-102", "decision": "new", "reason": "", "case": "C-1"}


def test_the_same_commands_give_the_same_output():
    outputs = []
    for _ in range(2):
        queue = AlertQueue.from_spec(copy.deepcopy(SPEC))
        outputs.append([run_alerts(c, queue).text for c in ("show queue all", "close AL-101 a reason here", "link AL-101 AL-102",
                                                           "show cases", "search upload", "show alert AL-104")])
    assert outputs[0] == outputs[1]
