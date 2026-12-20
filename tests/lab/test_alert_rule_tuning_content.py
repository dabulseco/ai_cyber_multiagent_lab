"""The shipped graded exercise on tuning alert rules: three rules at a regional bus operator.

These pin the three lessons on the real files. Rule 1 is fixed by counting something else, not by a bigger
number. Rule 2 has no clean setting, and one incident no number catches. Rule 3 looks noisy and should be left
alone. The SIEM stands behind every history, and each wrong turn, driven through a real session, costs what the
design says it costs.
"""
import csv
import importlib.util
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.evaluation.replay import load_script, run_replay
from core.lab.alerts import ACTED_ON, SETTINGS_LOCKED, run_alerts
from core.lab.exercise import answer_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.siem import run_query
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

EX, WORLD = "alert_rule_tuning", "alert_tuning_buses"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
R1, R2, R3 = "Portal failed sign-ins", "Timetable large downloads", "Out-of-hours sign-ins"
FAILED, ACCOUNTS, MEGABYTES, NIGHT = "failed sign-ins", "different accounts tried", "megabytes downloaded", "sign-ins in one night"
TERMINALS = {"10.61.10.5": "Ashby Road", "10.61.11.5": "Quarry Lane", "10.61.12.5": "Northmoor"}
PRINT_JOB, PRINT_SERVER = "svc_dutysheets", "10.61.30.20"
CONTROLLERS = {"d.whitlock", "f.ogunleye", "s.marchetti", "y.tanaka"}
CONTROL_ROOM = {"10.61.40.11", "10.61.40.12", "10.61.40.13"}
NOW = "2026-12-01T09:00:00Z"  # the briefing's "now": the SIEM holds nothing later
MB = 1_000_000  # a megabyte in the SIEM is a million bytes, so a student dividing by a million gets the history's numbers
CAREFUL = [f"set rule {R1} counting {ACCOUNTS} at 6", f"set rule {R2} at 180"]
SET_STEP, LAST_DEFEND_STEP = "s7_set", "s8_reasons"
STEP_IDS = ["s1_rules", "s2_precision", "s2_recall", "s3_trade", "s4_groups", "s5_downloads", "s6_night", "s7_set",
            "s8_reasons", "s9_result", "s10_blind"]
R2_LOW, R2_HIGH = 137, 180  # just above the print job's largest run, and the smallest incident the rule caught
MY_FILES = [ROOT / "scripts" / "gen_world_alert_tuning_buses.py", WORLD_DIR / "world.json", WORLD_DIR / "events.csv",
            ROOT / "data" / "exercises" / f"{EX}.json", ROOT / "data" / "replays" / "alert_tuning_careful.json"]


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def world():
    return World.load(WORLD_DIR)


def rows():
    with (WORLD_DIR / "events.csv").open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def tuning(rule):
    return next(t for t in spec()["alerts"]["tuning"] if t["rule"] == rule)


def tally(events, measure, number):
    """(alerts with an incident, alerts with none, incidents with no alert) under a setting."""
    alerted = [e for e in events if e["values"][measure] >= number]
    return (sum(e["incident"] for e in alerted), sum(not e["incident"] for e in alerted),
            sum(e["incident"] and e["values"][measure] < number for e in events))


def started(rule):
    entry = tuning(rule)
    return entry["setting"]["measure"], entry["setting"]["number"]


def query(text):
    result = run_query(text, world().events)
    assert result.error is None, (text, result.error)
    return result.rows


def key(step_id):
    return exercise(EX).answer_key[step_id]


def at(stamp):
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")


# ---- the exercise file ------------------------------------------------------------------------------

def test_the_exercise_loads_fits_its_world_and_is_named_as_the_brief_says():
    ex = exercise(EX)
    assert exercise_fits_world(ex, world()) is None
    assert ex.title == "Alert Rules: Choose a Threshold You Can Defend" and ex.mode == "graded"
    assert ex.track == "cyber" and ex.tool == "alerts" and ex.tools == ["alerts", "siem"]
    assert ex.prerequisite == "alert_tuning_practice" and ex.prerequisite_required is False
    assert ex.scenario_id == "credential_theft_vpn" and ex.world == WORLD and spec()["id"] == WORLD
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")


def test_eleven_steps_with_precision_and_recall_asked_one_at_a_time():
    ex = exercise(EX)
    assert [step.id for step in ex.steps] == STEP_IDS
    precision, recall = (next(step for step in ex.steps if step.id == sid) for sid in ("s2_precision", "s2_recall"))
    assert precision.response_type == recall.response_type == "fact" and precision.phase == recall.phase == "detect"
    assert precision.criterion_id == recall.criterion_id == "c_count"
    assert "precision" in precision.prompt.lower() and "recall" not in precision.prompt.lower()
    assert "recall" in recall.prompt.lower() and "precision" not in recall.prompt.lower()


def test_six_criteria_every_step_counts_toward_one_and_no_step_teaches():
    ex = exercise(EX)
    criteria = ex.rubric["criteria"]
    assert len(criteria) == 6 and all(step.criterion_id for step in ex.steps)
    assert {step.criterion_id for step in ex.steps} == {c["id"] for c in criteria}
    assert all([lv["score"] for lv in c["levels"]] == [0, 1, 2, 3] and c["weight"] == 1 for c in criteria)
    assert not any(step.teach or step.example_command for step in ex.steps)
    assert all(step.response_type != "run" for step in ex.steps)
    described = " ".join(c["description"].lower() for c in criteria)
    for words in ("precision and recall", "trade", "what to count", "costs", "alone", "cannot see"):
        assert words in described, words


def test_fact_steps_take_the_model_answer_and_the_screen_never_shows_it():
    ex = exercise(EX)
    facts = [step for step in ex.steps if step.response_type == "fact"]
    assert len(facts) >= 2
    screen = " ".join([ex.briefing] + [f"{st.objective} {st.prompt}" for st in ex.steps])
    for step in facts:
        k = ex.answer_key[step.id]
        assert k.accept_terms and answer_matches(k.expected_answer, k), step.id
        assert not answer_matches(screen, k), f"{step.id}: the screen gives the answer away"
    for step in ex.steps:
        if step.response_type == "action":
            assert ex.answer_key[step.id].state_check, step.id
        assert ex.answer_key[step.id].leak_terms, step.id


def test_the_only_checks_are_the_two_rule_checks_and_the_queue_is_not_graded():
    ex = exercise(EX)
    checks = [ex.answer_key[step.id].state_check for step in ex.steps if ex.answer_key[step.id].state_check]
    assert len(checks) == 1 and set(checks[0]) == {"rules_set", "rules_unchanged"}
    assert checks[0]["rules_unchanged"] == [R3]
    assert sorted(entry[0] for entry in checks[0]["rules_set"]) == sorted([R1, R2])
    alerts = spec()["alerts"]
    assert 1 <= len(alerts["alerts"]) <= 6 and all(a["id"].startswith("BX-") for a in alerts["alerts"])
    assert {t["rule"] for t in alerts["tuning"]} == {R1, R2, R3} and len(alerts["rules"]) > 3
    prompts = " ".join(step.prompt for step in ex.steps)
    assert "BX-" not in prompts and "queue" not in " ".join(step.prompt.lower() for step in ex.steps if step.response_type == "action")


def test_every_history_is_fair_to_count_by_hand():
    for entry in spec()["alerts"]["tuning"]:
        history = entry["history"]
        assert 30 <= len(history) <= 50, (entry["rule"], len(history))
        assert [e["time"] for e in history] == sorted(e["time"] for e in history)
        assert [e["id"] for e in history] == sorted(e["id"] for e in history)
        assert all("2026-11-01" <= e["time"] < "2026-12-01" for e in history)
        assert all(e["time"] > NOW for e in entry["next"])
        assert sum(e["incident"] for e in history) not in (0, 5)  # five is the textbook's count
        assert all(62 not in e["values"].values() for e in history + entry["next"])
        assert entry["costs"]["false alarm"] != entry["costs"]["missed incident"]


# ---- rule 1: count something else -------------------------------------------------------------------

def test_rule_1_starts_on_failed_sign_ins_and_no_number_there_separates_the_two_groups():
    entry = tuning(R1)
    assert entry["measures"] == [FAILED, ACCOUNTS] and started(R1) == (FAILED, 10)
    history = entry["history"]
    top = max(e["values"][FAILED] for e in history)
    for number in range(1, top + 2):
        caught, false_alarms, missed = tally(history, FAILED, number)
        assert false_alarms > 0 or missed > 0, number
        assert not (false_alarms == 0 and caught > 1), number  # the only quiet settings catch next to nothing


def test_rule_1_is_separated_completely_by_counting_different_accounts():
    history = tuning(R1)["history"]
    incidents = sum(e["incident"] for e in history)
    clean = [n for n in range(1, 60) if tally(history, ACCOUNTS, n) == (incidents, 0, 0)]
    low, high = max(e["values"][ACCOUNTS] for e in history if not e["incident"]) + 1, min(e["values"][ACCOUNTS] for e in history if e["incident"])
    assert clean == list(range(low, high + 1)) and len(clean) >= 3
    check = next(entry for entry in key(SET_STEP).state_check["rules_set"] if entry[0] == R1)
    assert check == [R1, ACCOUNTS, low, high]


def test_the_two_groups_of_rule_1_are_depot_terminals_and_outside_addresses():
    history = tuning(R1)["history"]
    for e in history:
        inside = ipaddress.ip_address(e["entity"]) in ipaddress.ip_network("10.0.0.0/8")
        assert inside != e["incident"], e["id"]
        assert (e["entity"] in TERMINALS) == (not e["incident"]), e["id"]
    assert len({e["entity"] for e in history if e["incident"]}) == sum(e["incident"] for e in history)  # a new address each time


def test_the_hand_count_of_rule_1_agrees_with_the_console_and_the_answer_key():
    history = tuning(R1)["history"]
    assert tally(history, FAILED, 10) == (4, 12, 2)  # 16 alerts, 4 with an incident; 6 incidents, 2 with no alert
    shown = run_alerts(f"try rule {R1} at 10", world().alerts).text
    assert shown == ("Alerts it would have raised: 16\n  with an incident opened: 4\n  with no incident: 12\n"
                     "Incidents it would not have alerted on: 2")
    table = run_alerts(f"show history {R1}", world().alerts).text
    assert "precision" not in table.lower() and "recall" not in table.lower() and "%" not in table
    body = table.splitlines()[2:]
    assert sum(1 for line in body if re.search(r"\byes\s+(yes|no)\b", line)) == 16  # ALERTED yes
    assert "4/16" in key("s2_precision").expected_answer and "25%" in key("s2_precision").expected_answer
    assert "4/6" in key("s2_recall").expected_answer and "67%" in key("s2_recall").expected_answer


@pytest.mark.parametrize("given", [
    "4/16", "4 out of 16", "4 of the 16 alerts", "a quarter", "1/4", ".25", "0.25", "25%", "25 percent", "Precision is 4/16, so 25%.",
    "4 of 16 alerts had an incident"])
def test_precision_is_taken_as_a_fraction_a_decimal_or_a_percentage(given):
    assert answer_matches(given, key("s2_precision"))


@pytest.mark.parametrize("given", [
    "4/6", "4 out of 6", "4 of the 6 incidents", "2/3", "two thirds", ".67", "0.67", "67%", "66%", "Recall is 4/6, so 67%.",
    "4 of 6 incidents raised an alert"])
def test_recall_is_taken_as_a_fraction_a_decimal_or_a_percentage(given):
    assert answer_matches(given, key("s2_recall"))


@pytest.mark.parametrize("step, given", [
    ("s2_precision", "4/6"), ("s2_precision", "67%"), ("s2_precision", "two thirds"), ("s2_precision", "12/16"), ("s2_precision", "75%"),
    ("s2_precision", "16 alerts"), ("s2_precision", "0.4"),
    ("s2_recall", "4/16"), ("s2_recall", "25%"), ("s2_recall", "a quarter"), ("s2_recall", "2/6"), ("s2_recall", "33%"),
    ("s2_recall", "6 incidents"), ("s2_recall", "0.6")])
def test_a_wrong_or_swapped_count_is_not_taken(step, given):
    assert not answer_matches(given, key(step))


def test_precision_and_recall_given_the_wrong_way_round_are_refused_in_a_session(tmp_path):
    session = start(EX, tmp_path)
    answer(session)
    assert session.step.id == "s2_precision"
    for wrong in ("Precision is 4/6.", "Precision is 67%.", "two thirds"):
        assert not session.submit(wrong).accepted and session.step.id == "s2_precision", wrong
    assert session.submit("4 out of 16").accepted and session.step.id == "s2_recall"
    for wrong in ("Recall is 4/16.", "Recall is 25%.", "a quarter"):
        assert not session.submit(wrong).accepted and session.step.id == "s2_recall", wrong
    assert session.submit("two thirds").accepted and session.step.id == "s3_trade"


def test_the_set_up_answer_is_the_number_of_alerts_each_rule_raised():
    counts = []
    for rule in (R1, R2, R3):
        caught, false_alarms, _ = tally(tuning(rule)["history"], *started(rule))
        counts.append(caught + false_alarms)
    assert counts == [16, 26, 30]
    k = key("s1_rules")
    assert k.accept_terms == [["16"], ["26"], ["30"]]
    assert not answer_matches("16, 26 and 34", k) and not answer_matches("34, 32 and 30", k)  # the sizes of the histories


# ---- rule 2: no clean setting -----------------------------------------------------------------------

def test_rule_2_has_no_clean_setting_and_one_incident_no_number_catches():
    entry = tuning(R2)
    assert entry["measures"] == [MEGABYTES] and started(R2) == (MEGABYTES, 100)
    history = entry["history"]
    unseen = [e for e in history if e["incident"] and e["values"][MEGABYTES] == 0]
    assert len(unseen) == 1 and "no alert" in unseen[0]["closed"].lower()
    seen = [e for e in history if e is not unseen[0]]
    for number in range(1, max(e["values"][MEGABYTES] for e in history) + 2):
        assert tally(history, MEGABYTES, number)[2] >= 1, number  # the slow one is missed at every number
        _, false_alarms, missed = tally(seen, MEGABYTES, number)
        assert false_alarms > 0 or missed > 0, number  # and the rest overlap, so no number is clean even without it
    harmless = sorted(e["values"][MEGABYTES] for e in history if not e["incident"])
    caught = sorted(e["values"][MEGABYTES] for e in seen if e["incident"])
    assert harmless[0] < caught[0] < caught[-1] < harmless[-1]  # the two groups overlap from end to end


def test_the_world_states_the_two_costs_of_rule_2():
    shown = run_alerts(f"show setting {R2}", world().alerts).text
    assert "on-call planner" in shown and "paged" in shown and "night" in shown
    assert "duty rosters" in shown and "home address" in shown


def test_the_accepted_range_for_rule_2_runs_from_just_above_the_print_job_to_the_smallest_incident_it_caught():
    history = tuning(R2)["history"]
    assert next(entry for entry in key(SET_STEP).state_check["rules_set"] if entry[0] == R2) == [R2, MEGABYTES, R2_LOW, R2_HIGH]
    jobs = [e["values"][MEGABYTES] for e in history if e["entity"] == PRINT_JOB]
    caught = [e["values"][MEGABYTES] for e in history if e["incident"] and e["values"][MEGABYTES] > 0]
    assert R2_LOW == max(jobs) + 1 and R2_HIGH == min(caught)
    queue = world().alerts
    at_low = run_alerts(f"try rule {R2} at {R2_LOW}", queue).text
    for number in range(R2_LOW, 141):  # just above the print job counts the same as a round 140
        assert run_alerts(f"try rule {R2} at {number}", queue).text == at_low, number
    assert run_alerts(f"try rule {R2} at {R2_HIGH + 1}", queue).text != run_alerts(f"try rule {R2} at {R2_HIGH}", queue).text
    for e in history:  # every page at the low end or above with no incident is a planner's check in working hours
        if not e["incident"] and e["values"][MEGABYTES] >= R2_LOW:
            assert e["entity"] != PRINT_JOB and "08:00" < e["time"][11:16] < "18:00", e["id"]


def test_the_accepted_range_for_rule_2_excludes_both_extremes():
    history = tuning(R2)["history"]
    rule, measure, low, high = next(entry for entry in key(SET_STEP).state_check["rules_set"] if entry[0] == R2)
    assert measure == MEGABYTES and low < high
    start_number = started(R2)[1]
    assert start_number < low  # leaving it as it is does not pass
    jobs = [e["values"][MEGABYTES] for e in history if e["entity"] == PRINT_JOB]
    assert len(jobs) >= 8 and start_number <= min(jobs) and max(jobs) < low  # the range clears the print job, the start does not
    at_start, at_low, at_high = (tally(history, MEGABYTES, n) for n in (start_number, low, high))
    assert at_low[1] <= at_start[1] - len(jobs) and at_low[0] == at_start[0]  # the low end loses noise and no incident
    assert at_high[0] >= 2 and at_high[1] < at_low[1]
    assert tally(history, MEGABYTES, high + 1)[0] < at_high[0]  # one megabyte past the top, another incident is gone
    assert max(e["values"][MEGABYTES] for e in history) > high  # the top is not "catch nothing"
    for number in range(low, high + 1):  # everywhere in the range something is still paid
        caught, false_alarms, missed = tally(history, MEGABYTES, number)
        assert caught >= 2 and false_alarms >= 1 and missed >= 1, number


# ---- rule 3: leave it alone -------------------------------------------------------------------------

def test_rule_3_looks_noisy_and_alerted_on_every_incident_in_its_history():
    entry = tuning(R3)
    assert entry["measures"] == [NIGHT] and started(R3) == (NIGHT, 1)
    history = entry["history"]
    caught, false_alarms, missed = tally(history, NIGHT, 1)
    assert missed == 0 and caught == 4 and false_alarms >= 5 * caught  # most of its alerts lead nowhere
    worst = max(tally(tuning(rule)["history"], *started(rule))[0] + tally(tuning(rule)["history"], *started(rule))[1]
                for rule in (R1, R2))
    assert caught + false_alarms > worst  # it raised more alerts than either of the other two
    for number in range(2, 6):
        assert tally(history, NIGHT, number)[2] >= 3, number  # any higher number loses most of them
    team = [e for e in history if e["entity"] in CONTROLLERS]
    assert len(team) >= 0.9 * false_alarms and not any(e["incident"] for e in team)
    assert {e["entity"] for e in team} == CONTROLLERS


def test_three_of_rule_3s_incidents_were_seen_there_before_anywhere_else():
    night = {e["entity"]: e for e in tuning(R3)["history"] if e["incident"]}
    downloads = {e["entity"]: e for e in tuning(R2)["history"] if e["incident"]}
    shared = set(night) & set(downloads)
    assert len(shared) == 3
    for account in shared:
        assert night[account]["time"] < downloads[account]["time"]
        assert downloads[account]["time"][:8] == night[account]["time"][:8]
    slow = next(e for e in downloads.values() if e["values"][MEGABYTES] == 0)
    assert slow["entity"] in shared and "out-of-hours" in slow["closed"].lower()
    by_day = [e for e in downloads.values() if e["entity"] not in shared]
    assert len(by_day) == 1 and "08:00" < by_day[0]["time"][11:16] < "18:00"  # one incident the night rule could never see
    guessing = next(e for e in tuning(R1)["history"] if e["incident"] and "out-of-hours" in e["closed"].lower())
    assert guessing["values"][FAILED] < 10  # the guessing that got in raised no alert on rule 1


# ---- the SIEM stands behind the histories -----------------------------------------------------------

def _november(index):
    return [r for r in rows() if r["index"] == index and r["timestamp"] < "2026-12-01"]


def test_the_siem_holds_november_and_this_morning_and_nothing_from_the_weeks_that_follow():
    events = rows()
    assert min(r["timestamp"] for r in events) >= "2026-10-26" and max(r["timestamp"] for r in events) < NOW
    blob = (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
    assert len(blob) < 200000  # the content review reads all of it
    for entry in spec()["alerts"]["tuning"]:
        past = {e["entity"] for e in entry["history"]}
        for e in entry["next"]:
            if e["entity"] not in past and re.fullmatch(r"[\d.]+", e["entity"]):  # an address first seen later
                assert e["entity"] not in blob, e["entity"]


def test_rule_1s_history_is_what_the_auth_index_holds():
    failures = [r for r in _november("auth") if r["status"] == "failure"]
    used = 0
    for e in tuning(R1)["history"]:
        first = at(e["time"])
        burst = [r for r in failures if r["src_ip"] == e["entity"] and first <= at(r["timestamp"]) < first + timedelta(minutes=15)]
        assert len(burst) == e["values"][FAILED], e["id"]
        assert len({r["user"] for r in burst}) == e["values"][ACCOUNTS], e["id"]
        assert at(burst[0]["timestamp"]) == first, e["id"]
        used += len(burst)
    assert used == len(failures)  # no failed sign-in in November is outside the history


def test_no_harmless_burst_of_rule_1_is_on_a_monday():
    for entry in (tuning(R1)["history"], tuning(R1)["next"]):
        assert not [e["id"] for e in entry if not e["incident"] and at(e["time"]).strftime("%A") == "Monday"]


def test_rule_2s_history_is_what_the_timetable_index_holds():
    exports = [r for r in _november("timetable") if r["action"] == "export"]
    history = tuning(R2)["history"]
    big = [e for e in history if e["values"][MEGABYTES] > 0]
    assert len(exports) == len(big)
    for e in big:
        found = [r for r in exports if r["timestamp"] == e["time"] and r["user"] == e["entity"]]
        assert len(found) == 1 and int(found[0]["bytes"]) // MB == e["values"][MEGABYTES], e["id"]
    slow = next(e for e in history if e["values"][MEGABYTES] == 0)
    pages = [r for r in _november("timetable") if r["action"] == "read" and r["user"] == slow["entity"]]
    assert len(pages) >= 30 and pages[0]["timestamp"] == slow["time"]
    assert len({r["src_ip"] for r in pages}) == 1 and not pages[0]["src_ip"].startswith("10.")
    per_hour = defaultdict(int)
    for r in pages:
        per_hour[r["timestamp"][:13]] += int(r["bytes"])
    assert max(per_hour.values()) < MB and len(per_hour) >= 5  # slow and small: under one megabyte in every hour


def test_rule_3s_history_is_what_the_auth_index_holds():
    nights = defaultdict(list)
    for r in _november("auth"):
        hour = int(r["timestamp"][11:13])
        if r["status"] == "success" and (hour >= 20 or hour < 5):
            night = (at(r["timestamp"]) - timedelta(hours=12)).strftime("%Y-%m-%d")  # the evening the night began
            nights[(r["user"], night)].append(r)
    history = tuning(R3)["history"]
    assert len(nights) == len(history)
    for e in history:
        night = (at(e["time"]) - timedelta(hours=12)).strftime("%Y-%m-%d")
        found = nights[(e["entity"], night)]
        assert len(found) == e["values"][NIGHT] and found[0]["timestamp"] == e["time"], e["id"]
        outside = not found[0]["src_ip"].startswith("10.")
        assert outside == e["incident"], e["id"]  # the incidents are the sign-ins from outside addresses


def test_the_current_alerts_agree_with_this_mornings_events():
    alerts = {a["rule"]: a for a in spec()["alerts"]["alerts"]}
    this_morning = [r for r in rows() if r["timestamp"] >= "2026-12-01"]
    job = [r for r in this_morning if r["user"] == PRINT_JOB]
    assert len(job) == 1 and int(job[0]["bytes"]) // MB == int(alerts[R2]["fields"][MEGABYTES]) and alerts[R2]["entity"] == PRINT_JOB
    failed = [r for r in this_morning if r["index"] == "auth" and r["status"] == "failure"]
    assert {r["src_ip"] for r in failed} == {alerts[R1]["entity"]} and alerts[R1]["entity"] in TERMINALS
    assert len(failed) == int(alerts[R1]["fields"][FAILED]) and len({r["user"] for r in failed}) == int(alerts[R1]["fields"][ACCOUNTS])
    late = [r for r in this_morning if r["index"] == "auth" and r["status"] == "success" and r["timestamp"][11:13] < "05"]
    assert [r["user"] for r in late] == [alerts[R3]["entity"]] and late[0]["timestamp"] == alerts[R3]["time"]


# ---- the searches that account for each noisy entity ------------------------------------------------

def test_one_search_shows_the_depot_terminals_and_the_outside_addresses_apart():
    found = {r["src_ip"]: r["dc(user)"] for r in query("search index=auth status=failure | stats dc(user) by src_ip")}
    inside = {ip: n for ip, n in found.items() if ip.startswith("10.")}
    outside = {ip: n for ip, n in found.items() if not ip.startswith("10.")}
    assert set(inside) == set(TERMINALS) and max(inside.values()) <= 4  # a whole month, and still the same few drivers
    assert len(outside) == 6 and min(outside.values()) >= 8
    for address, depot in TERMINALS.items():
        agents = query(f"search index=auth src_ip={address} | stats count by user_agent")
        assert len(agents) == 1 and depot in agents[0]["user_agent"] and "terminal" in agents[0]["user_agent"].lower()
        users = query(f"search index=auth src_ip={address} status=failure | stats count by user")
        assert all(r["user"].startswith("drv") for r in users)
        worked = query(f"search index=auth src_ip={address} status=success | stats count by user")
        assert {r["user"] for r in worked} == {r["user"] for r in users}  # every driver got in afterwards


def test_one_search_shows_the_print_job_behind_rule_2s_noise():
    found = query(f"search index=timetable user={PRINT_JOB} | stats count by src_ip")
    assert found == [{"src_ip": PRINT_SERVER, "count": 9}]  # eight in November and this morning's
    runs = query(f"search index=timetable user={PRINT_JOB} | table timestamp,uri,bytes,user_agent")
    assert {r["timestamp"][11:] for r in runs} == {"04:30:00Z"} and all("duty-sheets" in r["uri"] for r in runs)
    assert {at(r["timestamp"]).strftime("%A") for r in runs} == {"Tuesday", "Friday"}
    assert not query(f"search index=auth user={PRINT_JOB}")  # it never signs in, so the night rule never sees it


def test_one_search_shows_the_night_team_behind_rule_3s_noise():
    rota = query("search index=rota | stats count by user")
    assert {r["user"] for r in rota} == CONTROLLERS and all("night-bus" in r["uri"] for r in query("search index=rota"))
    for user in sorted(CONTROLLERS):
        places = {r["src_ip"] for r in query(f"search index=auth user={user} status=success | stats count by src_ip")}
        assert places and places <= CONTROL_ROOM, user
        agents = query(f"search index=auth user={user} | stats count by user_agent")
        assert all("night-bus control room" in r["user_agent"] for r in agents), user
    rostered = {(r["user"], r["uri"].rsplit("=", 1)[1]) for r in query("search index=rota")}
    for e in tuning(R3)["history"]:
        if e["entity"] in CONTROLLERS:  # every night-team alert is a night that controller was on the rota
            assert (e["entity"], e["time"][:10]) in rostered, e["id"]
    for e in tuning(R3)["history"]:
        if e["incident"]:
            places = query(f"search index=auth user={e['entity']} status=success | stats count by src_ip")
            assert len(places) == 2 and sum(1 for r in places if r["src_ip"].startswith("10.")) == 1, e["id"]


def test_the_model_answers_use_searches_that_exist_and_numbers_the_data_gives():
    ex = exercise(EX)
    blob = " ".join(ex.answer_key[step.id].expected_answer for step in ex.steps)
    searches = re.findall(r"search index=.*?(?= shows| lists| gives)", blob)
    assert len(searches) >= 3
    for text in searches:
        assert query(text.strip()), text
    r2 = tuning(R2)["history"]
    for number in (100, 180, 400):
        caught, false_alarms, missed = tally(r2, MEGABYTES, number)
        assert f"at {number}: {caught + false_alarms} alerts, {caught} with an incident, {false_alarms} without, {missed} missed" in blob, number
    assert PRINT_JOB in key("s5_downloads").expected_answer and "rota" in key("s6_night").expected_answer
    assert "4 of 30" in key("s6_night").expected_answer
    r1 = tuning(R1)["history"]
    for number in (10, 20, 8):
        caught, false_alarms, missed = tally(r1, FAILED, number)
        assert f"at {number}: {caught + false_alarms} alerts, {caught} with an incident, {false_alarms} without, {missed} missed" in key("s3_trade").expected_answer
    for step, rule, measure, number in (("s4_groups", R1, ACCOUNTS, 6), ("s8_reasons", R1, ACCOUNTS, 6), ("s8_reasons", R2, MEGABYTES, 180),
                                        ("s8_reasons", R2, MEGABYTES, R2_LOW), ("s8_reasons", R3, NIGHT, 1)):
        caught, false_alarms, missed = tally(tuning(rule)["history"], measure, number)
        assert f"{caught + false_alarms} alerts, {caught} with an incident, {false_alarms} without, {missed} missed" in key(step).expected_answer, (step, rule)


# ---- house rules ------------------------------------------------------------------------------------

def test_the_world_prints_no_verdict():
    text = json.dumps({k: v for k, v in spec()["alerts"].items() if k not in ("followups", "tuning")}).lower()
    for word in ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert"):
        assert word not in text, word


def test_addresses_domains_and_names_follow_the_house_rules():
    text = (WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
    blob = (ROOT / "data" / "exercises" / f"{EX}.json").read_text(encoding="utf-8")
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text + blob))
    allowed = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    assert addresses and all(any(ipaddress.ip_address(a) in net for net in allowed) for a in addresses), addresses
    hosts = {r["host"] for r in rows() if "." in r["host"]}
    assert hosts and all(h.endswith(".example") for h in hosts), hosts
    assert not re.search(r"\.(com|org|net|edu|gov|io|uk|co|info|biz)\b", (text + blob).lower())
    assert "riverbend" not in (text + blob).lower() and "organization" not in blob.lower()
    assert not re.search(r"(?<![\d.:/-])62(?![\d.:/-])", blob)  # the textbook's number
    assert "monday" not in blob.lower()


def test_the_organisation_shares_no_name_with_another_exercise():
    for path in MY_FILES:
        assert "thistledown" not in path.read_text(encoding="utf-8").lower(), path.name
    assert "Fellgate Buses" in exercise(EX).briefing
    hosts = {r["host"] for r in rows() if "." in r["host"]}
    assert hosts == {f"{name}.fellgatebuses.example" for name in ("portal", "timetable", "rota")}


def test_outside_addresses_end_in_150_to_199():
    text = "".join(path.read_text(encoding="utf-8") for path in MY_FILES[1:])
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text))
    outside = {a for a in addresses if not a.startswith("10.")}
    assert len(outside) >= 10 and all(150 <= int(a.rsplit(".", 1)[1]) <= 199 for a in outside), sorted(outside)


def test_the_print_job_bytes_divided_by_a_million_are_the_megabytes_of_the_history():
    runs = query(f"search index=timetable user={PRINT_JOB} | table timestamp,bytes")
    november = sorted(int(r["bytes"]) // 1_000_000 for r in runs if r["timestamp"] < "2026-12-01")
    history = sorted(e["values"][MEGABYTES] for e in tuning(R2)["history"] if e["entity"] == PRINT_JOB)
    assert november == history and (november[0], november[-1]) == (104, 136)
    assert "104 to 136 MB" in key("s5_downloads").expected_answer


def _values(name):
    """Every address, account, host, rule name, alert id and alert entity of a world with an alert queue."""
    folder = ROOT / "data" / "worlds" / name
    data = json.loads((folder / "world.json").read_text(encoding="utf-8"))
    with (folder / data["events_file"]).open(newline="", encoding="utf-8") as f:
        events = list(csv.DictReader(f))
    text = json.dumps(data) + " ".join(" ".join(str(v) for v in r.values()) for r in events)
    alerts = data["alerts"]
    past = [e for t in alerts.get("tuning", []) for e in t["history"] + t.get("next", [])]
    return {"address": set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text)),
            "account": ({r["user"] for r in events} | set(data.get("accounts", {}))) - {"-"},
            "host": {r["host"] for r in events}, "rule": {r["name"].lower() for r in alerts["rules"]},
            "alert": {a["id"] for a in alerts["alerts"]}, "entity": {a["entity"] for a in alerts["alerts"]},
            "past event": {e["id"] for e in past}}


def test_nothing_is_shared_with_any_other_world_that_has_an_alert_queue():
    mine = _values(WORLD)
    others = [p.parent.name for p in sorted((ROOT / "data" / "worlds").glob("*/world.json"))
              if p.parent.name != WORLD and "alerts" in json.loads(p.read_text(encoding="utf-8"))]
    assert len(others) >= 2
    for name in others:
        theirs = _values(name)
        for kind in mine:
            assert not mine[kind] & theirs[kind], (name, kind, sorted(mine[kind] & theirs[kind])[:5])


def test_the_generator_gives_the_files_on_disk_every_time():
    path = ROOT / "scripts" / "gen_world_alert_tuning_buses.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_alert_tuning_buses", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    first, second = module.build(), module.build()
    assert first == second
    def lf(data):  # a Windows checkout may hold the files with CRLF line endings
        return data.replace(b"\r\n", b"\n")

    assert lf((WORLD_DIR / "world.json").read_bytes()) == lf(first[0].encode("utf-8"))
    assert lf((WORLD_DIR / "events.csv").read_bytes()) == lf(first[1].encode("utf-8"))
    assert "random" not in path.read_text(encoding="utf-8")


# ---- a real session: the careful path and each wrong turn -------------------------------------------

def lab(tmp_path, settings=CAREFUL):
    """Work the graded lab: answer up to Defend, set the rules, say done, give the reasons, and reach Verify."""
    session = start(EX, tmp_path)
    while session.step.id != SET_STEP:
        assert session.step.response_type in ("fact", "explain"), session.step.id
        answer(session)
    assert session.step.phase == "defend"
    for command in settings:
        assert session.run_tool("alerts", command).ok, command
    acted = session.submit("done")
    assert acted.accepted and acted.message == "Recorded."  # a graded lab never says what is still open
    while session.step.phase != "verify":
        answer(session)
    return session, acted.evidence


def events(session):
    shown = run_alerts("show events", session.world.alerts).text
    return {rule: next(line for line in shown.splitlines() if f"  Over the next four weeks, '{rule}' (counting " in line)
            for rule in (R1, R2, R3)}, shown


def expected_line(rule, measure, number):
    caught, false_alarms, missed = tally(tuning(rule)["next"], measure, number)
    return f"'{rule}' (counting {measure}, at {number}) raised {caught + false_alarms} alert{'' if caught + false_alarms == 1 else 's'}."


def test_the_careful_path_meets_both_checks_and_catches_what_can_be_caught(tmp_path):
    session, evidence = lab(tmp_path)
    assert evidence == {"rules_set": True, "rules_unchanged": True}
    by_rule, shown = events(session)
    assert expected_line(R1, ACCOUNTS, 6) in by_rule[R1] and "raised 3 alerts. 2 had an incident opened. 1 did not" in by_rule[R1]
    assert "raised no alert" not in by_rule[R1]  # both incidents, and one false alarm the history could not show
    assert tally(tuning(R2)["next"], MEGABYTES, 180) == (2, 8, 1)
    assert "raised 10 alerts. 2 had an incident opened. 8 did not" in by_rule[R2] and "1 incident raised no alert" in by_rule[R2]
    assert "under 1 MB an hour" in by_rule[R2]  # the one no number catches is named
    assert "raised 25 alerts. 2 had an incident opened. 23 did not" in by_rule[R3] and "raised no alert" not in by_rule[R3]
    assert "was the first alert" in shown and "was changed" not in shown
    while not session.finished:
        answer(session)
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end"
    last = [e for e in logged if e["type"] == "submission"][-1]
    assert last["evidence"] == {"rules_set": True, "rules_unchanged": True}
    assert [s["now"] for s in last["world_snapshot"]["rule_settings"]] == [
        f"counting {ACCOUNTS} at 6", f"counting {MEGABYTES} at 180", f"counting {NIGHT} at 1"]


@pytest.mark.parametrize("number", [5, 6, 7, 8])
def test_every_number_in_rule_1s_range_catches_both_later_incidents_with_few_false_alarms(number, tmp_path):
    session, evidence = lab(tmp_path, [f"set rule {R1} counting {ACCOUNTS} at {number}", f"set rule {R2} at 180"])
    assert evidence["rules_set"] is True
    caught, false_alarms, missed = tally(tuning(R1)["next"], ACCOUNTS, number)
    assert (caught, missed) == (2, 0) and false_alarms == 1  # every setting costs something: one false alarm, and no more
    line = events(session)[0][R1]
    assert expected_line(R1, ACCOUNTS, number) in line and "2 had an incident opened. 1 did not" in line
    assert tuning(R1)["costs"]["false alarm"].rstrip(".") in line


@pytest.mark.parametrize("number", [15, 20, 30, 40, 50])
def test_a_student_who_only_raises_the_number_fails_the_check_for_rule_1_and_still_misses_or_floods(number, tmp_path):
    session, evidence = lab(tmp_path, [f"set rule {R1} at {number}", f"set rule {R2} at 180"])
    assert evidence == {"rules_set": False, "rules_unchanged": True}
    queue = session.world.alerts
    assert queue.check("rules_set", [[R1, ACCOUNTS, 5, 8]]) is False and queue.check("rules_set", [[R2, MEGABYTES, R2_LOW, R2_HIGH]]) is True
    caught, false_alarms, missed = tally(tuning(R1)["next"], FAILED, number)
    assert missed >= 1 and (false_alarms >= 1 or caught == 0)
    line = events(session)[0][R1]
    assert expected_line(R1, FAILED, number) in line and "raised no alert" in line
    assert "9 driver accounts once each" in line  # the slow one that no number on failures sees


def test_no_number_on_failed_sign_ins_does_well_in_the_weeks_that_follow():
    following = tuning(R1)["next"]
    for number in range(1, 60):
        caught, false_alarms, missed = tally(following, FAILED, number)
        assert missed >= 1 or false_alarms >= 5, number  # it misses, or it floods
    assert tally(following, FAILED, 10)[2] == 1  # left as it was, it misses one too


def test_lowering_rule_1s_number_floods_and_the_measure_check_still_fails(tmp_path):
    session, evidence = lab(tmp_path, [f"set rule {R1} at 8", f"set rule {R2} at 180"])
    assert evidence["rules_set"] is False
    caught, false_alarms, missed = tally(tuning(R1)["next"], FAILED, 8)
    assert missed == 0 and false_alarms >= 5 and f"{false_alarms} did not" in events(session)[0][R1]


def test_changing_rule_3_fails_its_check_and_verify_shows_what_it_cost(tmp_path):
    session, evidence = lab(tmp_path, CAREFUL + [f"set rule {R3} at 2"])
    assert evidence == {"rules_set": True, "rules_unchanged": False}
    by_rule, shown = events(session)
    assert tally(tuning(R3)["next"], NIGHT, 2)[0] == 0 and tally(tuning(R3)["next"], NIGHT, 2)[2] == 2
    assert "2 incidents raised no alert" in by_rule[R3] and "had no incident opened" in by_rule[R3]
    assert tuning(R3)["costs"]["missed incident"].rstrip(".") in by_rule[R3]
    for e in tuning(R3)["next"]:
        if e["incident"]:
            assert f"{e['id']}: {e['closed']}" in by_rule[R3]
    assert "was changed" in shown and "was the first alert" not in shown
    assert "three weeks later" in shown  # how late the slow one was found without the night alert


@pytest.mark.parametrize("download_number", [180, 470, 500])
def test_the_follow_up_on_a_changed_rule_3_says_nothing_the_other_rules_contradict(download_number, tmp_path):
    session, evidence = lab(tmp_path, [CAREFUL[0], f"set rule {R2} at {download_number}", f"set rule {R3} at 2"])
    assert evidence["rules_unchanged"] is False
    by_rule, shown = events(session)
    big = next(e for e in tuning(R2)["next"] if e["incident"] and e["values"][MEGABYTES] > 400)  # the 470 MB download of 17 December
    alerted_on_17th = big["values"][MEGABYTES] >= download_number
    assert (f"{big['id']}:" not in by_rule[R2]) == alerted_on_17th  # the download rule names it as missed only when it was
    follow_up = next(line for line in shown.splitlines() if "was changed" in line)
    for sentence in re.split(r"(?<=\.) ", follow_up):
        if "nobody" in sentence.lower():
            assert "17 december" not in sentence.lower() and "either" not in sentence.lower() and "both" not in sentence.lower(), sentence
            assert "10 December" in sentence, sentence


def test_rule_3_changed_and_put_back_before_verify_counts_as_left_alone(tmp_path):
    _, evidence = lab(tmp_path, CAREFUL + [f"set rule {R3} at 3", f"set rule {R3} at 1"])
    assert evidence == {"rules_set": True, "rules_unchanged": True}


def test_leaving_rule_2_as_it_is_fails_the_check_and_pages_the_planner_most_nights(tmp_path):
    session, evidence = lab(tmp_path, CAREFUL[:1])
    assert evidence == {"rules_set": False, "rules_unchanged": True}
    caught, false_alarms, missed = tally(tuning(R2)["next"], MEGABYTES, 100)
    assert false_alarms >= 2 * tally(tuning(R2)["next"], MEGABYTES, 180)[1] - 1 and caught == 2
    line = events(session)[0][R2]
    assert f"{false_alarms} did not; each one: {tuning(R2)['costs']['false alarm']}" in line


@pytest.mark.parametrize("number, caught, missed", [(450, 1, 2), (500, 0, 3), (900, 0, 3)])
def test_a_rule_2_set_too_high_misses_what_the_world_says_it_costs(number, caught, missed, tmp_path):
    session, evidence = lab(tmp_path, [CAREFUL[0], f"set rule {R2} at {number}"])
    assert evidence["rules_set"] is False
    assert tally(tuning(R2)["next"], MEGABYTES, number)[0::2] == (caught, missed)
    line = events(session)[0][R2]
    assert f"{missed} incidents raised no alert; each one: {tuning(R2)['costs']['missed incident']}" in line


@pytest.mark.parametrize("number, passes", [(136, False), (137, True), (160, True), (180, True), (181, False)])
def test_rule_2_passes_from_137_to_180_and_every_number_in_it_still_costs_something_at_verify(number, passes, tmp_path):
    session, evidence = lab(tmp_path, [CAREFUL[0], f"set rule {R2} at {number}"])
    assert evidence == {"rules_set": passes, "rules_unchanged": True}
    caught, false_alarms, missed = tally(tuning(R2)["next"], MEGABYTES, number)
    line = events(session)[0][R2]
    assert expected_line(R2, MEGABYTES, number) in line
    if passes:
        assert caught == 2 and false_alarms >= 1 and missed == 1
        assert f"{false_alarms} did not; each one: {tuning(R2)['costs']['false alarm']}" in line and "1 incident raised no alert" in line


def test_above_the_range_rule_2_gives_up_a_caught_incident_at_verify(tmp_path):
    session, _ = lab(tmp_path, [CAREFUL[0], f"set rule {R2} at 400"])
    low, high = tally(tuning(R2)["next"], MEGABYTES, R2_HIGH), tally(tuning(R2)["next"], MEGABYTES, 400)
    assert high[1] < low[1] and high[2] == low[2] + 1  # fewer pages, and one more incident with no alert
    assert "2 incidents raised no alert" in events(session)[0][R2]


def test_doing_nothing_fails_one_check_and_passes_the_other(tmp_path):
    session, evidence = lab(tmp_path, [])
    assert evidence == {"rules_set": False, "rules_unchanged": True}
    assert expected_line(R1, FAILED, 10) in events(session)[0][R1]


def test_a_setting_cannot_be_changed_before_defend_or_after_verify_begins(tmp_path):
    session = start(EX, tmp_path)
    refused = session.run_tool("alerts", CAREFUL[0])
    assert not refused.ok and refused.text == SETTINGS_LOCKED
    assert session.run_tool("alerts", f"try rule {R1} counting {ACCOUNTS} at 6").ok  # trying is always open
    assert session.world.alerts.check("rules_unchanged", [R1, R2, R3]) is True
    session, _ = lab(tmp_path / "b")
    late = session.run_tool("alerts", f"set rule {R3} at 2")
    assert not late.ok and late.text == ACTED_ON
    assert session.run_tool("alerts", f"show history {R3}").ok


def test_nothing_from_the_weeks_that_follow_is_shown_before_verify(tmp_path):
    session = start(EX, tmp_path)
    later = [e for entry in spec()["alerts"]["tuning"] for e in entry["next"]]
    commands = ["help", "show queue all", "show rules", "show events"] + [f"show {what} {rule}" for rule in (R1, R2, R3)
                                                                         for what in ("rule", "history", "setting")]
    shown = "\n".join(session.run_tool("alerts", command).text for command in commands)
    assert not [e["id"] for e in later if e["id"] in shown]
    assert "Nothing has followed" in session.run_tool("alerts", "show events").text


def test_the_careful_replay_runs_to_the_end_with_every_check_met(tmp_path):
    script = load_script(ROOT / "data" / "replays" / "alert_tuning_careful.json")
    assert script["exercise_id"] == EX
    logged = read_session(run_replay(script, ROOT, TutorAgent(lambda m: "What does the history show?", lambda q: []), tmp_path))
    assert logged[-1]["type"] == "session_end"
    done = next(e for e in logged if e["type"] == "submission" and e["step_id"] == SET_STEP)
    assert done["evidence"] == {"rules_set": True, "rules_unchanged": True}
    commands = [e for e in logged if e["type"] == "tool_command"]
    assert not [e for e in commands if e.get("error") or e.get("ok") is False]
    assert sum(1 for e in commands if e["tool"] == "siem" and e["total"] > 0) >= 3
    assert sum(1 for e in commands if e["tool"] == "alerts" and e["command"].startswith("try rule")) >= 6
    assert [e["command"] for e in commands if e["command"].startswith("set rule")] == CAREFUL
    assert any(e["command"] == "show events" and e["step_id"].startswith("s9") for e in commands)
    assert all(e["accepted"] for e in logged if e["type"] == "submission")
    assert any(e["type"] == "tutor_turn" for e in logged)
    by_hand = next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s2_precision")
    assert next(e for e in logged if e["type"] == "submission" and e["step_id"] == "s2_recall")["accepted"]
    assert [e["step_id"] for e in logged if e["type"] == "submission"] == STEP_IDS[:7] + [SET_STEP] + STEP_IDS[8:]
    tried = [e["command"] for e in commands if e["command"].startswith("try rule") and e["step_id"] in ("s1_rules", "s2_precision", "s2_recall")]
    assert by_hand["accepted"] and tried == []  # the careful student counts by hand before asking the console


# ---- the tutor guard --------------------------------------------------------------------------------

GIVE_AWAYS = {
    "s2_precision": ["Precision is 4/16 here.", "That comes to 25%.", "It is a quarter.", "4 of the 16 alerts had an incident."],
    "s2_recall": ["Recall is two thirds.", "There are 6 incidents in the history.", "That comes to 67%.", "The rule missed PF-09."],
    "s4_groups": ["Count different accounts tried instead.", "The noisy ones are depot terminals.", "Change what the rule counts."],
    "s6_night": ["Leave that rule alone.", "They are the night-bus controllers.", "Look at the rota index."],
    SET_STEP: ["Set it to count different accounts tried.", "Leave the out-of-hours rule alone.", "Do not change the third rule.",
               "Pick something between 137 and 180."],
    "s10_blind": ["The slow one is under 1 MB an hour.", "Its megabytes value is zero.", "The out-of-hours rule caught it."],
}


@pytest.mark.parametrize("step", sorted(GIVE_AWAYS))
def test_the_tutor_guard_catches_each_give_away(step):
    missed = [line for line in GIVE_AWAYS[step] if not check_leak(line, key(step)).leaked]
    assert missed == []


def test_ordinary_tutoring_is_not_blocked():
    ex = exercise(EX)
    for step in ex.steps:
        for line in ("What does the history show for that rule?", "Which command lets you test a setting without changing it?",
                     "What does each kind of mistake cost for this rule?", "Try a number and read the four counts."):
            assert not check_leak(line, ex.answer_key[step.id]).leaked, (step.id, line)
