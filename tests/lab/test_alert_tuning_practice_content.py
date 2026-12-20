"""The shipped practice for tuning an alert rule: the youth football league's registration site.

These pin the teaching points on the real files: the fractions the student counts by hand are the ones the
console's counts give, moving the number trades one mistake for the other, counting a different thing does
better than any number, and the walk-through's own commands finish it with the rule set in the Defend phase.
"""
import importlib.util
import ipaddress
import json
import re

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.lab.alerts import SETTINGS_LOCKED, AlertQueue, run_alerts
from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.world import World

PRACTICE, WORLD = "alert_tuning_practice", "alert_tuning_league"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
RULE = "Wrong passwords from one address"
PASSWORDS, ACCOUNTS = "wrong passwords", "accounts tried"
ACTIONS = {"p18_set": [f"set rule {RULE} counting {ACCOUNTS} at 4"]}
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert")


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def tuning():
    return spec()["alerts"]["tuning"][0]


def queue():
    return AlertQueue.from_spec(spec()["alerts"])


def counts(command, q=None):
    """The four numbers 'try rule' prints: raised, with an incident, with none, missed."""
    result = run_alerts(command, q or queue())
    assert result.ok, (command, result.text)
    return tuple(int(n) for n in re.findall(r": (\d+)", result.text))


def steps():
    return {s.id: s for s in exercise(PRACTICE).steps}


def key(step_id):
    return exercise(PRACTICE).answer_key[step_id]


def all_text():
    return ((WORLD_DIR / "world.json").read_text(encoding="utf-8") + (WORLD_DIR / "events.csv").read_text(encoding="utf-8")
            + (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8"))


# ---- shape ----------------------------------------------------------------------------------------

def test_the_practice_loads_fits_its_world_and_is_named_as_the_brief_says():
    ex = exercise(PRACTICE)
    assert ex.title == "Practice: Tuning an Alert Rule" and ex.mode == "practice" and ex.track == "cyber"
    assert ex.tool == "alerts" and ex.tools == ["alerts"] and ex.world == WORLD
    assert exercise_fits_world(ex, World.load(WORLD_DIR)) is None
    assert 15 <= len(ex.steps) <= 20
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert not any(s.criterion_id for s in ex.steps) and ex.rubric["criteria"] == []
    assert "football" in ex.briefing.lower() and "not graded" in ex.briefing


def test_every_step_can_be_answered_and_no_screen_gives_its_answer_away():
    ex, q = exercise(PRACTICE), queue()
    for step in ex.steps:
        k = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert k.accept_terms and answer_matches(k.expected_answer, k), step.id
            assert k.feedback, step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", k), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert k.state_check and step.teach, step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id
            assert command_matches(step.example_command, k), step.id
            assert k.expected_answer != step.example_command, step.id
            if step.phase != "verify":
                assert run_alerts(step.example_command, q).ok, step.id


def test_the_world_has_one_tunable_rule_with_two_measures_and_a_history_small_enough_to_count():
    entries = spec()["alerts"]["tuning"]
    assert len(entries) == 1 and entries[0]["rule"] == RULE
    assert entries[0]["measures"] == [PASSWORDS, ACCOUNTS]
    assert entries[0]["setting"] == {"measure": PASSWORDS, "number": 8}
    assert 28 <= len(entries[0]["history"]) <= 32 and 8 <= len(entries[0]["next"]) <= 15
    for event in entries[0]["history"] + entries[0]["next"]:
        assert event["values"][ACCOUNTS] <= event["values"][PASSWORDS], event["id"]  # an account tried is at least one wrong password
    times = [e["time"] for e in entries[0]["history"]]
    assert times == sorted(times) and max(times) < min(e["time"] for e in entries[0]["next"])
    assert max(e["time"] for e in entries[0]["next"]) < entries[0]["review_time"]


def test_the_steps_teach_in_the_order_the_design_gives():
    ex = exercise(PRACTICE)
    ids = [s.id for s in ex.steps]
    commands = [(s.id, s.example_command) for s in ex.steps if s.response_type == "run"]
    order = [c.split(RULE)[0].strip() + (" counting" if " counting " in c else "") for _, c in commands]
    assert order == ["show rules", "show rule", "show setting", "show history", "try rule", "try rule", "try rule",
                     "try rule counting", "show events"]
    numbers = [int(c.rsplit(" at ", 1)[1]) for _, c in commands if c.startswith("try rule")]
    assert numbers[0] == 8 and numbers[1] < 8 < numbers[2]  # the setting in force, then down, then up
    by = {name: ids.index(name) for name in ids}
    assert by["p07_precision"] < by["p08_recall"] < by["p09_try"]  # counted by hand before any command gives the counts
    assert by["p16_measure_read"] < by["p17_base"] < by["p18_set"] < by["p19_events"]
    assert steps()["p18_set"].phase == "defend" and steps()["p18_set"].response_type == "action"
    assert [s.phase for s in ex.steps if "set rule" in s.teach + s.prompt] == ["defend"]


def test_the_two_mistakes_get_both_of_their_names_before_the_history_is_read():
    ex = exercise(PRACTICE)
    early = " ".join(s.teach for s in ex.steps[:[s.id for s in ex.steps].index("p06_history")]).lower()
    for words in ("false alarm", "false positive", "missed incident", "false negative"):
        assert words in early, words
    later = " ".join(s.teach for s in ex.steps).lower()
    assert "precision" in later and "recall" in later and "base rate" in later


# ---- the numbers ----------------------------------------------------------------------------------

def test_the_hand_counts_are_what_try_rule_gives_at_the_setting_in_force():
    history = tuning()["history"]
    alerted = [e for e in history if e["values"][PASSWORDS] >= 8]
    incidents = [e for e in history if e["incident"]]
    caught = [e for e in alerted if e["incident"]]
    raised, with_incident, without, missed = counts(steps()["p09_try"].example_command)
    assert (raised, with_incident, without, missed) == (len(alerted), len(caught), len(alerted) - len(caught),
                                                        len(incidents) - len(caught)) == (10, 3, 7, 1)
    precision, recall = key("p07_precision"), key("p08_recall")
    assert f"{with_incident} out of {raised}" in precision.expected_answer
    assert f"{with_incident} out of {with_incident + missed}" in recall.expected_answer
    for said in ("3 out of 10", "3/10", "0.3", "30%", "30 percent", "three out of ten"):
        assert answer_matches(said, precision), said
    for said in ("3 out of 4", "3/4", "0.75", "75%", "75 percent", "three quarters"):
        assert answer_matches(said, recall), said
    for wrong in ("3 out of 4", "7 out of 10", "0.75", "10", "3", "30", "3 out of 30"):
        assert not answer_matches(wrong, precision), wrong
    for wrong in ("3 out of 10", "1 out of 4", "0.3", "4", "3", "75", "4 out of 30"):
        assert not answer_matches(wrong, recall), wrong
    missed_one = next(e for e in incidents if e not in caught)
    assert missed_one["id"] in recall.expected_answer and missed_one["closed"].startswith("No alert.")


def test_the_history_table_shows_what_the_hand_count_needs():
    shown = run_alerts(f"show history {RULE}", queue()).text
    lines = shown.splitlines()[2:]
    assert len(lines) == len(tuning()["history"]) == 30
    assert sum(1 for line in lines if re.search(r"\byes\s+(yes|no)\b", line)) == 10  # ALERTED yes
    assert sum(1 for line in lines if re.search(r"\byes\s+yes\b", line)) == 3
    assert sum(1 for line in lines if re.search(r"\b(yes|no)\s+yes\b", line)) == 4  # INCIDENT yes
    assert "precision" not in shown.lower() and "recall" not in shown.lower() and "%" not in shown


def test_moving_the_number_down_raises_alerts_and_lowers_misses_and_up_does_the_reverse():
    now = counts(steps()["p09_try"].example_command)
    down = counts(steps()["p10_lower"].example_command)
    up = counts(steps()["p12_higher"].example_command)
    assert down[0] > now[0] > up[0]  # alerts raised
    assert down[3] < now[3] < up[3]  # incidents missed
    assert down == (16, 4, 12, 0) and up == (4, 2, 2, 2)
    assert down[1] / down[0] < now[1] / now[0] < up[1] / up[0]  # precision falls as the number falls
    assert answer_matches("16 alerts and 0 missed", key("p11_lower_read")) and answer_matches("sixteen, none missed", key("p11_lower_read"))
    assert not answer_matches("10 alerts and 1 missed", key("p11_lower_read"))
    assert answer_matches("4 alerts, 2 missed", key("p13_higher_read")) and not answer_matches("4 alerts, 0 missed", key("p13_higher_read"))
    for step_id, got in (("p11_lower_read", down), ("p13_higher_read", up)):
        assert f"{got[0]} alerts and {got[3]} missed" in key(step_id).expected_answer


def test_counting_the_other_thing_beats_every_number_on_the_first_and_still_alerts_falsely_half_the_time():
    other = counts(steps()["p15_measure"].example_command)
    assert other == (8, 4, 4, 0)
    q = queue()
    for number in range(1, 30):  # no number on wrong passwords does as well on both mistakes
        _, _, without, missed = counts(f"try rule {RULE} counting {PASSWORDS} at {number}", q)
        assert not (without <= other[2] and missed <= other[3]), number
    for number in range(1, 15):  # and no number on accounts tried is free of both mistakes: the base-rate lesson stands
        _, _, without, missed = counts(f"try rule {RULE} counting {ACCOUNTS} at {number}", q)
        assert without + missed > 0, number
    assert answer_matches("4 false alarms and none missed", key("p16_measure_read"))
    assert not answer_matches("7 false alarms and 1 missed", key("p16_measure_read"))
    history = tuning()["history"]
    incidents = sum(1 for e in history if e["incident"])
    assert (incidents, len(history) - incidents) == (4, 26)
    assert answer_matches("4 did and 26 did not", key("p17_base")) and not answer_matches("4 did and 4 did not", key("p17_base"))
    assert "base rate" in steps()["p17_base"].teach.lower()


@pytest.mark.parametrize("said", ["16 alerts and no missed incidents", "16 alerts, no misses", "sixteen alerts, missed no incidents",
                                  "16 alerts and it caught all 4 incidents", "16 alerts, caught every incident", "16 alerts, 0 missed",
                                  "16 alerts, zero missed"])
def test_a_lower_number_read_in_plain_words_is_accepted(said):
    assert answer_matches(said, key("p11_lower_read")), said


@pytest.mark.parametrize("said", ["4 false alarms, no missed incidents", "4 false alarms, no misses", "four false alarms and it caught all",
                                  "4 false alarms, caught every incident", "4 false alarms, 0 missed", "4 false alarms, zero missed"])
def test_counting_accounts_read_in_plain_words_is_accepted(said):
    assert answer_matches(said, key("p16_measure_read")), said


@pytest.mark.parametrize("step_id, said", [("p11_lower_read", "10 alerts and no missed incidents"),
                                           ("p11_lower_read", "12 alerts, caught every incident"),
                                           ("p11_lower_read", "8 alerts, no misses"),
                                           ("p16_measure_read", "7 false alarms, no missed incidents"),
                                           ("p16_measure_read", "12 false alarms, caught all of them")])
def test_a_wrong_count_of_alerts_still_fails_however_the_misses_are_put(step_id, said):
    assert not answer_matches(said, key(step_id)), said


@pytest.mark.parametrize("said", ["3 out of the 10", "3 of the 10", "three out of 10", "3 out of ten", ".3", "three of the ten",
                                  "three out of the ten", "3 of ten", "three of 10"])
def test_close_forms_of_the_precision_are_accepted(said):
    assert answer_matches(said, key("p07_precision")), said


@pytest.mark.parametrize("said", ["3 of the 4", "3 out of the 4", "three out of four", ".75", "three out of 4", "3 out of four",
                                  "three of the four", "three out of the four", "3 of four", "three of 4"])
def test_close_forms_of_the_recall_are_accepted(said):
    assert answer_matches(said, key("p08_recall")), said


def test_the_outside_addresses_keep_to_this_world_s_own_range():
    # Other worlds with an alert queue take outside addresses ending 150 to 199; this one keeps to 220 to 249.
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", all_text()))
    outside = {a for a in addresses if not a.startswith("10.")}
    assert outside and all(220 <= int(a.rsplit(".", 1)[1]) <= 249 for a in outside), sorted(
        a for a in outside if not 220 <= int(a.rsplit(".", 1)[1]) <= 249)


def test_the_weeks_that_follow_reward_the_new_setting_and_would_have_cost_the_old_one():
    q = queue()
    assert run_alerts(ACTIONS["p18_set"][0], q).ok
    q.reveal_followups(lambda name, value: False)
    shown = run_alerts("show events", q).text
    assert f"'{RULE}' (counting {ACCOUNTS}, at 4) raised 3 alerts. 2 had an incident opened. 1 did not" in shown
    assert "raised no alert" not in shown and tuning()["costs"]["false alarm"] in shown
    assert answer_matches("3 alerts, 1 with no incident", key("p20_result")) and not answer_matches("5 alerts, 4 with none", key("p20_result"))
    old = queue()
    old.reveal_followups(lambda name, value: False)
    left = run_alerts("show events", old).text
    assert "raised 5 alerts. 1 had an incident opened. 4 did not" in left and "1 incident raised no alert" in left
    assert "5 alerts" in key("p20_result").expected_answer


def test_nothing_from_the_weeks_that_follow_is_shown_before_verify():
    q, following = queue(), tuning()["next"]
    shown = " ".join(run_alerts(c, q).text for c in ("show queue all", "show rules", f"show rule {RULE}", f"show setting {RULE}",
                                                    f"show history {RULE}", f"try rule {RULE} at 8", "show events", "help"))
    seen_before = {e["entity"] for e in tuning()["history"]}  # the clubhouse tablets come back; no other address does
    for event in following:
        assert event["id"] not in shown, event["id"]
        assert event["entity"] not in shown or event["entity"] in seen_before, event["id"]
    exercise_text = (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8")
    assert not [e["id"] for e in following if e["id"] in exercise_text or e["entity"] in exercise_text]


# ---- played through a session ---------------------------------------------------------------------

def test_the_practice_runs_from_start_to_finish_on_the_commands_it_teaches(tmp_path):
    session = start(PRACTICE, tmp_path)
    while not session.finished:
        step = session.step
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            result = session.run_tool("alerts", step.example_command)
            assert result.ok, (step.id, result.text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            assert step.phase == "defend"
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in ACTIONS[step.id]:
                assert session.run_tool("alerts", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            if step.phase != "defend" and step.phase != "verify":
                refused = session.run_tool("alerts", ACTIONS["p18_set"][0])  # the rule is the league's until Defend
                assert not refused.ok and refused.text == SETTINGS_LOCKED, step.id
            assert answer(session).model_answer or step.response_type == "explain"
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end" and logged[0]["mode"] == "practice"
    assert session.world.alerts.check("rules_set", [[RULE, ACCOUNTS, 4, 4]]) is True
    shown = run_alerts("show events", session.world.alerts).text
    assert "raised 3 alerts" in shown
    fixed = session.world.alerts
    assert not run_alerts(f"set rule {RULE} at 9", fixed).ok  # fixed once Verify has begun


def test_a_wrong_setting_is_named_as_still_open_in_the_practice(tmp_path):
    session = start(PRACTICE, tmp_path)
    while session.step.id != "p18_set":
        step = session.step
        if step.response_type == "run":
            session.run_tool("alerts", step.example_command)
            assert session.submit("").accepted, step.id
        else:
            answer(session)
    for command in (f"set rule {RULE} at 6", f"set rule {RULE} counting {ACCOUNTS} at 7"):
        assert session.run_tool("alerts", command).ok
        refused = session.submit("done")
        assert not refused.accepted and "a rule is not set" in refused.message


# ---- house rules ----------------------------------------------------------------------------------

def test_the_queue_prints_no_verdict_outside_the_history():
    text = json.dumps({k: v for k, v in spec()["alerts"].items() if k not in ("followups", "tuning")}).lower()
    for word in VERDICT_WORDS:
        assert word not in text, word


def test_addresses_domains_and_forbidden_names():
    text = all_text()
    addresses = set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text))
    allowed = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    assert addresses and all(any(ipaddress.ip_address(a) in net for net in allowed) for a in addresses), addresses
    domains = set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", text.lower())) - {"world.json", "events.csv"}
    named = {d for d in domains if not re.fullmatch(r"[a-z]\.[a-z]+", d)}  # an account name is not a domain
    assert named and all(d.endswith(".example") for d in named), sorted(d for d in named if not d.endswith(".example"))
    lowered = text.lower()
    assert "riverbend" not in lowered and "monday" not in lowered and "organization" not in lowered
    assert not re.search(r"(?<![\d.])62(?![\d.])", text)  # the textbook's count of ordinary bursts
    assert sum(1 for e in tuning()["history"] if e["incident"]) != 5  # and its count of attacks


def test_the_league_s_members_are_children_and_none_is_described():
    lowered = all_text().lower()
    for word in ("year-old", "years old", "aged ", "under-", "under 1", "birthday", "date of birth", "his ", "her ", "son", "daughter",
                 "boy", "girl", "pupil", "school"):
        assert not re.search(rf"(?<![a-z]){re.escape(word)}", lowered), word
    entry = tuning()
    for event in entry["history"] + entry["next"]:
        assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", event["entity"]), event["id"]  # an address, never a person


def _values(data):
    text = json.dumps(data)
    alerts = data["alerts"]
    past = [e for t in alerts.get("tuning", []) for e in t["history"] + t.get("next", [])]
    return {"address": set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", text)),
            "account": set(re.findall(r"\b[a-z]\.[a-z]{3,}\b", text)) | set(data.get("accounts", {})),
            "domain": set(re.findall(r"[a-z0-9-]+\.example\b", text)),
            "rule": {r["name"].lower() for r in alerts["rules"]},
            "id": {a["id"].lower() for a in alerts["alerts"]} | {e["id"].lower() for e in past},
            "entity": {a["entity"] for a in alerts["alerts"]}}


def test_nothing_is_shared_with_any_other_world_that_has_an_alert_queue():
    mine = _values(spec())
    others = []
    for path in sorted((ROOT / "data" / "worlds").glob("*/world.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if path.parent.name != WORLD and isinstance(data.get("alerts"), dict):
            others.append(path.parent.name)
            theirs = _values(data)
            events = (path.parent / data["events_file"]).read_text(encoding="utf-8")
            theirs["address"] |= set(re.findall(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])", events))
            theirs["account"] |= set(re.findall(r"\b[a-z]\.[a-z]{3,}\b", events))
            for kind in mine:
                assert not mine[kind] & theirs[kind], (path.parent.name, kind, sorted(mine[kind] & theirs[kind]))
    assert {"alerts_practice_museum", "alert_queue_vets"} <= set(others)


def test_the_generator_writes_the_same_bytes_as_the_files_that_ship():
    path = ROOT / "scripts" / "gen_world_alert_tuning_league.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_alert_tuning_league", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    world_text, events_text = module.build()
    assert module.build() == (world_text, events_text)
    def same_lines(raw: bytes) -> bytes:  # a Windows checkout may turn the shipped files' line endings into CRLF
        return raw.replace(b"\r\n", b"\n")
    assert same_lines((WORLD_DIR / "world.json").read_bytes()) == same_lines(world_text.encode("utf-8"))
    assert same_lines((WORLD_DIR / "events.csv").read_bytes()) == same_lines(events_text.encode("utf-8"))
    assert events_text.splitlines() == ["timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent"]  # no SIEM here


@pytest.mark.parametrize("command", [f"try rule {RULE} at 0", f"try rule {RULE} counting goals at 4", "show history Sign-up form sent many times",
                                     f"try rule {RULE} at"])
def test_a_mistyped_command_is_an_error_line_on_this_world(command):
    result = run_alerts(command, queue())
    assert not result.ok and result.text.startswith("Error:")
