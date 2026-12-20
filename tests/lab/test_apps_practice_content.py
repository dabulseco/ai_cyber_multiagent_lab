"""The shipped practice for the connected apps console: the community radio station's survey app.

These pin the teaching points on the real files: the two sign-ins that do not fit are the only ones away from the
publisher's address, the permission the stranger used is one the job never used, each change the walk-through
teaches stops something the others do not, turning the app off stops the survey too, and the walk-through's own
commands finish it with every change made in the Defend phase.
"""
import importlib.util
import ipaddress
import json
import re

import pytest
from test_it_content import ROOT, answer, exercise, start

from core.lab.apps import ACTED_ON, LOCKED, AppsConsole, run_apps
from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, phases_used
from core.lab.session_log import read_session
from core.lab.world import World

PRACTICE, WORLD = "apps_basics_practice", "apps_practice_radio"
WORLD_DIR = ROOT / "data" / "worlds" / WORLD
POLL, LOG, RAFFLE = "ListenerPoll", "AirLog", "RaffleDraw"
LISTENERS, MAIL, DONORS = "read the listener list", "send mail as the station", "read the donor list"
PUBLISHER_RANGE, PUBLISHER_ADDRESS = "198.51.100.36/30", "198.51.100.37"
ODD = ["R-105", "R-106"]
ATTEMPTS = ["T-1", "T-2", "T-3", "T-4"]
PRESERVE, REMOVE_KEY, REPLACE_KEY = f"preserve records {POLL}", f"remove key {POLL} spare-key", f"replace key {POLL} survey-key"
NARROW, RESTRICT, OFF = f"remove permission {POLL} {DONORS}", f"restrict app {POLL} to {PUBLISHER_RANGE}", f"turn off app {RAFFLE}"
ACTIONS = {
    "p09_mark": ["mark R-105 outside 03:12 from 203.0.113.41, an address and an hour no earlier week has",
                 "mark R-106 outside the spare key, never used before, from the same new address"],
    "p13_preserve": [PRESERVE],
    "p14_remove_key": [REMOVE_KEY],
    "p15_replace_key": [REPLACE_KEY],
    "p16_permission": [NARROW],
    "p17_restrict": [RESTRICT],
    "p18_off": [OFF],
}
CHANGES = [command for step_id, commands in ACTIONS.items() if step_id != "p09_mark" for command in commands]
READS = ("help", "show apps", f"show app {POLL}", f"show app {LOG}", f"show app {RAFFLE}", f"show keys {POLL}", f"show key {POLL} spare-key",
         f"show keys {LOG}", f"show keys {RAFFLE}", f"show signins {POLL}", f"show signins {LOG}", f"show signins {RAFFLE}",
         f"show activity {POLL}", f"show activity {LOG}", f"show baseline {POLL}", f"show baseline {LOG}", f"show baseline {RAFFLE}",
         "search key", "search list", "search 2026", "search t-1", "search w-1", "search survey", "show marks", "show events")
VERDICT_WORDS = ("attack", "malicious", "intrusion", "intruder", "compromis", "suspicious", "innocent", "harmless", "benign",
                 "false positive", "true positive", "spray", "phish", "stolen", "real alert")
ADDRESS = r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])"
# Every name this world invents. None may turn up in another world or another exercise.
OWN_NAMES = ("gorsebank", "quillmark", "cuesheet", "luckpenny", "listenerpoll", "airlog", "raffledraw", "kerslake", "tregenza", "muldoon")


def spec():
    return json.loads((WORLD_DIR / "world.json").read_text(encoding="utf-8"))


def apps():
    return spec()["apps"]


def console():
    return AppsConsole.from_spec(apps())


def after(*commands):
    con = console()
    for command in commands:
        result = run_apps(command, con)
        assert result.ok, (command, result.text)
    return con


def outcomes(con):
    return {item["id"]: con.outcome_of(item["id"]) for item in con.items()}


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
    assert ex.title == "Practice: Connected Apps Basics" and ex.mode == "practice" and ex.track == "cyber"
    assert ex.tool == "apps" and ex.tools == ["apps"] and ex.world == WORLD
    assert exercise_fits_world(ex, World.load(WORLD_DIR)) is None
    assert 15 <= len(ex.steps) <= 20
    assert phases_used(ex) == ("setup", "detect", "investigate", "defend", "verify")
    assert not any(s.criterion_id for s in ex.steps) and ex.rubric["criteria"] == []
    assert "radio" in ex.briefing.lower() and "not graded" in ex.briefing


def test_every_step_can_be_answered_and_no_screen_gives_its_answer_away():
    ex, con = exercise(PRACTICE), console()
    for step in ex.steps:
        k = ex.answer_key[step.id]
        if step.response_type == "fact":
            assert k.accept_terms and answer_matches(k.expected_answer, k), step.id
            assert k.feedback, step.id
            assert not answer_matches(f"{ex.briefing} {step.prompt} {step.teach}", k), f"{step.id}: the screen gives the answer away"
        if step.response_type == "action":
            assert k.state_check and step.teach, step.id
            assert all(con.valid_check(name, value) for name, value in k.state_check.items()), step.id
        if step.response_type == "run":
            assert step.example_command and step.teach, step.id
            assert command_matches(step.example_command, k), step.id
            assert k.expected_answer != step.example_command, step.id
            result = run_apps(step.example_command, con, changes_allowed=False)
            assert result.ok and not result.text.startswith("Error:"), (step.id, result.text)


def test_the_steps_teach_in_the_order_the_plan_gives():
    ex = exercise(PRACTICE)
    commands = [s.example_command for s in ex.steps if s.response_type == "run"]
    assert commands == ["show apps", f"show app {POLL}", f"show keys {POLL}", f"show baseline {POLL}", f"show signins {POLL}",
                        f"show activity {POLL} 2026-12-15", "show events"]
    assert [s.id for s in ex.steps if s.response_type == "action"] == list(ACTIONS)
    phase = {s.id: s.phase for s in ex.steps}
    assert phase["p09_mark"] == "detect"  # a mark is the student's own note, so it comes before Defend
    assert all(phase[step_id] == "defend" for step_id in ACTIONS if step_id != "p09_mark")
    assert [s.phase for s in ex.steps if s.example_command == "show events"] == ["verify"]
    assert ex.steps[-1].phase == "verify" and ex.steps[-1].response_type == "fact"
    # A change is named only where it can be made: no earlier step tells the student to type one.
    verbs = ("remove key", "replace key", "remove permission", "restrict app", "turn off app", "preserve records")
    for step in ex.steps:
        if step.phase in ("setup", "detect", "investigate"):
            assert not any(verb in f"{step.teach} {step.prompt} {step.example_command}" for verb in verbs), step.id


def test_each_change_is_shown_first_then_shared_then_left_to_the_student():
    by = steps()
    for step_id, command in (("p13_preserve", PRESERVE), ("p14_remove_key", REMOVE_KEY)):  # I do: the whole command is on screen
        assert command in by[step_id].teach, step_id
    for step_id, command in (("p15_replace_key", REPLACE_KEY), ("p16_permission", NARROW), ("p17_restrict", RESTRICT), ("p18_off", OFF)):
        assert command not in by[step_id].teach and command not in by[step_id].prompt, step_id  # we do, you do: the student builds it
        assert key(step_id).expected_answer.startswith(command), step_id
    assert "replace key <app> <key>" in by["p15_replace_key"].teach and "restrict app <app> to <address range>" in by["p17_restrict"].teach
    assert DONORS not in by["p16_permission"].teach + by["p16_permission"].prompt  # the student finds which permission


def test_the_action_checks_are_the_ones_the_commands_meet():
    assert key("p09_mark").state_check["signins_marked_outside"] == ODD
    every = {s["id"] for s in apps()["signins"]}
    assert set(key("p09_mark").state_check["signins_not_marked_outside"]) == every - set(ODD)  # every sign-in is judged
    assert key("p13_preserve").state_check == {"app_records_preserved": [POLL]}
    assert key("p14_remove_key").state_check == {"app_keys_removed": [[POLL, ["spare-key"]]]}
    assert key("p15_replace_key").state_check == {"app_keys_replaced": [[POLL, ["survey-key"]]]}
    assert key("p16_permission").state_check == {"app_permissions_removed": [[POLL, [DONORS]]], "app_permissions_kept": [[POLL, [LISTENERS, MAIL]]]}
    assert key("p17_restrict").state_check == {"apps_restricted": [[POLL, PUBLISHER_RANGE]]}
    last = key("p18_off").state_check
    assert last["apps_off"] == [RAFFLE] and last["apps_on"] == [POLL, LOG]
    assert last["app_attempts_stopped"] == ATTEMPTS and last["app_work_done"] == [POLL, LOG]
    assert set(last) == {"apps_off", "apps_on", "app_attempts_stopped", "app_work_done"}


# ---- the world ------------------------------------------------------------------------------------

def test_the_two_odd_sign_ins_are_the_only_ones_away_from_the_publisher_s_address():
    data = apps()
    poll = [s for s in data["signins"] if s["app"] == POLL]
    weeks = [w for w in data["baseline"] if w["app"] == POLL]
    assert len(weeks) >= 5 and all(w["addresses"] == [PUBLISHER_ADDRESS] for w in weeks)
    assert ipaddress.ip_address(PUBLISHER_ADDRESS) in ipaddress.ip_network(PUBLISHER_RANGE)
    assert sorted(s["id"] for s in poll if s["address"] != PUBLISHER_ADDRESS) == ODD
    assert {s["key"] for s in poll if s["id"] in ODD} == {"survey-key", "spare-key"}
    assert {s["key"] for s in poll if s["id"] not in ODD} == {"survey-key"}  # the spare key was never part of the job
    assert all(s["time"][11:13] == "09" for s in poll if s["id"] not in ODD) and all(s["time"][11:13] == "03" for s in poll if s["id"] in ODD)
    con = console()
    assert len(con.signins) == len(data["signins"])  # nothing in the world is older than the console keeps


def test_the_permission_the_stranger_used_is_one_the_job_never_used():
    data = apps()
    poll = next(a for a in data["apps"] if a["name"] == POLL)
    assert poll["asked_for"] == poll["permissions"] == [LISTENERS, MAIL, DONORS] and poll["restricted_to"] is None
    assert poll["publisher_range"] == PUBLISHER_RANGE
    used_by_job = {a["permission"] for a in data["activity"] if a["signin"] not in ODD and a["signin"].startswith("R-1")}
    assert used_by_job == {LISTENERS, MAIL}
    assert {a["permission"] for a in data["activity"] if a["signin"] in ODD} == {LISTENERS, DONORS}
    assert not any("donor" in kind for w in data["baseline"] for kind in w["activity"])
    assert {w["permission"] for w in data["verify"]["work"] if w["app"] == POLL} == {LISTENERS, MAIL}
    donors = next(a for a in data["activity"] if a["permission"] == DONORS)
    assert donors["signin"] == "R-106" and donors["count"] == 412 and "412" in key("p11_reached").expected_answer


def test_the_unused_app_has_no_sign_in_on_record_and_no_work_to_lose():
    data = apps()
    raffle = next(a for a in data["apps"] if a["name"] == RAFFLE)
    assert raffle["state"] == "on" and raffle["keys"] and raffle["approved_on"] < "2025"
    assert not any(s["app"] == RAFFLE for s in data["signins"]) and not any(w["app"] == RAFFLE for w in data["baseline"])
    assert not any(i["app"] == RAFFLE for i in data["verify"]["attempts"] + data["verify"]["work"])
    assert re.search(rf"{RAFFLE}\s+on\s+\S+\s+\S+\s+-\s", run_apps("show apps", console()).text)  # LAST SIGN-IN is a dash


# ---- what each change is for ----------------------------------------------------------------------

def test_before_any_change_every_later_try_goes_through():
    assert outcomes(console()) == {"T-1": "done", "T-2": "done", "T-3": "done", "T-4": "done", "W-1": "done", "W-2": "done", "W-3": "done"}


def test_the_taught_changes_stop_every_try_and_leave_the_work_done():
    con = after(*CHANGES)
    assert outcomes(con) == {"T-1": "denied (key)", "T-2": "denied (key)", "T-3": "denied (key)", "T-4": "denied (address)",
                             "W-1": "done", "W-2": "done", "W-3": "done"}
    for step_id in ACTIONS:
        if step_id != "p09_mark":
            for name, value in key(step_id).state_check.items():
                assert con.check(name, value) is True, (step_id, name)


@pytest.mark.parametrize("left_out, still_done", [(REMOVE_KEY, []), (REPLACE_KEY, []), (RESTRICT, ["T-4"]), (NARROW, [])])
def test_leaving_one_change_out(left_out, still_done):
    """The restriction stops a try with the new key that nothing else stops. The other changes are layers over each other."""
    con = after(*[c for c in CHANGES if c != left_out])
    assert sorted(i for i in ATTEMPTS if con.outcome_of(i) == "done") == still_done
    assert con.check("app_work_done", [POLL, LOG]) is True


def test_each_layer_would_hold_alone_against_the_tries_it_is_for():
    assert outcomes(after(REPLACE_KEY))["T-1"] == "denied (key)" and outcomes(after(REPLACE_KEY))["T-4"] == "done"
    assert outcomes(after(RESTRICT))["T-1"] == "denied (address)"
    assert outcomes(after(NARROW))["T-2"] == "denied (permission)" and outcomes(after(NARROW))["T-1"] == "done"


def test_turning_the_survey_app_off_stops_the_tries_and_the_survey_with_them():
    con = after(f"turn off app {POLL}")
    assert con.check("app_attempts_stopped", ATTEMPTS) is True
    assert con.check("app_work_done", [POLL]) is False and con.check("apps_on", [POLL, LOG]) is False
    assert outcomes(con)["W-1"] == "not run (app is off)"
    off = steps()["p18_off"]
    assert "survey" in off.teach.lower() and "cost" in off.teach.lower()
    assert con.check("app_work_done", [LOG]) is True
    assert after(OFF).check("app_work_done", [POLL, LOG]) is True  # the unused app costs nothing to turn off


def test_removing_the_key_the_publisher_uses_stops_the_survey():
    con = after(f"remove key {POLL} survey-key")
    assert con.check("app_work_done", [POLL]) is False and outcomes(con)["W-1"] == "denied (key)"


def test_what_follows_at_verify_is_what_the_last_step_asks_about():
    con = after(*CHANGES)
    assert con.reveal_followups() > 0
    shown = run_apps("show events", con).text
    for attempt in ("T-1", "T-2", "T-3"):
        assert re.search(rf"{attempt}  {POLL} from \S+ with key \S+: .*Result: denied \(key\)\.", shown), attempt
    assert re.search(r"T-4  .*Result: denied \(address\)\.", shown) and shown.count("Result: done.") == 3
    # One neutral line: the app with no copy is in one list, the app with a copy in the other.
    assert (f"Older ones are no longer listed for: {LOG}. Older ones are still listed, because a copy was preserved, "
            f"for: {POLL}.") in shown
    for blame in ("rolled over", "are gone", "o copy", "had been kept"):
        assert blame not in shown, blame
    assert run_apps(f"show signins {POLL}", con).count == 6 and run_apps(f"show signins {LOG}", con).count == 0
    assert "Nothing more was read" in shown
    held = key("p20_held")
    for words in ("denied (key)", "denied (address)", "done"):
        assert words in held.expected_answer, words
    assert not answer_matches("they all went through", held)
    assert "T-4" in steps()["p20_held"].prompt and held.accept_terms and len(held.accept_terms) == 1  # one thing is asked
    assert run_apps(REMOVE_KEY, con).text == ACTED_ON and run_apps("mark R-101 inside", con).text == ACTED_ON


def test_with_nothing_changed_the_events_say_so_and_the_good_news_line_is_absent():
    con = console()
    con.reveal_followups()
    shown = run_apps("show events", con).text
    assert shown.count("Result: done.") == 7 and "Nothing more was read" not in shown
    assert f"Older ones are no longer listed for: {POLL}, {LOG}." in shown and "still listed" not in shown


def test_nothing_from_verify_is_shown_before_verify():
    con, data = console(), apps()
    shown = " ".join(run_apps(c, con).text for c in READS + tuple(CHANGES) + READS)
    for item in data["verify"]["attempts"] + data["verify"]["work"]:
        assert item["id"] not in shown and item["what"] not in shown, item["id"]
        seen_before = {s["address"] for s in data["signins"]}
        assert item["address"] not in shown or item["address"] in seen_before, item["id"]
    for followup in data["followups"]:
        assert followup["event"]["text"] not in shown
    assert data["verify"]["time"] not in shown and "Nothing has followed yet." in shown
    exercise_text = (ROOT / "data" / "exercises" / f"{PRACTICE}.json").read_text(encoding="utf-8")
    later = {i["address"] for i in data["verify"]["attempts"]} - {s["address"] for s in data["signins"]}
    assert later and not [a for a in later if a in json.dumps(json.loads(exercise_text)["steps"])]  # only the key may name them


# ---- played through a session ---------------------------------------------------------------------

def test_the_practice_runs_from_start_to_finish_on_the_commands_it_teaches(tmp_path):
    session = start(PRACTICE, tmp_path)
    while not session.finished:
        step = session.step
        if step.phase in ("setup", "detect", "investigate"):
            for command in CHANGES:  # the station's settings are not the student's to change until Defend
                refused = session.run_tool("apps", command)
                assert not refused.ok and refused.text == LOCKED, (step.id, command)
        if step.response_type == "run":
            assert not session.submit("").accepted  # nothing has been run yet
            result = session.run_tool("apps", step.example_command)
            assert result.ok, (step.id, result.text)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            refused = session.submit("done")
            assert not refused.accepted and refused.message.startswith("Not finished:"), step.id
            for command in ACTIONS[step.id]:
                assert session.run_tool("apps", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            assert answer(session).model_answer or step.response_type == "explain"
    logged = read_session(session.log.path)
    assert logged[-1]["type"] == "session_end" and logged[0]["mode"] == "practice"
    con = session.world.apps
    ex = exercise(PRACTICE)
    for step in ex.steps:
        for name, value in (ex.answer_key[step.id].state_check or {}).items():
            assert con.check(name, value) is True, (step.id, name)
    shown = run_apps("show events", con).text
    assert "denied (key)" in shown and "denied (address)" in shown and "Nothing more was read" in shown
    assert run_apps(f"turn off app {POLL}", con).text == ACTED_ON  # fixed once Verify has begun


def test_a_mark_is_open_before_defend_and_a_wrong_one_is_named_as_still_open(tmp_path):
    session = start(PRACTICE, tmp_path)
    assert session.step.phase == "setup"
    assert session.run_tool("apps", "mark R-101 outside a first guess").ok and session.run_tool("apps", "unmark R-101").ok
    while session.step.id != "p09_mark":
        step = session.step
        if step.response_type == "run":
            session.run_tool("apps", step.example_command)
            assert session.submit("").accepted, step.id
        else:
            answer(session)
    assert session.run_tool("apps", ACTIONS["p09_mark"][0]).ok
    refused = session.submit("done")
    assert not refused.accepted and "out of character for its app is not marked" in refused.message
    assert session.run_tool("apps", ACTIONS["p09_mark"][1]).ok and session.run_tool("apps", "mark R-104 outside it is the newest").ok
    refused = session.submit("done")
    assert not refused.accepted and "in character for its app was marked" in refused.message
    assert session.run_tool("apps", "mark R-104 inside").ok and session.submit("done").accepted


def test_turning_the_survey_app_off_is_named_as_still_open_in_the_last_change_step(tmp_path):
    session = start(PRACTICE, tmp_path)
    while session.step.id != "p18_off":
        step = session.step
        if step.response_type == "run":
            session.run_tool("apps", step.example_command)
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in ACTIONS[step.id]:
                assert session.run_tool("apps", command).ok, command
            assert session.submit("done").accepted, step.id
        else:
            answer(session)
    assert session.run_tool("apps", OFF).ok and session.run_tool("apps", f"turn off app {POLL}").ok
    refused = session.submit("done")
    assert not refused.accepted and "ordinary work no longer gets done" in refused.message
    assert session.run_tool("apps", f"turn on app {POLL}").ok and session.submit("done").accepted


# ---- house rules ----------------------------------------------------------------------------------

def test_the_console_prints_no_verdict_from_the_world():
    con = console()
    before = " ".join(run_apps(c, con).text for c in READS + tuple(c for c in CHANGES) + READS).lower()
    con.reveal_followups()
    later = " ".join(run_apps(c, con).text for c in READS).lower()
    text = json.dumps(apps()).lower().replace('"stolen:', '"')  # how a try holds its key is never printed
    for word in VERDICT_WORDS:
        assert word not in before and word not in later and word not in text, word
    baseline = run_apps(f"show baseline {POLL}", console()).text.lower()
    assert not any(word in baseline for word in ("normal", "usual", "odd", "unusual", "expected"))  # counts, not a judgement


def test_addresses_domains_and_forbidden_names():
    text = all_text()
    addresses = set(re.findall(ADDRESS, text))
    allowed = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    assert addresses and all(any(ipaddress.ip_address(a) in net for net in allowed) for a in addresses), addresses
    assert all(1 <= int(a.rsplit(".", 1)[1]) <= 49 for a in addresses), sorted(addresses)
    assert not re.search(r"/0(?!\d)", text)
    domains = set(re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", text.lower())) - {"world.json", "events.csv"}
    named = {d for d in domains if not re.fullmatch(r"[a-z]\.[a-z]+", d)}  # an account name is not a domain
    assert named and all(d.endswith(".example") for d in named), sorted(d for d in named if not d.endswith(".example"))
    lowered = text.lower()
    for word in ("riverbend", "calendar sync", "organization", "backup", "paypath", "lakeshore", "removals", "water-sports", "watersports"):
        assert word not in lowered, word


def _files(folder):
    return [p for p in sorted(folder.iterdir()) if p.is_file()]


def test_nothing_is_shared_with_any_other_world_or_exercise():
    mine = spec()
    my_text = json.dumps(mine)
    my_addresses = set(re.findall(ADDRESS, all_text()))
    my_accounts = set(re.findall(r"\b[a-z]\.[a-z]{3,}\b", my_text))
    my_domains = set(re.findall(r"[a-z0-9-]+\.example\b", all_text().lower()))
    my_apps = {a["name"].lower() for a in mine["apps"]["apps"]}
    my_publishers = {a["publisher"].lower() for a in mine["apps"]["apps"]}
    assert my_accounts == {"t.kerslake", "g.tregenza", "r.muldoon"} and my_domains == {"gorsebank-radio.example"}
    assert my_apps == {POLL.lower(), LOG.lower(), RAFFLE.lower()}
    assert all(any(name in publisher for name in OWN_NAMES) for publisher in my_publishers)
    others, last_numbers, second_octets = [], set(), set()
    for folder in sorted((ROOT / "data" / "worlds").iterdir()):
        if not folder.is_dir() or folder.name == WORLD:
            continue
        others.append(folder.name)
        text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in _files(folder))
        lowered = text.lower()
        theirs = set(re.findall(ADDRESS, text))
        assert not my_addresses & theirs, (folder.name, sorted(my_addresses & theirs))
        last_numbers |= {int(a.rsplit(".", 1)[1]) for a in theirs if not a.startswith("10.")}
        second_octets |= {int(a.split(".")[1]) for a in theirs if a.startswith("10.")}
        assert not my_accounts & set(re.findall(r"\b[a-z]\.[a-z]{3,}\b", text)), folder.name
        assert not my_domains & set(re.findall(r"[a-z0-9-]+\.example\b", lowered)), folder.name
        for name in OWN_NAMES:
            assert name not in lowered, (folder.name, name)
        section = json.loads((folder / "world.json").read_text(encoding="utf-8")).get("apps")
        if isinstance(section, dict):
            assert not my_apps & {a["name"].lower() for a in section.get("apps", [])}, folder.name
            assert not my_publishers & {a["publisher"].lower() for a in section.get("apps", [])}, folder.name
    assert len(others) >= 37 and {"agent_practice_theatre", "alert_tuning_league"} <= set(others)
    # An outside address here ends in a number no other world's outside address ends in.
    mine_last = {int(a.rsplit(".", 1)[1]) for a in my_addresses if not a.startswith("10.")}
    assert not mine_last & last_numbers, sorted(mine_last & last_numbers)
    assert not {int(a.split(".")[1]) for a in my_addresses if a.startswith("10.")} & second_octets
    for path in sorted((ROOT / "data" / "exercises").glob("*.json")):
        if path.stem != PRACTICE:
            lowered = path.read_text(encoding="utf-8").lower()
            for name in OWN_NAMES:
                assert name not in lowered, (path.name, name)


def test_the_generator_writes_the_same_bytes_as_the_files_that_ship():
    path = ROOT / "scripts" / "gen_world_apps_practice_radio.py"
    module_spec = importlib.util.spec_from_file_location("gen_world_apps_practice_radio", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    world_text, events_text = module.build()
    assert module.build() == (world_text, events_text)

    def same_lines(raw: bytes) -> bytes:  # a Windows checkout may turn the shipped files' line endings into CRLF
        return raw.replace(b"\r\n", b"\n")
    assert same_lines((WORLD_DIR / "world.json").read_bytes()) == same_lines(world_text.encode("utf-8"))
    assert same_lines((WORLD_DIR / "events.csv").read_bytes()) == same_lines(events_text.encode("utf-8"))
    assert events_text.splitlines() == ["timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent"]  # no SIEM here
    source = path.read_text(encoding="utf-8")
    assert "import random" not in source and "datetime.now" not in source and "time.time" not in source


@pytest.mark.parametrize("command", [f"restrict app {POLL} to 0.0.0.0/0", f"restrict app {POLL} to the publisher", f"remove key {POLL} main",
                                     f"grant permission {LOG} {DONORS}", "show signins ListenerPol", f"show activity {POLL} 15-12-2026",
                                     "mark R-105 outside", "turn off app"])
def test_a_mistyped_command_is_an_error_line_on_this_world(command):
    result = run_apps(command, console())
    assert not result.ok and result.text.startswith("Error:")


# ---- answers a student would type -----------------------------------------------------------------

GOOD = {
    "p03_let_in": ["t.kerslake on 2025-09-08, 3 permissions", "Kerslake approved it on 8 Sep 2025. It has three permissions.",
                   "T.Kerslake, 08/09/2025, 3", "kerslake on 8 September, three", "t.kerslake approved it September 8th 2025 and it holds 3",
                   "It was t.kerslake on the 8th of Sept. 3 permissions now."],
    "p05_made": ["g.tregenza, from 203.0.113.41", "G.Tregenza made it. Last used from 203.0.113.41", "tregenza and 203.0.113.41",
                 "It was made by g.tregenza on 2026-03-12 and last used at 03:20 from address 203.0.113.41."],
    "p08_odd": ["R-105 and R-106", "R105 and R106", "r105, r106", "r-106 and r-105", "R106, R105", "105 and 106",
                "The two are R-105 and R-106 because the address is new."],
    "p11_reached": ["the donor list, 412 rows, read the donor list", "Donor list. 412. The permission was read the donor list",
                    "412 rows of donors, with the read the donor list permission", "it read the donor list: four hundred and twelve rows",
                    "DONOR LIST 412"],
    "p20_held": ["denied (address)", "Denied (Address)", "T-4 was denied (address). W-1 and W-2 went out fine.", "denied address",
                 "it was denied by the address", "Result: denied (address)."],
}
WRONG = {
    "p03_let_in": ["r.muldoon on 2025-09-08, 3 permissions", "t.kerslake on 2025-02-03, 3 permissions", "t.kerslake on 8 Sep 2025, 2 permissions",
                   "t.kerslake on 18 Sep 2025, three"],
    "p05_made": ["t.kerslake, from 203.0.113.41", "g.tregenza, from 198.51.100.37", "r.muldoon from any address", "g.tregenza from 203.0.113.4"],
    "p08_odd": ["R-101 and R-102", "R-104 and R-105", "R-106", "R-201 and R-204", "R-1050 and R-1060"],
    "p11_reached": ["the listener list, 1838 rows", "the donor list, 1838 rows", "the listener list, 412 rows", "donor list, 4120 rows"],
    "p20_held": ["nothing was denied; no address; not done", "denied (key)", "done", "denied (permission)", "not run (app is off)",
                 "they all went through"],
}

# p08 asks for two ids. An answer that lists others beside them is refused, so listing every id does not pass.
MIXED = {"p08_odd": ["R-101, R-102, R-103, R-104, R-105, R-106", "R-104, R-105 and R-106", "105, 106 and 201", "R105 R106 R204",
                     "all of them: r101 r102 r103 r104 r105 r106"]}
LONG = {"p08_odd": ["R-105 and R-106 do not fit: both came just after 03:00 from 203.0.113.41, and every earlier week shows only 09:00 "
                    "from 198.51.100.37.",
                    "The two sign-ins are R-105, at 03:12, and R-106, at 03:20 with spare-key, because the baseline has no night hour and "
                    "no such address in any week."]}


def test_the_step_that_asks_for_two_ids_refuses_every_other_id():
    keys = exercise(PRACTICE).answer_key
    assert {s for s in keys if keys[s].reject_terms} == set(MIXED) == set(LONG)
    others = [s["id"] for s in apps()["signins"] if s["id"] not in ("R-105", "R-106")]
    assert len(others) == 8 and sorted(keys["p08_odd"].reject_terms) == sorted(i.split("-")[1] for i in others)
    for sid in others:  # however the id is typed
        for typed in (sid, sid.replace("-", ""), sid.replace("-", " "), sid.split("-")[1]):
            assert not answer_matches(f"R-105, R-106 and {typed.lower()}", keys["p08_odd"]), typed
    assert len(MIXED["p08_odd"]) >= 3 and all(not answer_matches(text, keys["p08_odd"]) for text in MIXED["p08_odd"])
    assert len(LONG["p08_odd"]) >= 2 and all(answer_matches(text, keys["p08_odd"]) for text in LONG["p08_odd"])
    assert "only" in steps()["p08_odd"].prompt.lower()


def test_every_fact_step_has_good_and_wrong_answers_to_try():
    facts = {s.id for s in exercise(PRACTICE).steps if s.response_type == "fact"}
    assert facts == set(GOOD) == set(WRONG)
    assert all(len(GOOD[step_id]) >= 4 and len(WRONG[step_id]) >= 3 for step_id in facts)


@pytest.mark.parametrize("step_id, typed", [(step_id, typed) for step_id, answers in GOOD.items() for typed in answers])
def test_a_right_answer_is_accepted_however_it_is_typed(step_id, typed):
    assert answer_matches(typed, key(step_id)), (step_id, typed)


@pytest.mark.parametrize("step_id, typed", [(step_id, typed) for step_id, answers in WRONG.items() for typed in answers])
def test_a_wrong_answer_is_refused(step_id, typed):
    assert not answer_matches(typed, key(step_id)), (step_id, typed)


def advance(session, until=None, slips=None):
    """Play the taught commands up to the step named, or to the end. `slips` are typed first at the step they are keyed by."""
    while not session.finished and session.step.id != until:
        step = session.step
        if step.response_type == "run":
            assert session.run_tool("apps", step.example_command).ok, step.id
            assert session.submit("").accepted, step.id
        elif step.response_type == "action":
            for command in (slips or {}).get(step.id, []) + ACTIONS[step.id]:
                result = session.run_tool("apps", command)
                assert result.ok or "already" in result.text, (step.id, command, result.text)  # a slip may have done it early
            assert session.submit("done").accepted, step.id
        else:
            answer(session)
    return session


def test_the_answers_are_judged_the_same_way_in_a_session(tmp_path):
    session = advance(start(PRACTICE, tmp_path), "p03_let_in")
    assert not session.submit(WRONG["p03_let_in"][0]).accepted and session.step.id == "p03_let_in"
    assert session.submit("Kerslake on 08/09/2025, three").accepted
    advance(session, "p08_odd")
    assert not session.submit("R-101 and R-102").accepted and session.submit("r106 and r105").accepted
    advance(session, "p20_held")
    assert not session.submit("nothing was denied; no address; not done").accepted
    assert session.submit("T-4 was denied (address). W-1 and W-2 went out fine.").accepted and session.finished


# ---- only what the console has printed ------------------------------------------------------------

DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
MONTHS = ("january", "february", "march", "april", "june", "july", "august", "september", "october", "november", "december")
EVIDENCE = (r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", r"\b\d{4}-\d{2}-\d{2}\b", r"\b\d{2}:\d{2}\b", r"\b[RTW]-\d+\b", r"\b[a-z]\.[a-z]{3,}\b",
            r"\b[a-z]+-key\b", r"\b(?:ListenerPoll|AirLog|RaffleDraw)\b", r"\b\d+\b", r"denied \(\w+\)")


def evidence_in(text):
    """Each thing in an answer that a student can only have read off the console: ids, times, addresses, names and numbers."""
    found = {m.group(0).lower() for pattern in EVIDENCE for m in re.finditer(pattern, text)}
    found |= {word for word in DAYS + MONTHS if re.search(rf"\b{word}\b", text.lower())}
    return {f for f in found if not any(f != other and f in other and not f.isalpha() for other in found)}  # 12 is part of 2026-12-15


def was_shown(item, shown):
    if item[:1].isdigit() or item[-1:].isdigit():
        return re.search(r"(?<![\d.])" + re.escape(item) + r"(?!\d)", shown) is not None
    return item in shown


def test_every_answer_relies_only_on_what_the_console_has_printed_by_then():
    ex, con = exercise(PRACTICE), console()
    shown = ex.briefing.lower()  # grows as the walk-through goes
    for step in ex.steps:
        k = ex.answer_key[step.id]
        on_screen = f"{getattr(step, 'teach', '') or ''} {step.prompt}".lower()
        for word in DAYS:  # a step may lean on a weekday only once the console or the briefing has named it
            assert word not in on_screen or word in shown, (step.id, word)
        if step.phase == "verify" and not con.followups_revealed:
            con.reveal_followups()
        if step.response_type == "run":
            shown += " " + run_apps(step.example_command, con).text.lower()
            continue
        if step.response_type == "action":
            shown += " " + on_screen  # the commands the step itself teaches
        missing = sorted(item for item in evidence_in(k.expected_answer) if not was_shown(item, shown))
        assert not missing, (step.id, missing)
        for command in ACTIONS.get(step.id, []):
            assert run_apps(command, con).ok, command
    for step_id in ("p07_signins", "p08_odd"):
        text = f"{steps()[step_id].teach or ''} {steps()[step_id].prompt} {key(step_id).expected_answer} {key(step_id).feedback}".lower()
        assert not re.search(r"\b(the day|weekday)\b", text) and not any(word in text for word in DAYS), step_id
    printed = " ".join(run_apps(c, console()).text for c in (f"show baseline {POLL}", f"show signins {POLL}")).lower()
    assert not any(word in printed for word in DAYS)  # so the two lists cannot be held against each other by weekday
    for column in ("ADDRESS", "KEY"):
        assert column in steps()["p07_signins"].teach and column in run_apps(f"show signins {POLL}", console()).text


# ---- taking a change back -------------------------------------------------------------------------

def test_the_defend_steps_teach_how_to_take_a_change_back():
    by = steps()
    defend = " ".join(s.teach for s in exercise(PRACTICE).steps if s.phase == "defend")
    for words in ("grant permission <app> <permission>", "turn on app <app>", "replace key"):
        assert words in defend, words
    assert "grant permission" in by["p16_permission"].teach and "turn on app" in by["p18_off"].teach
    assert "replace key" in by["p14_remove_key"].teach and "removed" in by["p14_remove_key"].teach
    everything = " ".join(f"{s.teach or ''} {s.prompt}" for s in exercise(PRACTICE).steps)
    assert everything.count("`search ") == 1 and "`search spare-key`" in by["p14_remove_key"].teach
    found = run_apps("search spare-key", console())
    assert found.ok and found.count == 2 and "R-106" in found.text and "R-101" not in found.text  # the job never used the key
    assert len(exercise(PRACTICE).steps) <= 20


def test_each_undo_command_works_on_this_world():
    con = after(f"remove key {POLL} survey-key")
    assert con.check("app_work_done", [POLL]) is False
    assert run_apps(f"replace key {POLL} survey-key", con).ok
    assert con.check("app_work_done", [POLL]) is True and con.check("app_keys_replaced", [[POLL, ["survey-key"]]]) is True
    assert con.outcome_of("T-1") == "denied (key)"  # the copy from the help page is still dead
    con = after(f"remove permission {POLL} {MAIL}")
    assert con.check("app_work_done", [POLL]) is False
    assert run_apps(f"grant permission {POLL} {MAIL}", con).ok and con.check("app_work_done", [POLL]) is True
    con = after(f"turn off app {LOG}")
    assert con.check("app_work_done", [LOG]) is False
    assert run_apps(f"turn on app {LOG}", con).ok and con.check("app_work_done", [LOG]) is True


# One wrong word in a Defend command: (the step, what was typed, what puts it right).
SLIPS = [
    ("p13_preserve", [f"preserve records {LOG}"], []),
    ("p14_remove_key", [f"remove key {POLL} survey-key"], [f"replace key {POLL} survey-key"]),
    ("p14_remove_key", [f"remove key {LOG} log-key"], [f"replace key {LOG} log-key"]),
    ("p14_remove_key", [f"replace key {POLL} spare-key"], []),
    ("p15_replace_key", [f"remove key {POLL} survey-key"], []),
    ("p15_replace_key", [f"replace key {POLL} spare-key"], [f"remove key {POLL} spare-key"]),
    ("p15_replace_key", [f"replace key {LOG} log-key"], []),
    ("p16_permission", [f"remove permission {POLL} {MAIL}"], [f"grant permission {POLL} {MAIL}"]),
    ("p16_permission", [f"remove permission {POLL} {LISTENERS}"], [f"grant permission {POLL} {LISTENERS}"]),
    ("p16_permission", [f"remove permission {LOG} post to the website"], [f"grant permission {LOG} post to the website"]),
    ("p17_restrict", [f"restrict app {POLL} to 203.0.113.41"], []),
    ("p17_restrict", [f"restrict app {POLL} to 198.51.100.37"], []),
    ("p17_restrict", [f"restrict app {LOG} to {PUBLISHER_RANGE}"], [f"unrestrict app {LOG}"]),
    ("p18_off", [f"turn off app {POLL}"], [f"turn on app {POLL}"]),
    ("p18_off", [f"turn off app {LOG}"], [f"turn on app {LOG}"]),
]


def finished_well(session, every_check=True):
    assert session.finished
    con, ex = session.world.apps, exercise(PRACTICE)
    for step in ex.steps:
        for name, value in (ex.answer_key[step.id].state_check or {}).items():
            assert con.check(name, value) is True or not every_check, (step.id, name)
    assert [con.outcome_of(i) for i in ATTEMPTS] == ["denied (key)"] * 3 + ["denied (address)"]
    assert [con.outcome_of(i) for i in ("W-1", "W-2", "W-3")] == ["done"] * 3
    assert "Nothing more was read" in run_apps("show events", con).text


@pytest.mark.parametrize("step_id, slip, repair", SLIPS, ids=[f"{s}:{c[0]}" for s, c, _ in SLIPS])
def test_a_slip_in_a_defend_step_can_be_put_right_at_once(tmp_path, step_id, slip, repair):
    session = advance(start(PRACTICE, tmp_path), step_id)
    for command in slip + repair:
        assert session.run_tool("apps", command).ok, command
    for command in ACTIONS[step_id]:
        result = session.run_tool("apps", command)
        assert result.ok or "already" in result.text, (command, result.text)  # the slip itself may have been the right verb
    assert session.submit("done").accepted, step_id
    finished_well(advance(session))


@pytest.mark.parametrize("step_id, slip, repair", [s for s in SLIPS if s[2]], ids=[f"{s}:{c[0]}" for s, c, r in SLIPS if r])
def test_a_slip_nobody_noticed_is_named_at_the_last_change_and_can_still_be_put_right(tmp_path, step_id, slip, repair):
    session = advance(start(PRACTICE, tmp_path), step_id)
    for command in slip:
        assert session.run_tool("apps", command).ok, command
    for command in ACTIONS[step_id]:
        session.run_tool("apps", command)
    while session.step.id != "p18_off":
        if not session.submit("done").accepted:  # the step's own check caught the slip: put it right here
            for command in repair + ACTIONS[session.step.id]:
                session.run_tool("apps", command)
            assert session.submit("done").accepted, session.step.id
            repair = []
            continue
        if session.step.id != "p18_off":
            for command in ACTIONS[session.step.id]:
                session.run_tool("apps", command)
    for command in ACTIONS["p18_off"]:
        session.run_tool("apps", command)
    last = session.submit("done")
    if not last.accepted:  # the slip stopped real work or left a try open, and the last check says so
        assert repair and last.message.startswith("Not finished:"), (step_id, last.message)
        for command in repair + ACTIONS[step_id]:
            session.run_tool("apps", command)
        assert session.submit("done").accepted, step_id
    # Accepted at once means a later taught command had already put the slip right, or it cost nothing the checks watch.
    finished_well(advance(session), every_check=False)


# ---- the records at Verify ------------------------------------------------------------------------

def test_at_verify_a_kept_copy_is_the_visible_difference_between_two_apps():
    data = apps()
    con = after(*CHANGES)
    oldest = con.kept_from()
    assert data["keeps_days"] == 30 and oldest == "2026-12-21T09:00:00Z"
    assert all(s["time"] < oldest for s in data["signins"]) and all(a["time"] < oldest for a in data["activity"])  # all of it is older
    con.reveal_followups()
    events = run_apps("show events", con).text
    assert (f"The service keeps sign-ins and activity for 30 days, counted back from now, so the oldest it lists is {oldest}. "
            f"Older ones are no longer listed for: {LOG}. Older ones are still listed, because a copy was preserved, for: {POLL}.") in events
    kept, gone = run_apps(f"show signins {POLL}", con), run_apps(f"show signins {LOG}", con)
    assert kept.count == 6 and "R-106" in kept.text and gone.count == 0
    assert gone.text == f"The records of {LOG} from before {oldest} are no longer listed: the service keeps 30 days."
    assert "preserved copy" in run_apps("show apps", con).text.splitlines()[0]
    assert run_apps(f"show activity {POLL} 2026-12-15", con).count == 2 and run_apps(f"show activity {LOG}", con).count == 0
    by = steps()
    assert "30 days" in by["p13_preserve"].teach and "15 December" in by["p13_preserve"].teach
    for command in (f"`show signins {LOG}`", f"`show signins {POLL}`"):  # the step that shows what the copy saved
        assert command in by["p19_events"].teach, command
    for words in ("no longer listed", "still listed", "30 days"):  # the step reads the line as the console prints it
        assert words in by["p19_events"].teach, words
    told = key("p20_held").expected_answer
    assert LOG in told and POLL in told and "copy" in told
    for text in (by["p19_events"].teach, told):
        assert "rolled over" not in text and "are gone" not in text
    # A student who kept no copy sees both apps named, and the night of 15 December is gone.
    bare = after(*[c for c in CHANGES if c != PRESERVE])
    bare.reveal_followups()
    assert f"no longer listed for: {POLL}, {LOG}." in run_apps("show events", bare).text and run_apps(f"show signins {POLL}", bare).count == 0
