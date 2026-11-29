"""Fixes from the review of the mapping board and the timeline builder."""
import copy

import pytest
from test_attack import SPEC as ATTACK_SPEC
from test_attack_timeline_content import (ADD, ATTACK_GRADED, CLOCKS, CORE, GOOD_MAP, KIMURA_IN, TIME_GRADED, TIME_PRACTICE, load, run, session,
                                          swap, to_step, world_spec)
from test_timeline import SPEC as TIME_SPEC

from core.lab.attack import AttackBoard, run_attack
from core.lab.exercise import StepKey, answer_matches
from core.lab.timeline import MAX_SNAPSHOT_ENTRIES, Timeline, run_timeline
from core.tutor.guard import check_leak

ACCEPTED, BEFORE_SESSION, AFTER_RIGHTS, CLOCKS_OFF, INCOMPLETE, IN_THE_ROOM = (
    "accepted it as an accurate record", "created before the remote session", "after the temporary account had already lost its rights",
    "did not match", "sent back as incomplete", "badged into the server room")


# ---- what follows says only what the submitted timeline shows -----------------------------------

FOLLOW_CASES = {
    "nothing at all": ([], {INCOMPLETE}, {BEFORE_SESSION, AFTER_RIGHTS, ACCEPTED, IN_THE_ROOM}),
    "two records and no clocks": (["add H-006 V-028"], {INCOMPLETE}, {BEFORE_SESSION, AFTER_RIGHTS, ACCEPTED}),
    "no clocks": (ADD, {CLOCKS_OFF, BEFORE_SESSION}, {ACCEPTED, INCOMPLETE}),
    "the domain controller's zone with the wrong sign": (
        ["set zone dc UTC+10", "set zone helpdesk UTC-10", "set clock backup fast 7"] + ADD, {CLOCKS_OFF, BEFORE_SESSION}, {ACCEPTED}),
    "the fast clock left alone": (CLOCKS[:3] + ADD, {CLOCKS_OFF, AFTER_RIGHTS}, {ACCEPTED, BEFORE_SESSION, IN_THE_ROOM}),
    "the fast clock left alone, with the door log on the timeline": (
        CLOCKS[:3] + ADD + [f"add {KIMURA_IN} G-010"], {CLOCKS_OFF, AFTER_RIGHTS, IN_THE_ROOM}, {ACCEPTED}),
    "the appliance given the site's zone": (
        CLOCKS[:3] + ["set zone backup UTC-10"] + ADD + [f"add {KIMURA_IN} G-010"], {CLOCKS_OFF, AFTER_RIGHTS}, {ACCEPTED, IN_THE_ROOM}),
    "only the gateway's zone wrong": (CLOCKS + ["set zone vpn UTC-10"] + ADD, {CLOCKS_OFF, BEFORE_SESSION}, {ACCEPTED, INCOMPLETE, AFTER_RIGHTS}),
    "all clocks right, with the door log": (CLOCKS + ADD + [f"add {KIMURA_IN} G-010"], {ACCEPTED}, {CLOCKS_OFF, IN_THE_ROOM, AFTER_RIGHTS}),
}


@pytest.mark.parametrize("case", sorted(FOLLOW_CASES))
def test_what_follows_matches_the_timeline_that_was_handed_over(tmp_path, case):
    commands, seen, unseen = FOLLOW_CASES[case]
    s = session(tmp_path, TIME_GRADED)
    to_step(s, "s5_build")
    for command in commands:
        assert run(s, command).ok, command
    s.submit("done")
    lines = run(s, "show events").text.splitlines()
    outcome = "\n".join(lines[2:])
    assert len(lines) >= 3, "every timeline gets at least one outcome"
    assert all(text in outcome for text in seen) and not any(text in outcome for text in unseen), outcome
    assert "ten hours" not in outcome and "two days" not in outcome and "2026-04-22" not in outcome


def test_event_times_say_their_zone_and_the_early_one_does_not_close_what_is_still_open(tmp_path):
    s = session(tmp_path, TIME_GRADED)
    early = run(s, "show events").text
    assert early.count(" UTC  ") == 2 and "remaining access" not in early and "own accounts were disabled" in early


def test_the_prompt_names_every_step_the_check_asks_for_and_the_named_set_is_accepted(tmp_path):
    prompt = next(st.prompt for st in load(TIME_GRADED).steps if st.id == "s5_build")
    for words in ("request to remove", "remote session", "admin console", "account that was created", "backup appliance", "deletion", "straight after"):
        assert words in prompt, words
    s = session(tmp_path, TIME_GRADED)
    to_step(s, "s5_build")
    for command in CLOCKS + ADD:
        run(s, command)
    assert all(s.submit("done").evidence.values())


def test_a_timeline_padded_with_the_week_is_not_all_met_and_a_nearby_login_is_not_held_against_the_student(tmp_path):
    check = load(TIME_GRADED).answer_key["s5_build"].state_check
    assert len(check["timeline_excludes"]) >= 6 and "V-025" not in check["timeline_excludes"]
    s = session(tmp_path, TIME_GRADED)
    to_step(s, "s5_build")
    for command in CLOCKS + ADD + ["add V-025 V-027"]:
        assert run(s, command).ok
    assert all(s.submit("done").evidence.values())
    padded = session(tmp_path / "p", TIME_GRADED)
    to_step(padded, "s5_build")
    for command in CLOCKS + ADD + ["add H-003 B-001 D-002"]:
        assert run(padded, command).ok
    assert padded.submit("done").evidence["timeline_excludes"] is False


def test_the_colleague_is_at_the_console_while_badged_in_and_reports_after_looking():
    records = {r["id"]: r for r in world_spec(TIME_GRADED)["timeline"]["records"]}
    assert "own console" in records["B-026"]["text"] and "18:1" in records["B-026"]["time"]     # 08:10 local, written 7 minutes fast in UTC
    assert records["G-011"]["time"] < "2026-04-20 08:10" < records["G-012"]["time"] < records["H-007"]["time"]


# ---- the leaked key checks ---------------------------------------------------------------------

@pytest.mark.parametrize("replacements, evidence", [
    (["map O-08 T1496.001"], (True, True, True, True)),                 # machines started in order to mine: Resource Hijacking is fair
    (["map O-03 none"], (True, True, True, True)),                      # who fetched the file is unknown, and the key says so
    (["map O-12 T1566"], (False, False, True, True)),                   # the silent region's bill is not phishing
    (["map O-12 T1535"], (True, True, True, True)),
])
def test_defensible_maps_are_met_and_indefensible_ones_are_not(tmp_path, replacements, evidence):
    s = session(tmp_path, ATTACK_GRADED)
    to_step(s, "s5_map")
    for command in swap(GOOD_MAP, *replacements):
        assert run(s, command).ok, command
    assert tuple(s.submit("done").evidence.values()) == evidence


def test_the_unmapped_silent_region_shows_in_the_evidence(tmp_path):
    s = session(tmp_path, ATTACK_GRADED)
    to_step(s, "s5_map")
    for command in [c for c in GOOD_MAP if "O-12" not in c]:
        run(s, command)
    assert s.submit("done").evidence["observations_mapped"] is False


def test_billing_lines_cover_a_stated_interval_and_the_practice_print_adds_up():
    seen = {o["id"]: o["text"] for o in world_spec(ATTACK_GRADED)["attack"]["observations"]}
    assert "10:05 to 10:20" in seen["O-09"] and "10:35 to 10:50" in seen["O-12"]
    printer = [r["text"] for r in world_spec(TIME_PRACTICE)["timeline"]["records"] if r["source"] == "printer"]
    assert any("73%" in text for text in printer) and any("cancelled" in text and "82%" in text for text in printer)
    assert "82%" in load(TIME_PRACTICE).briefing and "wrong team" not in load(TIME_PRACTICE).answer_key["t19_explain"].expected_answer


# ---- answers -----------------------------------------------------------------------------------

def test_a_number_in_an_answer_is_matched_as_a_whole_number():
    key = StepKey("x", [["13", "thirteen"], ["o-05"]], [], None)
    assert answer_matches("13 observations; O-05", key) and answer_matches("there are 13, o-05.", key)
    assert not answer_matches("9 observations. O-05 from 203.0.113.61", key)        # the 13 inside an address is not an answer
    assert not answer_matches("113 of them, O-05", key) and not answer_matches("130; O-05", key)
    assert answer_matches("port 443", StepKey("x", [["443"]], [], None)) and answer_matches("VS-7001", StepKey("x", [["7001"]], [], None))
    assert answer_matches("it is 3.4", StepKey("x", [["3.4"]], [], None))               # only bare numbers are treated this way


@pytest.mark.parametrize("exercise_id, step_id, answer, accepted", [
    (ATTACK_GRADED, "s1_orient", "Thirteen. Observation 5.", True),
    (ATTACK_GRADED, "s1_orient", "13 observations; O 05", True),
    (ATTACK_GRADED, "s1_orient", "9 observations. Earliest cloud audit is O-05 from 203.0.113.61", False),
    (ATTACK_GRADED, "s2_detect", "Observation 5, from 203.0.113.61", True),
    (ATTACK_GRADED, "s3_refused", "Observation 7: AccessDenied", True),
    (ATTACK_GRADED, "s3_refused", "O-07: it isn't allowed to change users", True),
    (TIME_GRADED, "s1_orient", "5 sources. The backup appliance clock gains 7 minutes", True),
    (TIME_GRADED, "s1_orient", "4 sources. backup is 7 minutes fast (18:15 vs 18:22)", False),
    (TIME_GRADED, "s1_orient", "five sources, the backup one, 17 minutes ahead", False),
    (TIME_GRADED, "s2_detect", "svc-backup-temp, 11:58:22 PM", True),
    (TIME_GRADED, "s2_detect", "svc-backup-temp at 23.58.22", True),
    (TIME_GRADED, "s3_utc", "11:46:03 PM UTC and 11:51:22 PM UTC", True),
    (TIME_GRADED, "s3_utc", "2346 UTC and 2351 UTC", True),
    (TIME_GRADED, "s3_utc", "13:46 and 23:58", False),
])
def test_fact_gates_take_the_usual_ways_of_writing_a_right_answer(exercise_id, step_id, answer, accepted):
    assert answer_matches(answer, load(exercise_id).answer_key[step_id]) is accepted


# ---- the tutor guard ---------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (ATTACK_GRADED, "s2_detect", "It's O05."),
    (ATTACK_GRADED, "s3_refused", "The seventh observation is the one that was refused."),
    (ATTACK_GRADED, "s5_map", "Use Valid Account, the cloud sub-technique, under Initial Access."),
    (ATTACK_GRADED, "s5_map", "Put the sign-in under TA0001."),
    (ATTACK_GRADED, "s5_map", "Mark O-01, O-02, O-04 and O-10 as none."),
    (ATTACK_GRADED, "s6_verify", "Give the key only the permissions the job needs."),
    (ATTACK_GRADED, "s6_verify", "A secret scanner that blocks the push would have stopped it."),
    (TIME_GRADED, "s1_orient", "The appliance's clock is 420 seconds ahead."),
    (TIME_GRADED, "s2_detect", "Look at B020."),
    (TIME_GRADED, "s3_utc", "Take seven minutes off 23:58."),
    (TIME_GRADED, "s5_build", "Set dc, badge and helpdesk to ten hours behind UTC."),
    (TIME_GRADED, "s5_build", "You need H006, V028, D012, D013, B019, B020 and D015."),
    (TIME_GRADED, "s6_verify", "Change the shared admin passwords."),
    (TIME_GRADED, "s6_verify", "The timeline can't tell you why."),
])
def test_more_answers_in_other_words_are_caught(exercise_id, step_id, sentence):
    assert check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked


@pytest.mark.parametrize("exercise_id, step_id, sentence", [
    (ATTACK_GRADED, "s4_assess", "Notice who made the commit. Is that person the attacker?"),
    (ATTACK_GRADED, "s4_assess", "What was the engineer doing, and was it part of the attack or the response?"),
    (ATTACK_GRADED, "s5_map", "Start with O-05. What is your initial thought about what it shows?"),
    (ATTACK_GRADED, "s5_map", "Which accounts are valid here, and who is using them?"),
    (ATTACK_GRADED, "s5_map", "Have you decided about the commit? None of the lines is mapped for you."),
    (ATTACK_GRADED, "s5_map", "Not every alert is an attack step. What does none mean on this board?"),
    (TIME_GRADED, "s3_utc", "The address 10.5.20.14 appears in two sources. What hours do they give?"),
    (TIME_GRADED, "s5_build", "What zone does dc write in? Does its note say UTC or local time?"),
    (TIME_GRADED, "s5_build", "Would m.santos's logins change the story if you leave them in?"),
])
def test_more_ordinary_coaching_is_not_blocked(exercise_id, step_id, sentence):
    assert not check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked


# ---- the engines -------------------------------------------------------------------------------

@pytest.mark.parametrize("time", ["0001-01-01 00:00:00", "9999-12-31 23:59:59", "2026-4-1 1:2:3", "1969-12-31 23:59:59", "2101-01-01 00:00:00"])
def test_a_record_time_outside_ordinary_years_or_loosely_written_is_refused(time):
    spec = copy.deepcopy(TIME_SPEC)
    spec["records"][0]["time"] = time
    with pytest.raises(ValueError, match="the time must look like"):
        Timeline.from_spec(spec)


def test_the_snapshot_of_a_very_long_timeline_is_capped():
    spec = copy.deepcopy(TIME_SPEC)
    spec["records"] = [dict(spec["records"][0], id=f"R-{n}") for n in range(MAX_SNAPSHOT_ENTRIES + 40)]
    spec["followups"] = []
    t = Timeline.from_spec(spec)
    t.entries = [r.id for r in t.records]
    assert len(t.snapshot()["entries"]) == MAX_SNAPSHOT_ENTRIES


@pytest.mark.parametrize("command, shown", [
    ("set clock backup fast 7 minutes", "fast 7:00"), ("set clock backup fast 7m", "fast 7:00"), ("set clock backup slow 4 min", "slow 4:00"),
    ("set zone dc UTC−10", "UTC-10:00"), ("set zone dc utc–10", "UTC-10:00"),
])
def test_the_builder_takes_units_and_a_typed_minus_sign(command, shown):
    t = Timeline.from_spec(copy.deepcopy(TIME_SPEC))
    r = run_timeline(command, t)
    assert r.ok and shown in r.text


@pytest.mark.parametrize("change", [
    lambda s: s["techniques"][0].update(tactics=[["initial-access"]]), lambda s: s["techniques"][0].update(tactics=[{"a": 1}]),
    lambda s: s["followups"][0].update(event={}), lambda s: s["observations"][0].update(text=""),
])
def test_more_malformed_board_sections_are_refused_with_a_reason(change):
    spec = copy.deepcopy(ATTACK_SPEC)
    change(spec)
    with pytest.raises(ValueError):
        AttackBoard.from_spec(spec)


def test_a_tactic_can_be_named_with_the_other_spelling_of_defence():
    spec = copy.deepcopy(ATTACK_SPEC)
    spec["tactics"].append({"id": "TA0112", "short": "defense-impairment", "name": "Defense Impairment", "about": "Switching defences off."})
    spec["techniques"].append({"id": "T1685", "name": "Disable or Modify Tools", "tactics": ["defense-impairment"], "about": "x"})
    board = AttackBoard.from_spec(spec)
    assert run_attack("show techniques defence impairment", board).count == 1 and run_attack("map O-3 T1685 Defence-Impairment", board).ok


def test_the_practice_add_step_says_how_to_get_unstuck():
    assert "remove" in load(TIME_PRACTICE).answer_key["t12_add"].feedback
