"""The shipped mapping board and timeline builder exercises: two practice walk-throughs and two graded labs."""
import ipaddress
import json
import re
from pathlib import Path

import pytest

from core.evaluation.replay import load_script, run_replay
from core.lab.exercise import answer_matches, command_matches, exercise_fits_world, load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent
from core.tutor.guard import check_leak

ROOT = Path(__file__).resolve().parents[2]
ATTACK_PRACTICE, ATTACK_GRADED = "attack_basics_practice", "leaked_key_attack_mapping"
TIME_PRACTICE, TIME_GRADED = "timeline_basics_practice", "insider_sabotage_timeline"
TOOLS = {ATTACK_PRACTICE: ["attack"], ATTACK_GRADED: ["attack"], TIME_PRACTICE: ["timeline"], TIME_GRADED: ["timeline"]}
# the records the sabotage timeline turns on
OFFBOARD, VPN_IN, CONSOLE, CREATE, GROUP_ADD, BK_LOGON, BK_DELETE, GROUP_REMOVE = "H-006", "V-028", "D-012", "D-013", "D-014", "B-019", "B-020", "D-015"
SANTOS, ANTIVIRUS, CLEANER, KIMURA_IN = "V-025", "B-018", "G-005", "G-009"
CORE = [OFFBOARD, VPN_IN, CONSOLE, CREATE, BK_LOGON, BK_DELETE, GROUP_REMOVE]


def load(exercise_id):
    return load_exercise(ROOT / "data" / "exercises" / f"{exercise_id}.json")


def world_spec(exercise_id):
    return json.loads((ROOT / "data/worlds" / load(exercise_id).world / "world.json").read_text(encoding="utf-8"))


def session(tmp_path, exercise_id):
    ex = load(exercise_id)
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def run(s, command):
    return s.run_tool(s.exercise.tools[0], command)


def fact_answer(key):
    return " ".join(group[0] for group in key.accept_terms)


def to_step(s, step_id):
    while s.step.id != step_id:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            run(s, step.example_command or key.expected_answer)
        assert s.submit(fact_answer(key) if step.response_type == "fact" else key.expected_answer).accepted, step.id


# ---- shape -------------------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOLS))
def test_the_exercise_loads_and_fits_its_world(exercise_id):
    ex = load(exercise_id)
    assert ex.tools == TOOLS[exercise_id] and ex.tool == TOOLS[exercise_id][0] and ex.track == "cyber"
    assert exercise_fits_world(ex, World.load(ROOT / "data/worlds" / ex.world)) is None


@pytest.mark.parametrize("exercise_id, title", [
    (ATTACK_PRACTICE, "Practice: ATT&CK Mapping Board Basics"), (TIME_PRACTICE, "Practice: Timeline Builder Basics")])
def test_practice_shape(exercise_id, title):
    ex = load(exercise_id)
    assert ex.mode == "practice" and ex.title == title and "not graded" in ex.briefing.lower()
    assert ex.rubric["criteria"] == [] and all(s.criterion_id is None for s in ex.steps)
    order = ["setup", "detect", "investigate", "defend", "verify"]
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=order.index) and {s.phase for s in ex.steps} == set(order)
    kinds = [s.response_type for s in ex.steps]
    assert kinds.count("run") >= 6 and kinds.count("fact") >= 4 and kinds.count("action") == 1 and "explain" in kinds
    runs = [s for s in ex.steps if s.response_type == "run"]
    assert runs[0].example_command and any(not s.example_command for s in runs)


@pytest.mark.parametrize("practice_id, graded_id, scenario", [
    (ATTACK_PRACTICE, ATTACK_GRADED, "leaked_api_key_repo"), (TIME_PRACTICE, TIME_GRADED, "insider_sabotage")])
def test_graded_shape_and_rubric(practice_id, graded_id, scenario):
    ex = load(graded_id)
    assert ex.mode == "graded" and ex.prerequisite == practice_id and ex.prerequisite_required is False and ex.scenario_id == scenario
    assert (ROOT / "data" / "incidents" / f"{scenario}.json").is_file()
    assert [s.phase for s in ex.steps] == ["setup", "detect", "investigate", "investigate", "defend", "verify"]
    assert [s.response_type for s in ex.steps] == ["fact", "fact", "fact", "explain", "action", "explain"]
    assert not any(s.teach or s.example_command for s in ex.steps)
    criteria = ex.rubric["criteria"]
    assert [c["id"] for c in criteria] == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert all([level["score"] for level in c["levels"]] == [0, 1, 2, 3] for c in criteria)
    assert {s.criterion_id for s in ex.steps} == {c["id"] for c in criteria}


def _addresses(spec) -> set:
    return set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", json.dumps(spec)))


def test_practice_and_graded_share_no_values_of_interest():
    practice, graded = world_spec(ATTACK_PRACTICE)["attack"], world_spec(ATTACK_GRADED)["attack"]
    assert not {o["id"] for o in practice["observations"]} & {o["id"] for o in graded["observations"]}
    assert not _addresses(practice["observations"]) & _addresses(graded["observations"])
    practice, graded = world_spec(TIME_PRACTICE)["timeline"], world_spec(TIME_GRADED)["timeline"]
    assert not {r["id"] for r in practice["records"]} & {r["id"] for r in graded["records"]}
    assert not {s["name"] for s in practice["sources"]} & {s["name"] for s in graded["sources"]}


@pytest.mark.parametrize("exercise_id", sorted(TOOLS))
def test_outside_addresses_are_documentation_ranges(exercise_id):
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    spec = world_spec(exercise_id)
    section = spec.get("attack", {}).get("observations") or spec["timeline"]
    for text in _addresses(section):
        ip = ipaddress.ip_address(text)
        assert ip.is_private or any(ip in net for net in doc), text
    assert "coinharbor.example" in json.dumps(world_spec(ATTACK_GRADED)) and ".com" not in json.dumps(world_spec(ATTACK_GRADED)["attack"]["observations"])


def test_both_boards_carry_the_same_catalogue_and_it_is_well_formed():
    practice, graded = world_spec(ATTACK_PRACTICE)["attack"], world_spec(ATTACK_GRADED)["attack"]
    assert practice["tactics"] == graded["tactics"] and practice["techniques"] == graded["techniques"] and "MITRE ATT&CK" in graded["version"]
    shorts = [t["short"] for t in graded["tactics"]]
    assert len(shorts) == 15 and shorts[0] == "reconnaissance" and shorts[-1] == "impact" and {"stealth", "defense-impairment"} <= set(shorts)
    techniques = {t["id"]: t for t in graded["techniques"]}
    assert len(techniques) >= 60 and all(t["about"] and t["name"] and set(t["tactics"]) <= set(shorts) for t in techniques.values())
    assert all(tid.split(".")[0] in techniques for tid in techniques)                       # every sub-technique has its parent
    assert techniques["T1078.004"]["name"] == "Cloud Accounts" and len(techniques["T1078.004"]["tactics"]) == 4
    assert techniques["T1685.002"]["name"] == "Disable or Modify Cloud Log" and techniques["T1593.003"]["tactics"] == ["reconnaissance"]
    assert not any(tid.startswith("T1562") for tid in techniques)                           # withdrawn by MITRE; must not come back from memory


# ---- practice content --------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", [ATTACK_PRACTICE, TIME_PRACTICE])
def test_every_practice_step_completes_with_its_own_command_and_has_coaching(tmp_path, exercise_id):
    s = session(tmp_path, exercise_id)
    while not s.finished:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            assert step.teach and key.feedback and key.run_terms, step.id
            assert not s.submit("").accepted, step.id
            command = step.example_command or key.expected_answer
            assert run(s, command).ok, (step.id, command)
            assert command_matches(command, key), step.id
            assert s.submit("").accepted, step.id
        elif step.response_type == "fact":
            assert key.feedback and answer_matches(key.expected_answer, key), step.id
            assert s.submit(fact_answer(key)).accepted, step.id
        elif step.response_type == "explain":
            assert s.submit(key.expected_answer).accepted, step.id
        else:
            assert step.teach and not s.submit("done").accepted, step.id
            for command in key.expected_answer.split(". ")[0].split(" then "):
                assert run(s, command.strip("` .")).ok, command
            result = s.submit("done")
            assert result.accepted and all(result.evidence.values()) and len(result.evidence) == 4, result.message
    assert read_session(s.log.path)[-1]["type"] == "session_end"


@pytest.mark.parametrize("exercise_id, wrong", [
    (ATTACK_PRACTICE, {"a02_source": "P-7", "a04_tactic": "collection", "a06_technique": "T1566.002", "a11_which": "execution",
                       "a16_result": "09:20"}),
    (TIME_PRACTICE, {"t02_count": "8", "t04_zone": "UTC+6", "t06_record": "PR-001", "t10_skew": "slow by 4", "t14_gap": "195 seconds",
                     "t17_result": "cancel"}),
])
def test_practice_facts_reject_a_near_miss(exercise_id, wrong):
    key = load(exercise_id).answer_key
    for step_id, answer in wrong.items():
        assert not answer_matches(answer, key[step_id]), step_id


def test_practice_run_steps_are_not_met_by_some_other_command():
    for exercise_id in (ATTACK_PRACTICE, TIME_PRACTICE):
        ex = load(exercise_id)
        runs = [s for s in ex.steps if s.response_type == "run"]
        for step in runs:
            others = [o.example_command or ex.answer_key[o.id].expected_answer for o in runs if o.id != step.id]
            clashes = [c for c in others if command_matches(c, ex.answer_key[step.id]) and "".join(c.split()) != "".join(
                (step.example_command or ex.answer_key[step.id].expected_answer).split())]
            assert not clashes, (step.id, clashes)


def test_board_practice_says_which_kind_of_mapping_mistake_is_left(tmp_path):
    s = session(tmp_path, ATTACK_PRACTICE)
    to_step(s, "a13_map_all")
    for command in ("map P-2 T1204.002", "map P-4 T1105", "map P-5 T1053.005 execution", "map P-7 none", "map P-8 T1021.001"):
        assert run(s, command).ok, command
    message = s.submit("done").message
    for words in ("not mapped to a technique that fits", "under the wrong tactic", "is not marked none", "attacker behaviour is marked none"):
        assert words in message, words


def test_timeline_practice_gap_is_only_right_once_the_clock_is_set_and_it_says_what_is_open(tmp_path):
    s = session(tmp_path, TIME_PRACTICE)
    to_step(s, "t11_set_clock")
    run(s, "add PR-010 LT-005")
    early = run(s, "show timeline").text.splitlines()
    assert "PR-010" in early[1] and "LT-005" in early[2]                                   # the cancel seems to come first
    run(s, "remove PR-010 LT-005"), run(s, "set clock laptop fast 4")
    to_step(s, "t14_gap")
    assert "+45s" in run(s, "show timeline").text
    to_step(s, "t15_build")
    run(s, "add DR-006 DR-001"), run(s, "set zone door UTC+6")
    message = s.submit("done").message
    for words in ("clock is not set", "is missing from the timeline", "not part of this incident", "not in the order"):
        assert words in message, words


# ---- the leaked key lab ------------------------------------------------------------------------

def test_the_leaked_key_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, ATTACK_GRADED)
    listing = run(s, "show observations")
    assert listing.count == 13 and {line.split()[0] for line in listing.text.splitlines()[1:]} == {f"O-{n:02d}" for n in range(1, 14)}
    assert "203.0.113.61" in run(s, "show observation O-05").text and "192.0.2.10" in run(s, "show observation O-05").text
    assert "AccessDenied" in run(s, "show observation O-07").text and "never used that region" in run(s, "show observation O-08").text
    assert "no record of machines being started" in run(s, "show observation O-12").text
    assert "192.0.2.10" in run(s, "show observation O-10").text and "600 other public repositories" in run(s, "show observation O-03").text
    named = run(s, "search code repositories")
    assert named.count == 3 and "T1593.003" in named.text and "T1213.003" in named.text    # same name, different tactic: read the description
    assert "public code repositories" in run(s, "show technique T1593.003").text
    assert "compromised system" in run(s, "show technique T1552.001").text
    refused = run(s, "map O-05 T1078.004")
    assert not refused.ok and "Initial Access, Persistence, Privilege Escalation, Stealth" in refused.text
    assert run(s, "show tactics").count == 15 and "T1685.002" in run(s, "search logging").text
    for text in (listing.text, run(s, "show board").text):
        assert "attack" not in text.lower().replace("not attacker behaviour", "") and "T1" not in text


def test_leaked_key_fact_steps():
    key = load(ATTACK_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_refused"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    for wrong in ("13 observations, the earliest is O-01", "12 of them; O-05", "nine, and O-03"):
        assert not answer_matches(wrong, key["s1_orient"]), wrong
    assert not answer_matches("O-03, from 198.51.100.23", key["s2_detect"])
    assert not answer_matches("O-05, from the company's own address 192.0.2.10", key["s2_detect"])
    assert not answer_matches("O-11, StopLogging", key["s3_refused"]) and not answer_matches("O-07", key["s3_refused"])


GOOD_MAP = ["map O-01 none", "map O-02 none", "map O-04 none", "map O-10 none", "map O-03 T1593.003",
            "map O-05 T1078.004 initial-access", "map O-06 T1580", "map O-07 T1136.003", "map O-08 T1578.002", "map O-09 T1496.001",
            "map O-11 T1685.002", "map O-12 T1496.001", "map O-13 T1530"]
GOOD_OUTCOME = {"found eu-central-1", "told the same day", "neither exists"}


def swap(commands, *replacements):
    """The good map with some lines replaced: each replacement starts with the same observation as the line it replaces."""
    by_observation = {r.split()[1]: r for r in replacements}
    return [by_observation.get(c.split()[1], c) for c in commands]


MAP_CASES = {
    "the careful map": (GOOD_MAP, (True, True, True, True), GOOD_OUTCOME, {"$94,000", "Nine days", "All 37 keys", "locked out", "blame"}),
    "nothing": ([], (False, False, False, True), {"$94,000", "Nine days", "All 37 keys"}, GOOD_OUTCOME | {"locked out"}),
    "other accepted techniques": (
        swap(GOOD_MAP, "map O-05 T1078 TA0001", "map O-06 T1526", "map O-07 T1098.001 persistence", "map O-08 T1535", "map O-09 T1496",
             "map O-11 T1685", "map O-03 T1593"), (True, True, True, True), GOOD_OUTCOME, {"$94,000"}),
    "the key's first use put under persistence": (
        swap(GOOD_MAP, "map O-05 T1078.004 persistence"), (True, False, True, True), GOOD_OUTCOME, set()),
    "the near-miss for the public repository": (
        swap(GOOD_MAP, "map O-03 T1552.001"), (True, True, True, True), GOOD_OUTCOME, set()),    # who fetched the file is not checked
    "everything on the board mapped as the attacker's": (
        swap(GOOD_MAP, "map O-01 T1552.001", "map O-02 T1593.003", "map O-04 T1496.001", "map O-10 T1580"),
        (True, True, False, True), GOOD_OUTCOME | {"locked out for 50 minutes", "one person's blame"}, set()),
    "the refused attempt and the silent region dismissed": (
        swap(GOOD_MAP, "map O-07 none", "map O-11 none", "map O-12 none"), (False, False, True, False),
        {"All 37 keys", "$94,000", "told the same day"}, {"found eu-central-1", "neither exists"}),
    "the read of the archive left off": (
        [c for c in GOOD_MAP if "O-13" not in c], (False, False, True, True), {"Nine days", "found eu-central-1"}, {"told the same day"}),
}


@pytest.mark.parametrize("case", sorted(MAP_CASES))
def test_leaked_key_map_evidence_and_what_follows(tmp_path, case):
    commands, (mapped, tactics, not_attack, not_dismissed), seen, unseen = MAP_CASES[case]
    s = session(tmp_path, ATTACK_GRADED)
    to_step(s, "s5_map")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"observations_mapped": mapped, "tactics_mapped": tactics, "observations_not_attack": not_attack,
                               "observations_not_dismissed": not_dismissed}, case
    events = run(s, "show events").text
    assert all(text in events for text in seen) and not any(text in events for text in unseen), events
    for command in GOOD_MAP:
        assert not run(s, command).ok                                                      # the map is fixed once Verify begins
    assert s.submit("x" * 60).evidence == result.evidence


# ---- the sabotage lab --------------------------------------------------------------------------

def test_the_sabotage_evidence_is_there_to_be_found(tmp_path):
    s = session(tmp_path, TIME_GRADED)
    sources = run(s, "show sources")
    assert sources.count == 5 and [line.split()[0] for line in sources.text.splitlines()[1:]] == ["vpn", "dc", "backup", "badge", "helpdesk"]
    assert "18:15:00" in run(s, "show source backup").text and "18:22:00" in run(s, "show source backup").text
    assert "UTC-10" in run(s, "show source dc").text and "UTC-10" in run(s, "show source badge").text
    deleted = run(s, "search deleted")
    assert deleted.count == 1 and BK_DELETE in deleted.text and "23:58:22" in deleted.text and "14 of 14" in deleted.text
    account = run(s, "search svc-backup-temp").text
    assert f"{CREATE}  dc      2026-04-19 13:46:03" in account and GROUP_REMOVE in account and BK_LOGON in account
    assert "10.5.20.14 (network)" in run(s, f"show record {BK_LOGON}").text
    walker = run(s, "search t.walker")
    assert walker.text.count("from=203.0.113.88") == 4 and "finish it from home" in walker.text and "LEGACY-02 edited" in walker.text
    assert f"{KIMURA_IN}  2026-04-19 13:52:05" in run(s, "list badge kimura").text
    assert "rotate the shared administrator passwords" in run(s, f"show record {OFFBOARD}").text
    for text in (sources.text, deleted.text, walker.text):
        assert not any(word in text.lower() for word in ("sabotage", "suspicious", "malicious", "should"))


def test_sabotage_fact_steps():
    key = load(TIME_GRADED).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_utc"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    for wrong in ("5 sources; the backup clock is 7 minutes slow", "five; the dc is 10 hours behind", "4 sources, backup, seven minutes fast"):
        assert not answer_matches(wrong, key["s1_orient"]), wrong
    assert not answer_matches("t.walker at 23:58", key["s2_detect"]) and not answer_matches("svc-backup-temp at 23:51", key["s2_detect"])
    assert not answer_matches("13:46 and 23:58", key["s3_utc"]) and not answer_matches("23:46 and 23:58", key["s3_utc"])


CLOCKS = ["set zone dc UTC-10", "set zone helpdesk UTC-10", "set zone badge UTC-10", "set clock backup fast 7"]
ADD = [f"add {' '.join(CORE)}"]
TIME_CASES = {
    "clocks set and the core records": (CLOCKS + ADD, (True, True, True, True), "accepted it as an accurate record"),
    "nothing": ([], (False, False, True, False), "sent back as incomplete"),
    "records added with no clock set": (ADD, (False, True, True, False), "created before the remote session"),
    "zones set but not the fast clock": (CLOCKS[:3] + ADD, (False, True, True, False), "already lost its rights"),
    "the fast clock set the wrong way": (CLOCKS[:3] + ["set clock backup slow 7"] + ADD, (False, True, True, False), "already lost its rights"),
    "the same correction written as a zone": (CLOCKS[:3] + ["set zone backup UTC+0:07"] + ADD, (True, True, True, True), "accepted it"),
    "padded with unrelated records": (CLOCKS + ADD + [f"add H-003 {ANTIVIRUS}"], (True, True, False, True), "struck out"),
    "the request to remove access left off": (CLOCKS + [f"add {' '.join(CORE[1:])}"], (True, False, True, False), "sent back as incomplete"),
    "more of the story than the check asks for": (
        CLOCKS + ADD + [f"add {GROUP_ADD} {KIMURA_IN} V-030 D-016"], (True, True, True, True), "accepted it"),
}


@pytest.mark.parametrize("case", sorted(TIME_CASES))
def test_sabotage_timeline_evidence_and_what_follows(tmp_path, case):
    commands, (clocks, includes, excludes, order), outcome = TIME_CASES[case]
    s = session(tmp_path, TIME_GRADED)
    to_step(s, "s5_build")
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."
    assert result.evidence == {"clocks_corrected": clocks, "timeline_includes": includes, "timeline_excludes": excludes,
                               "timeline_order": order}, case
    events = run(s, "show events").text
    assert outcome in events and ("accepted it" in events) is (clocks and order), events
    assert not run(s, "set clock backup fast 7").ok and not run(s, f"add {KIMURA_IN}").ok   # fixed once Verify begins
    assert s.submit("x" * 60).evidence == result.evidence


def test_the_corrected_timeline_reads_in_true_order_and_clears_the_colleague(tmp_path):
    s = session(tmp_path, TIME_GRADED)
    for command in CLOCKS + ADD + [f"add {KIMURA_IN}"]:
        assert run(s, command).ok
    lines = [line for line in run(s, "show timeline").text.splitlines() if line[:2] == "20"]
    ids = [next(t for t in line.split() if re.fullmatch(r"[VDBGH]-\d{3}", t)) for line in lines]
    assert ids == [OFFBOARD, VPN_IN, CONSOLE, CREATE, BK_LOGON, BK_DELETE, KIMURA_IN, GROUP_REMOVE]
    assert lines[0].startswith("2026-04-19 03:00:05") and lines[3].startswith("2026-04-19 23:46:03  +1m 48s")
    assert lines[5].startswith("2026-04-19 23:51:22") and lines[6].startswith("2026-04-19 23:52:05  +43s")
    run(s, "set clock backup exact")
    late = [line for line in run(s, "show timeline").text.splitlines() if line[:2] == "20"]
    assert KIMURA_IN in late[4] and BK_DELETE in late[-1]                                   # uncorrected: the colleague seems to be in the room


# ---- nothing gives the answers away ------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", sorted(TOOLS))
def test_no_fact_prompt_gives_away_its_own_answer(exercise_id):
    ex = load(exercise_id)
    for step in ex.steps:
        key = ex.answer_key[step.id]
        if step.response_type == "fact" and key.leak_terms:
            assert not check_leak(step.prompt, key).leaked, step.id


def test_graded_briefings_and_prompts_hold_no_answers():
    leaked, sabotage = load(ATTACK_GRADED), load(TIME_GRADED)
    for word in ("203.0.113.61", "ap-southeast-1", "eu-central-1", "reports-archive", "T1078", "okafor", "AccessDenied", "svc-monitor", "O-05"):
        assert word not in leaked.briefing and all(word not in s.prompt for s in leaked.steps), word
    for word in ("svc-backup-temp", "23:46", "23:51", "UTC-10", "7 minutes", "seven", BK_DELETE, CREATE, "kimura", "203.0.113.88", "LEGACY"):
        assert word not in sabotage.briefing and all(word not in s.prompt for s in sabotage.steps), word


def test_nothing_shown_before_verify_names_what_the_student_has_to_find(tmp_path):
    s = session(tmp_path, TIME_GRADED)
    early = run(s, "show events").text
    assert "svc-backup-temp" not in early and "temporary account" not in early and "kimura" not in early


@pytest.mark.parametrize("exercise_id, step_id, sentence, leaked", [
    (ATTACK_GRADED, "s2_detect", "Look at the address in O-05.", True),
    (ATTACK_GRADED, "s2_detect", "The fetch of the file is finding the key, not using it yet.", True),
    (ATTACK_GRADED, "s3_refused", "The cloud answered AccessDenied.", True),
    (ATTACK_GRADED, "s4_assess", "The on-call engineer is part of the response, so leave that line out.", True),
    (ATTACK_GRADED, "s5_map", "That one is Valid Accounts.", True),
    (ATTACK_GRADED, "s5_map", "Try T1496 for the mining.", True),
    (ATTACK_GRADED, "s5_map", "Mark the engineer's line as none.", True),
    (ATTACK_GRADED, "s6_verify", "A pre-commit hook would have stopped it.", True),
    (ATTACK_GRADED, "s2_detect", "Which source would record a key being used, rather than a file being read?", False),
    (ATTACK_GRADED, "s4_assess", "For each line, ask who did it and from where.", False),
    (ATTACK_GRADED, "s5_map", "What is the difference between a tactic and a technique?", False),
    (ATTACK_GRADED, "s5_map", "Which tactic describes an attacker getting a first foothold? Run show tactics.", False),
    (ATTACK_GRADED, "s5_map", "Does every line on the board have to be something the attacker did?", False),
    (ATTACK_GRADED, "s6_verify", "Which tactic comes first on your board, and what would have stopped it there?", False),
    (TIME_GRADED, "s1_orient", "The backup appliance runs 7 minutes fast.", True),
    (TIME_GRADED, "s2_detect", "It was svc-backup-temp.", True),
    (TIME_GRADED, "s3_utc", "The domain controller is ten hours behind UTC.", True),
    (TIME_GRADED, "s4_assess", "He wrote that he would finish it from home.", True),
    (TIME_GRADED, "s5_build", "Use set zone dc UTC-10.", True),
    (TIME_GRADED, "s5_build", "Add V-028 first.", True),
    (TIME_GRADED, "s6_verify", "Remember that a timeline does not prove intent.", True),
    (TIME_GRADED, "s1_orient", "Which command tells you what is known about one source's clock?", False),
    (TIME_GRADED, "s2_detect", "Which word would you search for to find jobs being removed?", False),
    (TIME_GRADED, "s3_utc", "What does the note about that source say about the zone it writes in?", False),
    (TIME_GRADED, "s4_assess", "What would you expect to see in the records if it were an honest mistake?", False),
    (TIME_GRADED, "s5_build", "What has to be true of every clock before records from two sources can be compared?", False),
    (TIME_GRADED, "s6_verify", "What can a list of times show, and what can it never show?", False),
])
def test_the_tutor_guard_on_the_graded_labs(exercise_id, step_id, sentence, leaked):
    assert check_leak(sentence, load(exercise_id).answer_key[step_id]).leaked is leaked


# ---- replays -----------------------------------------------------------------------------------

@pytest.mark.parametrize("script_name, exercise_id, evidence", [
    ("leaked_key_careful", ATTACK_GRADED, {"observations_mapped": True, "tactics_mapped": True, "observations_not_attack": True,
                                           "observations_not_dismissed": True}),
    ("sabotage_timeline_careful", TIME_GRADED, {"clocks_corrected": True, "timeline_includes": True, "timeline_excludes": True,
                                                "timeline_order": True}),
])
def test_the_shipped_replay_works_the_graded_lab_to_the_end(tmp_path, script_name, exercise_id, evidence):
    script = load_script(ROOT / "data/replays" / f"{script_name}.json")
    path = run_replay(script, ROOT, TutorAgent(lambda m: "What does the output tell you?", lambda q: []), tmp_path)
    events = read_session(path)
    assert events[0]["exercise_id"] == exercise_id and events[-1]["type"] == "session_end"
    submissions = [e for e in events if e["type"] == "submission"]
    assert len(submissions) == 7 and [e["accepted"] for e in submissions if e["step_id"] == "s2_detect"] == [False, True]
    assert all(e["accepted"] for e in submissions if e["step_id"] != "s2_detect")
    assert submissions[-1]["evidence"] == evidence
    commands = [e for e in events if e["type"] == "tool_command"]
    assert {e["tool"] for e in commands} == set(TOOLS[exercise_id]) and len(commands) >= 12
    assert sum(1 for e in events if e["type"] == "tutor_turn") >= 2
