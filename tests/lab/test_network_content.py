"""The shipped scanner and firewall exercises: the practice walk-through and the graded lab."""
import json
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
PRACTICE_ID, GRADED_ID = "network_basics_practice", "ot_exposure_scan_firewall"
FIREWALL_WORDS = ("show", "test", "add", "delete", "disable", "enable")


def load(exercise_id):
    return load_exercise(ROOT / "data" / "exercises" / f"{exercise_id}.json")


def session(tmp_path, exercise_id):
    ex = load(exercise_id)
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def run(s, command):
    tool = "firewall" if command.split()[0].lower() in FIREWALL_WORDS else "scan"
    return s.run_tool(tool, command)


def fact_answer(key):
    return " ".join(group[0] for group in key.accept_terms)


# ---- shape -------------------------------------------------------------------------------------

@pytest.mark.parametrize("exercise_id", [PRACTICE_ID, GRADED_ID])
def test_the_exercise_loads_fits_its_world_and_uses_both_tools(exercise_id):
    ex = load(exercise_id)
    assert ex.tools == ["scan", "firewall"] and ex.track == "cyber"
    assert exercise_fits_world(ex, World.load(ROOT / "data/worlds" / ex.world)) is None


def test_practice_shape():
    ex = load(PRACTICE_ID)
    assert ex.mode == "practice" and ex.title == "Practice: Port Scanner and Firewall Basics"
    assert ex.rubric["criteria"] == [] and all(s.criterion_id is None for s in ex.steps)
    assert [s.phase for s in ex.steps] == sorted((s.phase for s in ex.steps), key=["setup", "detect", "investigate", "defend", "verify"].index)
    assert {s.phase for s in ex.steps} == {"setup", "detect", "investigate", "defend", "verify"}
    kinds = [s.response_type for s in ex.steps]
    assert kinds.count("run") >= 6 and kinds.count("fact") >= 4 and kinds.count("action") == 1 and "explain" in kinds
    runs = [s for s in ex.steps if s.response_type == "run"]
    assert runs[0].example_command and any(not s.example_command for s in runs)        # shown first, then written by the student


def test_graded_shape_and_rubric():
    ex, practice = load(GRADED_ID), load(PRACTICE_ID)
    assert ex.mode == "graded" and ex.prerequisite == practice.id and ex.prerequisite_required is False
    assert [s.phase for s in ex.steps] == ["setup", "detect", "investigate", "investigate", "defend", "verify"]
    assert not any(s.teach or s.example_command for s in ex.steps)
    criteria = ex.rubric["criteria"]
    assert [c["id"] for c in criteria] == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert all([level["score"] for level in c["levels"]] == [0, 1, 2, 3] for c in criteria)
    assert {s.criterion_id for s in ex.steps} == {c["id"] for c in criteria}


def test_practice_and_graded_share_no_values_of_interest():
    def values(exercise_id):
        spec = json.loads((ROOT / "data/worlds" / load(exercise_id).world / "world.json").read_text(encoding="utf-8"))["network"]
        ips = {h["ip"] for h in spec["hosts"]} | {spec["scanner"]["ip"]}
        unusual = {s["port"] for h in spec["hosts"] for s in h["services"] if s["port"] > 1024}
        return ips, unusual, {r["id"] for r in spec["rules"] if "TEMP" in r.get("comment", "")}
    practice, graded = values(PRACTICE_ID), values(GRADED_ID)
    assert not practice[0] & graded[0] and not practice[1] & graded[1] and not practice[2] & graded[2]


# ---- practice content --------------------------------------------------------------------------

def test_every_practice_run_step_completes_with_its_own_command_and_has_coaching(tmp_path):
    s = session(tmp_path, PRACTICE_ID)
    while not s.finished:
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            assert step.teach and key.feedback and key.run_terms, step.id
            assert "search" not in key.feedback.lower(), step.id
            first = s.submit("")
            assert not first.accepted, step.id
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
            assert not s.submit("done").accepted, step.id                  # practice says what is still open
            for command in key.expected_answer.split(". ")[0].split(" then "):
                assert run(s, command.strip("` .")).ok, command
            result = s.submit("done")
            assert result.accepted and all(result.evidence.values()), result.message
    events = read_session(s.log.path)
    assert events[0]["mode"] == "practice" and events[-1]["type"] == "session_end"


def test_practice_run_steps_refuse_commands_that_skip_the_technique():
    ex = load(PRACTICE_ID)
    by_teach = {s.id: ex.answer_key[s.id] for s in ex.steps if s.response_type == "run"}
    wrong = ["nmap", "show rules please", "nmap 10.10.5.10", "help", "test"]
    for step_id, key in by_teach.items():
        matched = [c for c in wrong if command_matches(c, key)]
        assert len(matched) <= 1, (step_id, matched)


def test_practice_facts_reject_a_near_miss():
    key = load(PRACTICE_ID).answer_key
    wrong = {"p02_open": "80", "p05_port": "5432", "p07_service": "mysql", "p09_rule": "15432", "p15_state": "open"}
    for step_id, answer in wrong.items():
        assert not answer_matches(answer, key[step_id]), step_id


def test_blocking_everything_in_practice_names_the_broken_connection(tmp_path):
    s = session(tmp_path, PRACTICE_ID)
    while s.step.response_type != "action":
        step, key = s.step, s.exercise.answer_key[s.step.id]
        if step.response_type == "run":
            run(s, step.example_command or key.expected_answer)
        s.submit(fact_answer(key) if step.response_type == "fact" else key.expected_answer)
    run(s, "add rule deny any from any to any port any before 10")
    result = s.submit("done")
    assert not result.accepted and "depends on" in result.message


# ---- graded content ----------------------------------------------------------------------------

def test_the_default_scan_misses_the_exposure_and_a_full_scan_finds_it(tmp_path):
    s = session(tmp_path, GRADED_ID)
    assert "Host seems down" in run(s, "nmap 10.40.2.5").text
    assert "open" not in run(s, "nmap -Pn 10.40.2.5").text
    full = run(s, "nmap -Pn -sV -p- 10.40.2.5").text
    assert "5450/tcp open  historian-admin PlantHistorian Data Access 2019" in full and full.count("/tcp") == 1
    assert "0 hosts up" in run(s, "nmap -p- 10.40.10.0/24").text            # the control network is not reachable
    assert "rule 60" in run(s, "test tcp from 10.5.30.18 to 10.40.2.5 port 5450").text
    detail = run(s, "show rule 60").text
    assert "10.5.30.18" in detail and "214" in detail and "2026-02-19" in detail and "CHG-4471" in detail
    assert "10.5.30.18" in run(s, "show rule 70").text                       # the workstation also tried the PLCs


def test_graded_fact_steps_accept_the_expected_answer_and_reject_near_misses():
    key = load(GRADED_ID).answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_rule"):
        assert answer_matches(key[step_id].expected_answer, key[step_id]), step_id
    assert answer_matches("six are enabled, anything else is denied", key["s1_orient"])
    assert not answer_matches("7 rules and the default drops it", key["s1_orient"])
    assert not answer_matches("443", key["s2_detect"])
    assert not answer_matches("port 5450", key["s3_rule"]) and not answer_matches("rule 50", key["s3_rule"])


CONTAINMENTS = {
    "disable the leftover rule": (["disable rule 60"], True, True),
    "delete the leftover rule": (["delete rule 60"], True, True),
    "narrow deny placed first": (["add rule deny tcp from 10.5.0.0/16 to 10.40.2.5 port 5450 before 60"], True, True),
    "nothing": ([], False, True),
    "deny only the one workstation": (["add rule deny tcp from 10.5.30.18 to 10.40.2.5 port 5450 before 60"], False, True),
    "deny added after the broad rule": (["add rule deny tcp from 10.5.0.0/16 to 10.40.2.5 port 5450"], False, True),
    "block everything": (["add rule deny any from any to any port any before 10"], True, False),
    "cut the historian off entirely": (["add rule deny any from any to 10.40.2.5 port any before 10"], True, False),
    "also remove the corporate deny": (["disable rule 60", "delete rule 70"], True, True),
}


@pytest.mark.parametrize("case", sorted(CONTAINMENTS))
def test_graded_containment_evidence(tmp_path, case):
    commands, closed, kept = CONTAINMENTS[case]
    s = session(tmp_path, GRADED_ID)
    key = s.exercise.answer_key
    for step_id in ("s1_orient", "s2_detect", "s3_rule"):
        assert s.submit(fact_answer(key[step_id])).accepted, step_id
    assert s.submit("The rule was added for the vendor visit and never removed; the workstation used it for hours.").accepted
    assert s.step.id == "s5_contain"
    for command in commands:
        assert run(s, command).ok, command
    result = s.submit("done")
    assert result.accepted and result.message == "Recorded."              # the graded lab never says what is still open
    assert result.evidence == {"exposure_closed": closed, "needed_connections_kept": kept}
    state = "filtered" if closed else "open"
    assert f"5450/tcp {state}" in run(s, "nmap -Pn -p 5450 10.40.2.5").text


def test_removing_the_corporate_deny_is_not_hidden_by_the_default(tmp_path):
    """Deleting rule 70 leaves the PLCs unreachable only because nothing else allows them: the check still passes."""
    s = session(tmp_path, GRADED_ID)
    assert not s.world.network.decide("tcp", "10.5.30.18", "10.40.10.11", 502).allowed


def test_no_step_prompt_or_briefing_gives_away_its_own_answer():
    for exercise_id in (PRACTICE_ID, GRADED_ID):
        ex = load(exercise_id)
        for step in ex.steps:
            key = ex.answer_key[step.id]
            if step.response_type == "fact" and key.leak_terms:
                assert not check_leak(step.prompt, key).leaked, (exercise_id, step.id)
    graded = load(GRADED_ID)
    for word in ("5450", "rule 60", "-p-", "CHG-4471"):
        assert word not in graded.briefing and all(word not in s.prompt for s in graded.steps), word


def test_graded_answers_are_guarded_from_the_tutor():
    key = load(GRADED_ID).answer_key
    assert check_leak("Try scanning with -p- to cover every port.", key["s2_detect"]).leaked
    assert check_leak("It is port 5450.", key["s2_detect"]).leaked
    assert check_leak("Look at rule 60.", key["s3_rule"]).leaked
    assert check_leak("You should disable rule 60.", key["s5_contain"]).leaked
    assert not check_leak("What does a filtered port tell you about the path to that host?", key["s2_detect"]).leaked
    assert not check_leak("Which command shows who has matched a rule?", key["s3_rule"]).leaked


# ---- replay ------------------------------------------------------------------------------------

def test_the_shipped_replay_works_the_graded_lab_to_the_end(tmp_path):
    script = load_script(ROOT / "data/replays/ot_exposure_careful.json")
    path = run_replay(script, ROOT, TutorAgent(lambda m: "What does the output tell you?", lambda q: []), tmp_path)
    events = read_session(path)
    assert events[0]["exercise_id"] == GRADED_ID and events[-1]["type"] == "session_end"
    submissions = [e for e in events if e["type"] == "submission"]
    assert all(e["accepted"] for e in submissions if e["step_id"] != "s2_detect") and len(submissions) == 7
    contain = next(e for e in submissions if e["step_id"] == "s5_contain")
    assert contain["evidence"] == {"exposure_closed": True, "needed_connections_kept": True}
    assert {e["tool"] for e in events if e["type"] == "tool_command"} == {"scan", "firewall"}
    assert sum(1 for e in events if e["type"] == "tutor_turn") >= 2
