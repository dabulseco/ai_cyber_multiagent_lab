from pathlib import Path
import json
import pytest
from core.lab.exercise import load_exercise, list_exercises, answer_matches, PHASES

EX = Path(__file__).resolve().parents[2] / "data" / "exercises" / "credential_theft_vpn_siem.json"


def test_exercise_loads_with_steps_in_phase_order_and_separate_key():
    ex = load_exercise(EX)
    assert [s.id for s in ex.steps] == ["s1_orient", "s2_detect", "s3_scope", "s4_timeline", "s5_contain", "s6_verify"]
    assert [PHASES.index(s.phase) for s in ex.steps] == sorted(PHASES.index(s.phase) for s in ex.steps)
    assert not hasattr(ex.steps[1], "expected_answer") and ex.answer_key["s2_detect"].leak_terms[0] == "185.199.111.42"
    assert {c["id"] for c in ex.rubric["criteria"]} == {"c_detect", "c_evidence", "c_contain", "c_verify"}


def test_answer_matching_is_case_insensitive_and_needs_every_group():
    key = load_exercise(EX).answer_key
    assert answer_matches("Web, VPN, auth and FileShare", key["s1_orient"]) is True
    assert answer_matches("web and vpn", key["s1_orient"]) is False
    assert answer_matches("anything at all", key["s4_timeline"]) is True


def test_every_criterion_has_four_described_levels_and_contain_step_has_a_state_check():
    ex = load_exercise(EX)
    for criterion in ex.rubric["criteria"]:
        assert [lvl["score"] for lvl in criterion["levels"]] == [0, 1, 2, 3]
        assert all(lvl["descriptor"].strip() for lvl in criterion["levels"])
    assert ex.answer_key["s5_contain"].state_check == {
        "blocked_ips_include": ["185.199.111.42"], "accounts_disabled": ["jlee"], "sessions_killed": ["jlee"]}
    assert all(k.expected_answer.strip() for k in ex.answer_key.values())


def test_list_exercises_finds_the_exercise():
    assert "credential_theft_vpn_siem" in [e.id for e in list_exercises(EX.parent)]


@pytest.mark.parametrize("mutate,fragment", [
    (lambda d: d["steps"][0].__setitem__("phase", "attack"), "phase"),
    (lambda d: d["steps"][1].__setitem__("id", "s1_orient"), "duplicate"),
    (lambda d: d["answer_key"].pop("s3_scope"), "s3_scope"),
    (lambda d: d["steps"][0].__setitem__("criterion_id", "c_nope"), "c_nope"),
])
def test_invalid_exercise_is_rejected_with_a_named_problem(tmp_path, mutate, fragment):
    data = json.loads(EX.read_text(encoding="utf-8"))
    mutate(data)
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match=fragment):
        load_exercise(p)


def test_exercise_leak_terms_cover_paraphrased_answers():
    from core.tutor.guard import check_leak
    key = load_exercise(EX).answer_key
    assert check_leak("Block the attacker's address, disable jlee's account, and terminate jlee's sessions.", key["s5_contain"]).leaked
    assert check_leak("Try grouping: stats count by the index field.", key["s1_orient"]).leaked
    assert check_leak("Look for the login from the 45.83 address. Recommend MFA.", key["s6_verify"]).leaked
    assert check_leak("What does the attacker still have that lets them back in?", key["s5_contain"]).leaked is False


# ---- practice mode -----------------------------------------------------------

from core.lab.exercise import StepKey, command_matches


def _write(tmp_path, **over):
    data = {"id": "x", "title": "X", "track": "cyber", "tool": "siem", "scenario_id": "s", "world": "w",
            "steps": [{"id": "a", "phase": "setup", "prompt": "p", "response_type": "run",
                       "teach": "Every query starts with search.", "example_command": "search index=* | head 5"}],
            "answer_key": {"a": {"expected_answer": "search index=* | head 5", "run_terms": [["search"], ["head"]],
                                 "feedback": "Try again."}}, "mode": "practice"}
    data.update(over)
    path = tmp_path / "x.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_practice_fields_load(tmp_path):
    ex = load_exercise(_write(tmp_path, prerequisite="other", prerequisite_required=True))
    assert ex.mode == "practice" and ex.prerequisite == "other" and ex.prerequisite_required is True
    assert ex.steps[0].teach.startswith("Every query") and ex.steps[0].example_command == "search index=* | head 5"
    assert ex.answer_key["a"].run_terms == [["search"], ["head"]] and ex.answer_key["a"].feedback == "Try again."


def test_file_without_mode_is_graded():
    ex = load_exercise(EX)
    assert ex.mode == "graded" and ex.prerequisite_required is False and ex.steps[0].teach == ""
    assert ex.prerequisite == "siem_basics_practice"


def test_unknown_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown mode"):
        load_exercise(_write(tmp_path, mode="exam"))


def test_run_step_is_rejected_in_a_graded_exercise(tmp_path):
    with pytest.raises(ValueError, match="only allowed in a practice exercise"):
        load_exercise(_write(tmp_path, mode="graded"))


def test_run_step_without_run_terms_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="needs run_terms"):
        load_exercise(_write(tmp_path, answer_key={"a": {"expected_answer": "x"}}))


def test_command_matches_needs_one_term_from_every_group_ignoring_case():
    key = StepKey("", [], [], None, run_terms=[["stats"], ["src_ip", "source"]])
    assert command_matches("search index=auth | STATS count by src_ip", key)
    assert not command_matches("search index=auth | stats count by user", key)
    assert not command_matches("anything", StepKey("", [], [], None))      # no run_terms: never matches


def test_command_matching_ignores_spacing_so_a_term_can_name_a_whole_pipe_stage():
    key = StepKey("", [], [], None, run_terms=[["|statsdc(user)bysrc_ip"]])
    assert command_matches("search index=auth  |  stats dc( user ) by src_ip", key)
    assert not command_matches('search "dc(user)" src_ip', key)            # bare words, no stats stage


def test_prerequisite_required_must_be_true_or_false(tmp_path):
    with pytest.raises(ValueError, match="prerequisite_required must be true or false"):
        load_exercise(_write(tmp_path, prerequisite_required="false"))


# ---- terms an answer key refuses ---------------------------------------------

from core.lab.exercise import MAX_REJECT_TERM_CHARS, MAX_REJECT_TERMS  # noqa: E402


def _fact(tmp_path, **key):
    step = {"id": "a", "phase": "setup", "prompt": "How many riders?", "response_type": "fact"}
    answer = {"expected_answer": "Eight riders.", "accept_terms": [["eight", "8"]], "feedback": "Count the rows again.", **key}
    return _write(tmp_path, steps=[step], answer_key={"a": answer})


def test_an_answer_that_holds_a_refused_term_does_not_match():
    key = StepKey("Eight.", [["eight", "8"]], [], None, reject_terms=["eighteen", "eighty"])
    assert answer_matches("eight", key) and answer_matches("There are Eight of them", key) and answer_matches("8", key)
    assert not answer_matches("eighteen", key) and not answer_matches("EIGHTEEN riders", key) and not answer_matches("eighty-one", key)
    assert not answer_matches("eight, or perhaps eighteen", key)  # it holds a refused term, whatever else it holds
    assert not answer_matches("seven", key)  # and a refused term is never what makes an answer match
    run = StepKey("Friday at 10:00.", [["friday"], ["10:00"]], [], None, reject_terms=["11 December", "December 11"])
    assert answer_matches("Friday 18 December at 10:00", run) and not answer_matches("Friday 11 december at 10:00", run)
    assert not answer_matches("10:00 on Friday, DECEMBER 11", run) and not answer_matches("friday", run)


def test_a_refused_term_is_found_by_the_same_rule_as_an_accepted_one():
    key = StepKey("", [["host"]], [], None, reject_terms=["13", "10.0.0.5", "n-12"])
    assert not answer_matches("host 13", key) and not answer_matches("host n-12", key) and not answer_matches("host 10.0.0.5", key)
    # a bare number stands alone, and an address or an id is not found inside a longer one
    assert answer_matches("host 130", key) and answer_matches("host 203.0.113.61", key)
    assert answer_matches("host 10.0.0.51", key) and answer_matches("host n-120", key)


def test_no_refused_terms_is_the_behaviour_there_always_was():
    for answer in ("eight", "eighteen", "", None, "8", "18", "seven"):
        with_none = StepKey("Eight.", [["eight", "8"]], [], None)
        assert with_none.reject_terms == []
        assert answer_matches(answer, with_none) is answer_matches(answer, StepKey("Eight.", [["eight", "8"]], [], None, reject_terms=[]))
    assert answer_matches("eighteen", StepKey("Eight.", [["eight"]], [], None)) is True  # as shipped exercises have it
    assert answer_matches("anything", StepKey("", [], [], None)) is True
    assert answer_matches("anything", StepKey("", [], [], None, reject_terms=["any"])) is False


def test_refused_terms_load_and_are_absent_from_every_file_without_them(tmp_path):
    ex = load_exercise(_fact(tmp_path, reject_terms=["eighteen", "Eighty"]))
    assert ex.answer_key["a"].reject_terms == ["eighteen", "Eighty"]
    assert not hasattr(ex.steps[0], "reject_terms")
    assert load_exercise(_fact(tmp_path)).answer_key["a"].reject_terms == []
    assert load_exercise(_fact(tmp_path, reject_terms=[])).answer_key["a"].reject_terms == []
    assert all(key.reject_terms == [] for key in load_exercise(EX).answer_key.values())
    full = ["t%d" % n for n in range(MAX_REJECT_TERMS)]
    assert load_exercise(_fact(tmp_path, reject_terms=full)).answer_key["a"].reject_terms == full
    assert load_exercise(_fact(tmp_path, reject_terms=["x" * MAX_REJECT_TERM_CHARS])).answer_key["a"].reject_terms


@pytest.mark.parametrize("bad", ["eighteen", None, {"eighteen": True}, [["eighteen"]], [18], [None], [""], ["   "], ["eighteen", ""],
                                 ["x" * 81], ["t%d" % n for n in range(41)], 18, True])
def test_refused_terms_that_are_not_a_short_list_of_words_are_refused_at_load(tmp_path, bad):
    with pytest.raises(ValueError, match=r"x\.json: step 'a' has reject_terms that must be a list of at most 40 pieces of text, "
                                         r"each with something in it and at most 80 characters long"):
        load_exercise(_fact(tmp_path, reject_terms=bad))


def test_a_refused_answer_reads_as_any_wrong_answer_and_the_terms_reach_no_one(tmp_path):
    from core.evaluation.evidence import step_evidence
    from core.lab.session import LabSession
    from core.lab.session_log import SessionLog, read_session
    from core.lab.world import World
    from core.tutor.agent import TutorAgent

    ex = load_exercise(_fact(tmp_path, reject_terms=["eighteen", "zq-refused"]))
    seen = []
    world = World.load(EX.parents[1] / "worlds" / load_exercise(EX).world)
    s = LabSession.start(ex, world, TutorAgent(lambda m: seen.append(m) or "What did you count?", lambda q: []),
                         SessionLog.create(tmp_path / "logs", "s-1"), "s-1", "college", "m", clock=lambda: 0.0)
    refused = s.submit("eighteen")
    assert not refused.accepted and refused.message == "Count the rows again." and refused.model_answer == "" and s.step.id == "a"
    assert s.progress.failed_attempts == 1  # it counts as a wrong answer, as any other does
    s.ask_tutor("is it more than ten?")
    assert seen and "zq-refused" not in str(seen) and "reject" not in str(seen).lower()
    assert s.submit("eight of them").accepted
    events = read_session(s.log.path)
    assert "zq-refused" not in str(events) and "reject_terms" not in str(events)
    assert "zq-refused" not in str(step_evidence(events, ex)) and "reject_terms" not in str(step_evidence(events, ex))
