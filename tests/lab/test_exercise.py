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
