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
