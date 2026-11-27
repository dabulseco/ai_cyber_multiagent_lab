from pathlib import Path

from core.lab.exercise import answer_matches, command_matches, load_exercise
from core.lab.siem import run_query
from core.lab.world import World

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "data/exercises/siem_basics_practice.json"
EX = load_exercise(PATH) if PATH.exists() else None


def test_walk_through_shape():
    assert EX.mode == "practice" and EX.world == "siem_practice_portal" and EX.title.startswith("Practice: ")
    assert [s.id for s in EX.steps] == [
        "p01_search", "p02_stats", "p03_indexes", "p04_filter", "p05_top", "p06_spray", "p07_pivot",
        "p08_success", "p09_file", "p10_timeline", "p11_contain", "p12_new_events", "p13_held"]
    assert all(s.criterion_id is None for s in EX.steps) and EX.rubric["criteria"] == []


def test_every_run_step_can_be_completed_with_its_own_command():
    events = World.load(ROOT / "data/worlds" / EX.world).events
    for step in (s for s in EX.steps if s.response_type == "run"):
        key = EX.answer_key[step.id]
        command = step.example_command or key.expected_answer
        assert run_query(command, events).error is None, step.id
        assert command_matches(command, key), step.id
        assert step.teach, step.id


def test_every_fact_step_accepts_its_own_expected_answer_and_has_feedback():
    for step in (s for s in EX.steps if s.response_type == "fact"):
        key = EX.answer_key[step.id]
        assert answer_matches(key.expected_answer, key), step.id
        assert key.feedback, step.id


def test_first_steps_show_the_command_and_later_steps_do_not():
    by_id = {s.id: s for s in EX.steps}
    assert by_id["p01_search"].example_command and not by_id["p06_spray"].example_command


def test_graded_lab_recommends_this_practice_but_does_not_require_it():
    graded = load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json")
    assert graded.prerequisite == EX.id and graded.prerequisite_required is False
