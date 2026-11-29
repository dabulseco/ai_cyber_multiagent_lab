import copy
import json
import shutil
from datetime import datetime
from pathlib import Path

import pytest

from core.lab.exercise import list_exercises, load_exercise
from core.package.rubric_edit import save_rubric, validate_rubric

ROOT = Path(__file__).resolve().parents[2]
NAME = "credential_theft_vpn_siem.json"
NOW = lambda: datetime(2026, 11, 28, 10, 0, 0)  # noqa: E731


@pytest.fixture
def path(tmp_path):
    folder = tmp_path / "exercises"
    shutil.copytree(ROOT / "data" / "exercises", folder)
    return folder / NAME


def parts(path):
    ex = load_exercise(path)
    return copy.deepcopy(ex.rubric), {s.id: s.criterion_id for s in ex.steps}, ex


def test_the_shipped_rubric_is_valid(path):
    rubric, steps, ex = parts(path)
    assert validate_rubric(rubric, steps, ex) == []


def _problems(path, change):
    rubric, steps, ex = parts(path)
    change(rubric, steps)
    return " ".join(validate_rubric(rubric, steps, ex))


def test_deleting_a_criterion_a_step_still_counts_toward_is_caught(path):
    text = _problems(path, lambda r, s: r["criteria"].pop(0))
    assert "s1_orient" in text and "c_detect" in text


def test_each_rubric_rule_names_what_is_wrong(path):
    assert "used twice" in _problems(path, lambda r, s: r["criteria"][1].update(id="c_detect"))
    assert "c_detect" in _problems(path, lambda r, s: r["criteria"][0].update(levels=r["criteria"][0]["levels"][:1]))
    assert "counting up from 0" in _problems(path, lambda r, s: r["criteria"][0]["levels"][1].update(score=0))
    assert "counting up from 0" in _problems(path, lambda r, s: r["criteria"][0]["levels"][3].update(score=5))
    assert "counting up from 0" in _problems(path, lambda r, s: r["criteria"][0]["levels"][3].update(score="3"))
    assert "score 2 is empty" in _problems(path, lambda r, s: r["criteria"][0]["levels"][2].update(descriptor="  "))
    assert "description is empty" in _problems(path, lambda r, s: r["criteria"][0].update(description=""))
    assert "weight" in _problems(path, lambda r, s: r["criteria"][0].update(weight=0))
    assert "weight" in _problems(path, lambda r, s: r["criteria"][0].update(weight=True))
    assert "the id must" in _problems(path, lambda r, s: (r["criteria"][0].update(id="Bad Id"), s.update(s1_orient="Bad Id")))
    assert "no step counts toward" in _problems(path, lambda r, s: s.update(s6_verify=None))
    assert "Every step" in _problems(path, lambda r, s: s.pop("s1_orient"))
    assert "Every step" in _problems(path, lambda r, s: s.update(s99="c_detect"))
    assert "not in the rubric" in _problems(path, lambda r, s: s.update(s1_orient="c_missing"))
    assert "at least one criterion" in _problems(path, lambda r, s: (r["criteria"].clear(), [s.update({k: None}) for k in list(s)]))


def test_saving_changes_only_the_rubric_and_keeps_the_old_file(path):
    before = json.loads(path.read_text(encoding="utf-8"))
    original = path.read_bytes()
    rubric, steps, _ = parts(path)
    rubric["criteria"][0]["levels"][3]["descriptor"] = "Finds it alone, using a baseline."
    rubric["criteria"][0]["weight"] = 2
    steps["s1_orient"] = None
    kept = save_rubric(path, rubric, steps, now=NOW)
    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["rubric"]["criteria"][0]["weight"] == 2
    assert after["rubric"]["criteria"][0]["levels"][3]["descriptor"] == "Finds it alone, using a baseline."
    assert after["steps"][0]["criterion_id"] is None and after["steps"][1]["criterion_id"] == "c_detect"
    assert after["answer_key"] == before["answer_key"]
    assert [{k: v for k, v in s.items() if k != "criterion_id"} for s in after["steps"]] == [
        {k: v for k, v in s.items() if k != "criterion_id"} for s in before["steps"]]
    assert {k: v for k, v in after.items() if k not in ("rubric", "steps")} == {
        k: v for k, v in before.items() if k not in ("rubric", "steps")}
    assert kept.read_bytes() == original and kept.parent.name == "_history"
    assert load_exercise(path).rubric["criteria"][0]["weight"] == 2


def test_an_invalid_rubric_is_not_saved_and_nothing_is_left_behind(path):
    original = path.read_bytes()
    rubric, steps, _ = parts(path)
    rubric["criteria"].pop(0)
    with pytest.raises(ValueError, match="c_detect"):
        save_rubric(path, rubric, steps, now=NOW)
    assert path.read_bytes() == original
    assert sorted(p.name for p in path.parent.iterdir()) == sorted(p.name for p in (ROOT / "data" / "exercises").glob("*.json"))


def test_two_saves_in_the_same_second_keep_two_copies(path):
    rubric, steps, _ = parts(path)
    first = save_rubric(path, rubric, steps, now=NOW)
    rubric["criteria"][0]["weight"] = 3
    second = save_rubric(path, rubric, steps, now=NOW)
    assert first != second and first.exists() and second.exists()


def test_history_copies_are_not_listed_as_exercises(path):
    rubric, steps, _ = parts(path)
    before = sorted(ex.id for ex in list_exercises(path.parent))
    save_rubric(path, rubric, steps, now=NOW)
    assert (path.parent / "_history").is_dir() and len(before) >= 2
    assert sorted(ex.id for ex in list_exercises(path.parent)) == before
