import copy
import json
from dataclasses import replace
from datetime import datetime

import pytest
from eval_helpers import PRACTICE, load

from core.evaluation.grading import (
    current_scores, grade_matches, grade_path, load_grade, official_total, record_scores,
)

META = {"student_id": "s-101", "session_id": "abcdef0123456789", "exercise_id": "credential_theft_vpn_siem",
        "session_sha256": "hash-one"}
ALL = ("c_detect", "c_evidence", "c_contain", "c_verify")


def clock(minute=0):
    return lambda: datetime(2026, 11, 28, 10, minute, 0)


def save(tmp_path, entries, marker="Ms Rivera", meta=META, exercise=None, minute=0):
    return record_scores(tmp_path, meta, exercise or load(), entries, marker, now=clock(minute))


def grade(tmp_path):
    return load_grade(tmp_path, "s-101", META["session_id"])


def test_saving_scores_creates_a_grade_file_with_a_history(tmp_path):
    path = save(tmp_path, {"c_detect": {"score": 2, "note": "needed a hint"}, "c_contain": {"score": 3, "note": ""}})
    assert path == grade_path(tmp_path, "s-101", META["session_id"])
    assert path.name.startswith("s-101_abcdef01_") and path.name.endswith("_grade.json")
    g = grade(tmp_path)
    assert len(g["history"]) == 2 and g["version"] == 1 and g["exercise_id"] == "credential_theft_vpn_siem"
    now = current_scores(g)
    assert now["c_detect"]["score"] == 2 and now["c_detect"]["note"] == "needed a hint"
    assert now["c_detect"]["marker"] == "Ms Rivera" and now["c_detect"]["ts"] == "2026-11-28T10:00:00"
    assert set(now) == {"c_detect", "c_contain"}


def test_a_changed_score_is_added_and_the_old_one_is_kept(tmp_path):
    first = {"c_detect": {"score": 2, "note": ""}, "c_contain": {"score": 3, "note": ""}}
    save(tmp_path, first)
    save(tmp_path, {"c_detect": {"score": 1, "note": ""}, "c_contain": {"score": 3, "note": ""}}, minute=5)
    g = grade(tmp_path)
    assert [(h["criterion_id"], h["score"]) for h in g["history"]] == [("c_detect", 2), ("c_contain", 3), ("c_detect", 1)]
    assert current_scores(g)["c_detect"]["score"] == 1


def test_saving_the_same_scores_again_adds_nothing(tmp_path):
    entries = {"c_detect": {"score": 2, "note": "n"}}
    save(tmp_path, entries)
    save(tmp_path, entries, minute=5)
    assert len(grade(tmp_path)["history"]) == 1


def test_a_score_can_be_cleared_and_then_there_is_no_total(tmp_path):
    save(tmp_path, {c: {"score": 2, "note": ""} for c in ALL})
    assert official_total(grade(tmp_path), load()) == {"points": 8, "max_points": 12, "percent": 67}
    save(tmp_path, {"c_verify": {"score": None, "note": ""}}, minute=5)
    g = grade(tmp_path)
    assert current_scores(g)["c_verify"]["score"] is None and official_total(g, load()) is None
    assert official_total(None, load()) is None


def test_criterion_weights_are_used_in_the_total(tmp_path):
    rubric = copy.deepcopy(load().rubric)
    rubric["criteria"][0]["weight"] = 2
    weighted = replace(load(), rubric=rubric)
    save(tmp_path, {"c_detect": {"score": 3, "note": ""}, **{c: {"score": 0, "note": ""} for c in ALL[1:]}}, exercise=weighted)
    assert official_total(grade(tmp_path), weighted) == {"points": 6, "max_points": 15, "percent": 40}


@pytest.mark.parametrize("entries, word", [
    ({"c_detect": {"score": 7, "note": ""}}, "c_detect"),
    ({"c_detect": {"score": "2", "note": ""}}, "c_detect"),
    ({"c_detect": {"score": True, "note": ""}}, "c_detect"),
    ({"c_nope": {"score": 1, "note": ""}}, "c_nope"),
])
def test_a_score_the_rubric_does_not_define_is_refused_and_nothing_is_written(tmp_path, entries, word):
    with pytest.raises(ValueError, match=word):
        save(tmp_path, {"c_contain": {"score": 3, "note": ""}, **entries})
    assert grade(tmp_path) is None


def test_practice_sessions_cannot_be_scored(tmp_path):
    with pytest.raises(ValueError, match="practice"):
        save(tmp_path, {}, exercise=load(PRACTICE))


def test_scores_entered_for_another_version_of_the_file_are_detected(tmp_path):
    save(tmp_path, {"c_detect": {"score": 2, "note": ""}})
    g = grade(tmp_path)
    assert grade_matches(g, "hash-one") and not grade_matches(g, "hash-two")
    assert grade_matches(None, "anything")
    save(tmp_path, {"c_detect": {"score": 2, "note": ""}}, meta={**META, "session_sha256": "hash-two"}, minute=5)
    g = grade(tmp_path)
    assert grade_matches(g, "hash-two") and len(g["history"]) == 2          # re-confirming is recorded


def test_an_unreadable_grade_file_is_set_aside_not_lost(tmp_path):
    path = grade_path(tmp_path, "s-101", META["session_id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{ not json", encoding="utf-8")
    assert grade(tmp_path) is None
    save(tmp_path, {"c_detect": {"score": 2, "note": ""}})
    assert current_scores(grade(tmp_path))["c_detect"]["score"] == 2
    assert path.with_name(path.name + ".unreadable").read_text(encoding="utf-8") == "{ not json"


def test_a_grade_file_with_an_undefined_score_inside_is_not_trusted(tmp_path):
    path = save(tmp_path, {"c_detect": {"score": 2, "note": ""}})
    data = json.loads(path.read_text(encoding="utf-8"))
    data["history"].append({"ts": "x", "marker": "m", "criterion_id": "c_detect", "score": 99, "note": "", "session_sha256": "hash-one"})
    data["history"].append("junk")
    path.write_text(json.dumps(data), encoding="utf-8")
    assert current_scores(grade(tmp_path))["c_detect"]["score"] == 2
    assert official_total(grade(tmp_path), load()) is None


def test_long_marker_and_note_text_is_cut(tmp_path):
    save(tmp_path, {"c_detect": {"score": 2, "note": "n" * 5000}}, marker="M" * 500)
    entry = current_scores(grade(tmp_path))["c_detect"]
    assert len(entry["marker"]) == 80 and len(entry["note"]) == 1000
