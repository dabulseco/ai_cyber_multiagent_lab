"""Tests added after the independent review of Plan 3a."""
import csv
import io
import json
import shutil

import pytest
from eval_helpers import GRADED, load
from test_cohort import ALL, EXERCISES, Folders

from core.evaluation.agreement import pairs, summarise
from core.evaluation.cohort import grades_csv
from core.evaluation.grading import (
    current_scores, grade_path, load_grade, official_total, read_grade, record_scores,
)

SCORES = {c: {"score": 3, "note": ""} for c in ALL}


def meta(student, session, sha="h1"):
    return {"student_id": student, "session_id": session, "session_sha256": sha}


# ---- a grade belongs to exactly one student and session --------------------------

def test_look_alike_students_and_sessions_get_separate_grade_files(tmp_path):
    alice, mallory = meta("alice.b", "3b6d0927aaaa"), meta("alice b", "3b6d0927bbbb")
    assert grade_path(tmp_path, "alice.b", "3b6d0927aaaa") != grade_path(tmp_path, "alice b", "3b6d0927bbbb")
    assert grade_path(tmp_path, "s", "zzzz-1") != grade_path(tmp_path, "s", "zzzz-2")      # no hex characters at all
    record_scores(tmp_path, alice, load(), SCORES, "Ms R")
    assert load_grade(tmp_path, "alice b", "3b6d0927bbbb") is None
    record_scores(tmp_path, mallory, load(), {"c_detect": {"score": 0, "note": ""}}, "Ms R")
    assert official_total(load_grade(tmp_path, "alice.b", "3b6d0927aaaa"), load())["percent"] == 100
    assert len(list(tmp_path.glob("*_grade.json"))) == 2


def test_a_grade_file_that_names_another_session_is_not_used_or_written_into(tmp_path):
    record_scores(tmp_path, meta("s-1", "aaaa1111"), load(), SCORES, "Ms R")
    path = grade_path(tmp_path, "s-1", "aaaa1111")
    forged = grade_path(tmp_path, "s-2", "bbbb2222")
    shutil.copy(path, forged)                                   # someone copies a grade file onto another name
    assert read_grade(tmp_path, "s-2", "bbbb2222") == (None, "other_session")
    with pytest.raises(ValueError, match="another session"):
        record_scores(tmp_path, meta("s-2", "bbbb2222"), load(), SCORES, "Ms R")
    assert json.loads(forged.read_text(encoding="utf-8"))["student_id"] == "s-1"          # left exactly as it was


def test_a_file_that_cannot_be_opened_right_now_is_not_thrown_away(tmp_path, monkeypatch):
    record_scores(tmp_path, meta("s-1", "aaaa1111"), load(), SCORES, "Ms R")
    path = grade_path(tmp_path, "s-1", "aaaa1111")
    before = path.read_text(encoding="utf-8")
    real = type(path).read_text

    def locked(self, *args, **kwargs):
        if self.name.endswith("_grade.json"):
            raise PermissionError("locked by another program")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(type(path), "read_text", locked)
    assert read_grade(tmp_path, "s-1", "aaaa1111") == (None, "unavailable")
    with pytest.raises(OSError):
        record_scores(tmp_path, meta("s-1", "aaaa1111"), load(), {"c_detect": {"score": 0, "note": ""}}, "Ms R")
    monkeypatch.undo()
    assert path.read_text(encoding="utf-8") == before and not list(tmp_path.glob("*.unreadable*"))


def test_each_unreadable_grade_file_is_kept(tmp_path):
    path = grade_path(tmp_path, "s-1", "aaaa1111")
    path.parent.mkdir(parents=True, exist_ok=True)
    for junk in ("{ one", "{ two"):
        path.write_text(junk, encoding="utf-8")
        assert read_grade(tmp_path, "s-1", "aaaa1111") == (None, "unreadable")
        record_scores(tmp_path, meta("s-1", "aaaa1111"), load(), SCORES, "Ms R")
    kept = sorted(p.read_text(encoding="utf-8") for p in tmp_path.glob("*.unreadable*"))
    assert kept == ["{ one", "{ two"]


@pytest.mark.parametrize("bad", [[], None, "x", 5])
def test_a_grade_file_with_a_broken_allowed_scores_field_still_loads(tmp_path, bad):
    path = record_scores(tmp_path, meta("s-1", "aaaa1111"), load(), SCORES, "Ms R")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["allowed_scores"] = bad
    path.write_text(json.dumps(data), encoding="utf-8")
    assert current_scores(load_grade(tmp_path, "s-1", "aaaa1111"))["c_detect"]["score"] == 3


# ---- scores entered for an earlier version of the file ---------------------------

def _stale(tmp_path):
    f = Folders(tmp_path)
    review = f.review(f.add())
    record_scores(f.grades, {**review, "session_sha256": "an-older-hash"}, load(GRADED), SCORES, "Ms R")
    return f


def test_scores_for_an_earlier_version_are_not_a_total_an_export_or_an_agreement(tmp_path):
    f = _stale(tmp_path)
    rows, _ = f.load()
    row = rows[0]
    assert official_total(row.grade, load(), row.sha256) is None
    assert official_total(row.grade, load()) is not None                    # the scores themselves are still on file
    assert pairs(rows) == []
    record = next(csv.DictReader(io.StringIO(grades_csv(rows, EXERCISES))))
    assert record["official_c_detect"] == "" and record["official_percent"] == ""
    assert record["scores_need_recheck"] == "yes"


# ---- what the export and the agreement tables contain ------------------------------

def test_the_official_scores_export_holds_no_judge_scores(tmp_path):
    f = Folders(tmp_path)
    f.review(f.add())
    text = grades_csv(f.load()[0], EXERCISES)
    assert "judge" not in text.lower() and "qwen" not in text


@pytest.mark.parametrize("student", ["=1+1", "+1", "-1", "@x", "\t=HYPERLINK(1)", "\r=1"])
def test_no_cell_in_the_export_can_start_a_formula(tmp_path, student):
    f = Folders(tmp_path)
    f.add(student_id=student)
    record = next(csv.DictReader(io.StringIO(grades_csv(f.load()[0], EXERCISES))))
    assert record["student_id"].startswith("'")


def test_rerunning_a_judge_does_not_give_one_session_more_weight(tmp_path):
    f = Folders(tmp_path)
    a, b = f.add(), f.add(student_id="s-202")
    for minute in range(1, 6):
        review_a = f.review(a, score=2, minute=minute)                       # five runs, all exact
    review_b = f.review(b, score=0, minute=1)                                # one run, off by 2
    f.grade(review_a, {c: 2 for c in ALL})
    record_scores(f.grades, review_b, load(GRADED), {c: {"score": 2, "note": ""} for c in ALL}, "Ms R")
    summary = summarise(pairs(f.load()[0]))
    assert len(summary) == 1 and summary[0]["n"] == 8 and summary[0]["sessions"] == 2
    assert summary[0]["exact_percent"] == 50


def test_only_the_latest_run_of_a_judge_on_a_session_is_compared(tmp_path):
    f = Folders(tmp_path)
    path = f.add()
    f.review(path, score=0, minute=1)
    review = f.review(path, score=2, minute=2)
    f.grade(review, {"c_detect": 2})
    found = pairs(f.load()[0])
    assert [(p["official"], p["judge"]) for p in found] == [(2, 2)]


# ---- bad files are reported, and never crash ---------------------------------------

def test_unreadable_and_misfiled_grades_and_reviews_are_reported(tmp_path):
    f = Folders(tmp_path)
    review = f.review(f.add())
    f.grade(review, {"c_detect": 2})
    next(f.reviews.glob("*_review.json")).write_text("nope", encoding="utf-8")
    grade_path(f.grades, review["student_id"], review["session_id"]).write_text("{ not json", encoding="utf-8")
    rows, problems = f.load()
    assert rows[0].reviews == [] and rows[0].grade is None
    assert any("review" in p and "could not be read" in p for p in problems)
    assert any("grade" in p and "could not be read" in p for p in problems)


@pytest.mark.parametrize("criterion", [
    {"criterion_id": ["c_detect"], "judge_score": 2}, {"criterion_id": {"a": 1}}, "junk", {"judge_score": 2},
])
def test_a_review_with_malformed_criteria_cannot_break_the_statistics(tmp_path, criterion):
    f = Folders(tmp_path)
    review = f.review(f.add())
    f.grade(review, {"c_detect": 2})
    path = next(f.reviews.glob("*_review.json"))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["criteria"].append(criterion)
    path.write_text(json.dumps(data), encoding="utf-8")
    rows, _ = f.load()
    assert len(pairs(rows)) == 1 and grades_csv(rows, EXERCISES)


def test_a_long_or_formatted_exercise_id_is_cut_in_the_problem_note(tmp_path):
    import hashlib
    import zipfile
    f = Folders(tmp_path)
    raw = json.dumps({"type": "session_start", "exercise_id": "**bold** " + "x" * 500, "session_id": "s", "student_id": "x"}).encode()
    with zipfile.ZipFile(f.inbox / "odd.zip", "w") as zf:
        zf.writestr("session.jsonl", raw)
        zf.writestr("manifest.json", json.dumps({"sha256": hashlib.sha256(raw).hexdigest()}))
    _, problems = f.load()
    assert len(problems) == 1 and len(problems[0]) < 160
