import csv
import io
import json
import shutil
from datetime import datetime

from eval_helpers import GRADED, PRACTICE, load, play_session
from test_review import TAXONOMY, by_schema

from core.evaluation.agreement import pairs, summarise
from core.evaluation.cohort import bloom_dok_totals, grades_csv, load_cohort
from core.evaluation.grading import record_scores
from core.evaluation.review import build_review, write_review
from core.lab.session_log import read_bundle

EXERCISES = [load(GRADED), load(PRACTICE)]
ALL = ("c_detect", "c_evidence", "c_contain", "c_verify")


class Folders:
    def __init__(self, tmp_path):
        self.tmp, self.inbox, self.reviews, self.grades = tmp_path, tmp_path / "inbox", tmp_path / "reviews", tmp_path / "grades"
        self.inbox.mkdir()
        self.count = 0

    def add(self, **kwargs):
        self.count += 1
        bundle = play_session(self.tmp / f"play{self.count}", **kwargs)
        return shutil.copy(bundle, self.inbox / f"{self.count:02d}_{bundle.name}")

    def review(self, path, judge_model="qwen3:4b", score=2, minute=0):
        def chat(messages, schema):
            if "score" in schema["properties"]:
                return json.dumps({"score": score, "rationale": "why", "evidence": []})
            return by_schema()(messages, schema)
        bundle = read_bundle(path)
        review = build_review(bundle, load(GRADED) if "credential" in str(bundle.events[0].get("exercise_id")) else load(PRACTICE),
                              chat, judge_model, TAXONOMY, now=lambda: datetime(2026, 11, 28, 9, minute, 0))
        write_review(review, self.reviews)
        return review

    def grade(self, review, scores):
        record_scores(self.grades, review, load(GRADED), {c: {"score": s, "note": ""} for c, s in scores.items()}, "Ms R")

    def load(self):
        return load_cohort(self.inbox, self.reviews, self.grades, EXERCISES)


def test_a_mixed_folder_is_sorted_into_sessions_and_problems(tmp_path):
    f = Folders(tmp_path)
    graded = f.add()
    f.add(exercise_id=PRACTICE)
    f.add()                                           # a retake by the same student
    f.add(stop_after="s2_detect", student_id="s-202")
    shutil.copy(graded, f.inbox / "copy_of_first.zip")
    (f.inbox / "notes.zip").write_text("hello")
    rows, problems = f.load()
    real = [r for r in rows if r.duplicate_of is None]
    assert len(rows) == 5 and len(real) == 4
    duplicate = next(r for r in rows if r.duplicate_of)
    assert (duplicate.duplicate_of, duplicate.file) == (graded.name, "copy_of_first.zip")
    assert duplicate.reviews == [] and duplicate.grade is None
    assert sorted(r.mode for r in real) == ["graded", "graded", "graded", "practice"]
    assert [r.finished for r in real if r.student_id == "s-202"] == [False]
    assert problems == ["notes.zip: not a turn-in file."]


def test_a_session_for_an_exercise_that_is_not_installed_is_a_problem_not_a_row(tmp_path):
    f = Folders(tmp_path)
    f.add()
    rows, problems = load_cohort(f.inbox, f.reviews, f.grades, [load(PRACTICE)])
    assert rows == [] and len(problems) == 1 and "'credential_theft_vpn_siem' is not installed" in problems[0]


def test_a_row_summarises_what_the_student_did(tmp_path):
    f = Folders(tmp_path)
    f.add()
    row = f.load()[0][0]
    assert (row.student_id, row.exercise_title, row.verified, row.finished) == ("s-101", load().title, True, True)
    assert (row.steps_done, row.steps_total, row.help_requests, row.reveals) == (6, 6, 1, 0)
    assert row.minutes is not None and row.minutes >= 0 and row.started and row.reviews == [] and row.grade is None


def test_reviews_and_grades_attach_to_their_session_oldest_review_first(tmp_path):
    f = Folders(tmp_path)
    first, second = f.add(), f.add(student_id="s-202")
    f.review(first, "qwen3:4b", minute=1)
    review = f.review(first, "gemma4:e4b", minute=2)
    f.grade(review, {"c_detect": 2})
    rows, _ = f.load()
    by_student = {r.student_id: r for r in rows}
    assert [r["judge_model"] for r in by_student["s-101"].reviews] == ["qwen3:4b", "gemma4:e4b"]
    assert by_student["s-101"].grade is not None and by_student["s-202"].reviews == [] and by_student["s-202"].grade is None
    bloom, dok = bloom_dok_totals(rows)
    assert bloom["apply"] == 1 and dok["2"] == 1                 # the latest review of each session, counted once


def test_agreement_counts_no_score_separately_and_never_as_zero(tmp_path):
    f = Folders(tmp_path)
    path = f.add()
    review = f.review(path, score=2)
    f.grade(review, {"c_detect": 2, "c_evidence": 1, "c_contain": 3})
    rows, _ = f.load()
    rows[0].reviews[0]["criteria"][2]["judge_score"] = None       # the judge gave no score for c_contain
    found = pairs(rows)
    assert len(found) == 3 and {p["criterion_id"] for p in found} == {"c_detect", "c_evidence", "c_contain"}
    summary = summarise(found)
    assert summary == [{"judge_model": "qwen3:4b", "sessions": 1, "n": 2, "no_score": 1, "exact_percent": 50,
                        "within_one_percent": 100, "mean_difference": 0.5}]


def test_agreement_with_nothing_to_compare_is_empty_not_an_error(tmp_path):
    f = Folders(tmp_path)
    f.review(f.add())
    rows, _ = f.load()
    assert pairs(rows) == [] and summarise([]) == []
    only_missing = [{"judge_model": "m", "criterion_id": "c", "official": 2, "judge": None, "max_score": 3, "session": "h"}]
    assert summarise(only_missing) == [{"judge_model": "m", "sessions": 1, "n": 0, "no_score": 1, "exact_percent": None,
                                        "within_one_percent": None, "mean_difference": None}]


def test_judge_models_and_criteria_are_summarised_separately(tmp_path):
    f = Folders(tmp_path)
    path = f.add()
    review = f.review(path, "qwen3:4b", score=2, minute=1)
    f.review(path, "gemma4:e4b", score=0, minute=2)
    f.grade(review, {c: 2 for c in ALL})
    found = pairs(f.load()[0])
    by_model = {s["judge_model"]: s for s in summarise(found)}
    assert by_model["qwen3:4b"]["exact_percent"] == 100 and by_model["gemma4:e4b"]["exact_percent"] == 0
    assert by_model["gemma4:e4b"]["mean_difference"] == -2.0 and by_model["gemma4:e4b"]["within_one_percent"] == 0
    by_criterion = summarise(found, by="criterion_id")
    assert [s["criterion_id"] for s in by_criterion] == sorted(ALL) and all(s["n"] == 2 for s in by_criterion)
    assert all(s["sessions"] == 1 for s in by_criterion)


def test_a_review_of_an_older_version_of_the_file_is_left_out_of_agreement(tmp_path):
    f = Folders(tmp_path)
    review = f.review(f.add())
    f.grade(review, {"c_detect": 2})
    rows, _ = f.load()
    rows[0].reviews[0]["session_sha256"] = "an-older-hash"
    assert pairs(rows) == []


def test_duplicates_and_practice_sessions_stay_out_of_the_statistics_and_the_csv(tmp_path):
    f = Folders(tmp_path)
    path = f.add(student_id="=cmd,1")
    f.add(exercise_id=PRACTICE)
    shutil.copy(path, f.inbox / "zz_copy.zip")
    review = f.review(path)
    f.grade(review, {"c_detect": 2, "c_evidence": 3})
    rows, _ = f.load()
    assert len(pairs(rows)) == 2
    lines = list(csv.reader(io.StringIO(grades_csv(rows, EXERCISES))))
    assert len(lines) == 2 and lines[0][:3] == ["student_id", "exercise_id", "file"]
    record = dict(zip(lines[0], lines[1]))
    assert record["student_id"].startswith("'") and "," in record["student_id"]
    assert (record["official_c_detect"], record["official_c_evidence"], record["official_c_contain"]) == ("2", "3", "")
    assert record["official_percent"] == "" and record["scores_need_recheck"] == "no"
