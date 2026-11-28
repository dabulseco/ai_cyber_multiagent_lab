import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "evaluation"))
from eval_helpers import GRADED, PRACTICE, load, play_session  # noqa: E402

from core.evaluation.classify import load_taxonomy  # noqa: E402
from core.evaluation.grading import load_grade, record_scores  # noqa: E402
from core.evaluation.review import build_review, write_review  # noqa: E402
from core.lab.session_log import read_bundle  # noqa: E402

RATIONALE = "Found the login after one hint from the tutor."
ALL = ("c_detect", "c_evidence", "c_contain", "c_verify")


def _src(tmp_path: Path) -> str:
    return f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from instructor_review_page import instructor_review_page
T = Path(r'{tmp_path}')
instructor_review_page(ROOT, inbox_dir=T / 'inbox', review_dir=T / 'reviews', grade_dir=T / 'grades')
"""


def _chat(messages, schema):
    props = schema["properties"]
    if "score" in props:
        return json.dumps({"score": 2, "rationale": RATIONALE, "evidence": []})
    if "bloom" in props:
        return json.dumps({"bloom": "analyze", "dok": 3, "rationale": "r"})
    return json.dumps({"revealed": False, "rationale": "r"})


def _setup(tmp_path, reviewed=True, **kwargs):
    bundle = play_session(tmp_path / f"play{len(list(tmp_path.glob('play*')))}", **kwargs)
    inbox = tmp_path / "inbox"
    inbox.mkdir(exist_ok=True)
    path = Path(shutil.copy(bundle, inbox / bundle.name))
    review = None
    if reviewed:
        exercise = load(kwargs.get("exercise_id", GRADED))
        review = build_review(read_bundle(path), exercise, _chat, "qwen3:4b",
                              load_taxonomy(ROOT / "data/taxonomy/bloom_dok.json"), now=lambda: datetime(2026, 11, 28, 9, 0, 0))
        write_review(review, tmp_path / "reviews")
    return path, review


def _text(at) -> str:
    parts = [e.value for group in (at.markdown, at.info, at.warning, at.error, at.caption, at.success, at.text) for e in group]
    parts += [df.value.to_string() for df in at.dataframe]
    return "\n".join(str(p) for p in parts)


def _run(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=60)
    assert not at.exception
    return at


def _score_boxes(at):
    return [s for s in at.selectbox if s.key and s.key.startswith("ir_score_")]


def test_the_cohort_lists_the_session(tmp_path):
    _setup(tmp_path)
    text = _text(_run(tmp_path))
    assert "s-101" in text and load().title in text and "not scored yet" in text


def test_judge_scores_are_hidden_and_inputs_start_empty_until_the_instructor_scores(tmp_path):
    _setup(tmp_path)
    at = _run(tmp_path)
    boxes = _score_boxes(at)
    assert len(boxes) == 4 and all(b.value == "not entered" for b in boxes)
    assert RATIONALE not in _text(at) and "hidden until you save" in _text(at)


def test_unticking_the_box_shows_the_judge_without_filling_in_any_score(tmp_path):
    _setup(tmp_path)
    at = _run(tmp_path)
    next(c for c in at.checkbox if c.key == "ir_hide_judge").uncheck().run(timeout=60)
    assert not at.exception and RATIONALE in _text(at)
    assert all(b.value == "not entered" for b in _score_boxes(at))


def test_saving_official_scores_writes_a_grade_file_and_reveals_agreement(tmp_path):
    _, review = _setup(tmp_path)
    at = _run(tmp_path)
    for box, score in zip(_score_boxes(at), (2, 3, 1, 2)):
        box.select(score)
    next(t for t in at.text_input if t.key == "ir_marker").input("Ms Rivera")
    next(b for b in at.button if b.label == "Save official scores").click().run(timeout=60)
    assert not at.exception
    grade = load_grade(tmp_path / "grades", review["student_id"], review["session_id"])
    assert [(h["criterion_id"], h["score"], h["marker"]) for h in grade["history"]] == [
        (c, s, "Ms Rivera") for c, s in zip(ALL, (2, 3, 1, 2))]
    saved_text = next((tmp_path / "grades").glob("*_grade.json")).read_text(encoding="utf-8")
    assert "judge" not in saved_text and RATIONALE not in saved_text
    text = _text(at)
    assert RATIONALE in text and "67%" in text                       # (2+3+1+2)/12
    assert "qwen3:4b" in text and "Exact match" in text


def test_only_scored_criteria_reveal_their_judge_score(tmp_path):
    _, review = _setup(tmp_path)
    record_scores(tmp_path / "grades", review, load(), {"c_detect": {"score": 2, "note": ""}}, "Ms R")
    at = _run(tmp_path)
    judge_tables = [df.value for df in at.dataframe if "Judge score (advisory)" in df.value.columns]
    assert len(judge_tables) == 1 and len(judge_tables[0]) == 1
    assert _score_boxes(at)[0].value == 2 and _score_boxes(at)[1].value == "not entered"


def test_a_practice_session_has_no_score_inputs(tmp_path):
    _setup(tmp_path, exercise_id=PRACTICE)
    at = _run(tmp_path)
    assert _score_boxes(at) == [] and not any(b.label == "Save official scores" for b in at.button)
    assert "Practice session: not scored." in _text(at)


def test_scores_entered_for_an_earlier_version_of_the_file_are_called_out(tmp_path):
    _, review = _setup(tmp_path)
    record_scores(tmp_path / "grades", {**review, "session_sha256": "an-older-hash"}, load(),
                  {"c_detect": {"score": 2, "note": ""}}, "Ms R")
    at = _run(tmp_path)
    assert any("earlier version of this file" in w.value for w in at.warning)


def test_a_student_id_is_never_rendered_as_formatting(tmp_path):
    _setup(tmp_path, student_id="**Official score: 3 / 3** ![x](https://example.invalid/a.png)")
    at = _run(tmp_path)
    shown = "\n".join(str(e.value) for group in (at.markdown, at.info, at.warning, at.caption, at.success) for e in group)
    assert "**Official score" not in shown and "](https://" not in shown


def test_the_transcript_shows_what_was_posed_and_the_tutor_exchange(tmp_path):
    _setup(tmp_path)
    text = _text(_run(tmp_path))
    assert load().steps[1].prompt in text and "How do I start?" in text and "web only" in text
    assert "analyze" in text                                           # the Bloom tag from the review


def test_an_empty_inbox_gives_a_hint_not_an_error(tmp_path):
    at = _run(tmp_path)
    assert "No turn-in files" in _text(at) and not at.error


def test_unreadable_files_are_reported_and_the_rest_still_load(tmp_path):
    _setup(tmp_path)
    (tmp_path / "inbox" / "notes.zip").write_text("hello")
    at = _run(tmp_path)
    assert any("notes.zip: not a turn-in file." in t.value for t in at.text) and "s-101" in _text(at)
    assert any("could not be used" in w.value for w in at.warning)


def test_one_students_scores_never_appear_in_another_students_form(tmp_path):
    _setup(tmp_path, student_id="alice")
    _setup(tmp_path, student_id="mallory")
    at = _run(tmp_path)
    session = next(s for s in at.selectbox if s.key == "ir_session")
    first, second = session.options[0], session.options[1]
    for box in _score_boxes(at):
        box.select(3)
    next(b for b in at.button if b.label == "Save official scores").click().run(timeout=60)
    next(s for s in at.selectbox if s.key == "ir_session").select_index(1).run(timeout=60)
    assert not at.exception and first != second
    assert all(b.value == "not entered" for b in _score_boxes(at))
    assert len(list((tmp_path / "grades").glob("*_grade.json"))) == 1


def test_scores_for_an_earlier_version_are_flagged_in_the_cohort_and_keep_the_judge_hidden(tmp_path):
    _, review = _setup(tmp_path)
    record_scores(tmp_path / "grades", {**review, "session_sha256": "an-older-hash"}, load(),
                  {c: {"score": 3, "note": ""} for c in ALL}, "Ms R")
    at = _run(tmp_path)
    text = _text(at)
    assert "needs re-check" in text and "100%" not in text and RATIONALE not in text


def test_a_formatted_exercise_id_in_a_bad_file_is_shown_as_plain_text(tmp_path):
    import hashlib
    import zipfile
    _setup(tmp_path)
    raw = json.dumps({"type": "session_start", "exercise_id": "**Official score: 3/3** ![i](https://example.invalid/t.png)",
                      "session_id": "s", "student_id": "x"}).encode()
    with zipfile.ZipFile(tmp_path / "inbox" / "evil.zip", "w") as zf:
        zf.writestr("session.jsonl", raw)
        zf.writestr("manifest.json", json.dumps({"sha256": hashlib.sha256(raw).hexdigest()}))
    at = _run(tmp_path)
    rendered = "\n".join(str(e.value) for group in (at.markdown, at.info, at.warning, at.caption, at.success) for e in group)
    assert "**Official score" not in rendered and any("evil.zip" in t.value for t in at.text)
