"""The content review run over every exercise that ships with the lab.

This does not sign anything off: that is the instructor's. It pins the faults a
review of the shipped content found and fixed, so they do not come back.
"""
from pathlib import Path

import pytest

from core.lab.exercise import list_exercises
from core.package.content_review import content_hash, load_terms, review, texts_of

ROOT = Path(__file__).resolve().parents[2]
EXERCISES = list_exercises(ROOT / "data" / "exercises")
TERMS = load_terms(ROOT / "data")
# Flags that were read and left as they are, with the reason.
ACCEPTED = {("violence", "Abuse"): "the name of a MITRE ATT&CK technique, 'Abuse Elevation Control Mechanism'"}


def test_there_are_exercises_to_review():
    assert len(EXERCISES) >= 29


@pytest.mark.parametrize("exercise", EXERCISES, ids=lambda ex: ex.id)
def test_a_shipped_exercise_has_no_address_or_number_that_looks_real_and_no_unread_flag(exercise):
    texts = texts_of(ROOT, exercise)
    assert len(texts) > 5 and not {"exercise file", "world file"} & {where for where, _ in texts}  # both files were read
    report = review(texts, TERMS)
    assert not report.truncated and len(content_hash(texts)) == 64
    real_looking = [f for f in report.flags if f["category"] in ("email address", "web address", "phone number")]
    assert real_looking == [], real_looking[:3]
    unread = [f for f in report.flags if (f["category"], f["found"]) not in ACCEPTED]
    assert unread == [], unread[:3]


@pytest.mark.parametrize("exercise", EXERCISES, ids=lambda ex: ex.id)
def test_the_instructions_of_a_shipped_exercise_read_at_or_below_the_ninth_grade(exercise):
    report = review(texts_of(ROOT, exercise), TERMS)
    assert report.reading_grade is not None and report.reading_grade <= 9.0 and report.word_count > 100
