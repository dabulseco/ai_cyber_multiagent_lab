from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
JUDGE = "Judge model (advisory scoring)"


def _labels(monkeypatch, instructor):
    if instructor:
        monkeypatch.setenv("LAB_INSTRUCTOR_MODE", "1")
    else:
        monkeypatch.delenv("LAB_INSTRUCTOR_MODE", raising=False)
    at = AppTest.from_file(str(ROOT / "app" / "main.py")).run(timeout=120)
    assert not at.exception
    return [s.label for s in at.selectbox]


def test_instructor_copy_has_a_main_and_a_judge_model_selector(monkeypatch):
    labels = _labels(monkeypatch, instructor=True)
    assert "Main model (tutor)" in labels and JUDGE in labels


def test_student_copy_has_no_judge_selector(monkeypatch):
    labels = _labels(monkeypatch, instructor=False)
    assert "Main model (tutor)" in labels and JUDGE not in labels
