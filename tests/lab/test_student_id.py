"""What a student may type as an ID, and what the lab tells them about what is saved."""
from pathlib import Path

import pytest

from core.lab.privacy import model_place, privacy_notice
from core.lab.student_id import id_problem, may_be_a_name


@pytest.mark.parametrize("raw", ["s-1", "tool-5b", "P3-014", "  17  ", "a1", "x" * 39 + "1"])
def test_an_id_the_instructor_could_have_given_is_accepted(raw):
    assert id_problem(raw) is None and not may_be_a_name(raw)


@pytest.mark.parametrize("raw, words", [
    ("", "Enter your student ID"), ("   ", "Enter your student ID"), (None, "Enter your student ID"),
    ("maria.lopez@school.example", "email"), ("@maria", "email"), ("Maria Lopez", "space"), ("lopez, maria 7", "space"),
    ("x" * 41, "40"), ("x" * 300, "40"), ("tab\there1", "space"), ("line\nbreak1", "space"),
])
def test_an_id_that_is_plainly_an_address_or_a_name_is_refused_with_a_reason(raw, words):
    problem = id_problem(raw)
    assert problem and words in problem and "instructor" in problem


@pytest.mark.parametrize("raw", ["maria", "MLopez", "Мария", "李雷", "---", "o'brien", "_"])
def test_an_id_with_no_digit_may_be_a_name(raw):
    assert id_problem(raw) is None and may_be_a_name(raw)


@pytest.mark.parametrize("raw", [7, ["a"], {"id": 1}, b"abc", 3.5])
def test_something_that_is_not_text_is_refused_and_never_raises(raw):
    assert id_problem(raw) and may_be_a_name(raw) is False


@pytest.mark.parametrize("url, place", [
    ("http://localhost:11434", "this computer"), ("http://127.0.0.1:11434", "this computer"), ("http://[::1]:11434", "this computer"),
    ("http://LOCALHOST:11434/", "this computer"), ("http://gpu-lab.school.example:11434", "gpu-lab.school.example"),
    ("http://10.20.0.5:11434", "10.20.0.5"), ("", "this computer"), (None, "this computer"), ("not a url", "this computer"),
])
def test_the_notice_says_which_machine_the_model_runs_on(url, place):
    assert place in model_place(url, "llama3.1:8b")


def test_a_model_on_another_machine_is_named_as_such_and_a_cloud_model_says_it_leaves_the_device():
    assert "another computer" in model_place("http://gpu-lab.school.example:11434", "llama3.1:8b")
    assert "another computer" not in model_place("http://localhost:11434", "llama3.1:8b")
    cloud = model_place("http://localhost:11434", "gpt-oss:120b-cloud")
    assert "leave" in cloud and "this computer" not in cloud.split(".")[0]


def test_the_notice_says_what_is_saved_where_and_who_reads_it(tmp_path):
    lines = privacy_notice(tmp_path / "logs" / "sessions", "http://localhost:11434", "llama3.1:8b")
    text = " ".join(lines)
    assert lines[0].startswith("This session is saved to files on this computer.")
    for words in ("student ID", "command", "answer", "question", "tutor", "time", str(Path("logs") / "sessions"), "instructor",
                  "this computer", "no account", "name"):
        assert words in text, words
    assert all(isinstance(line, str) and line and len(line) < 400 for line in lines) and 4 <= len(lines) <= 8


def test_the_notice_never_raises_on_odd_inputs():
    assert privacy_notice(None, None, None) and privacy_notice("", "::::", 7)


# ---- found in the final review ---------------------------------------------------------------------

def test_the_notice_names_the_turn_in_folder_too_and_says_who_else_can_open_a_session(tmp_path):
    lines = privacy_notice(tmp_path / "logs" / "sessions", "http://localhost:11434", "llama3.1:8b", tmp_path / "exports" / "turnin")
    text = " ".join(lines)
    assert str(Path("exports") / "turnin") in text and str(Path("logs") / "sessions") in text
    assert "types your ID" in text and "shared computer" in text
    assert "Nothing is sent anywhere" not in text and "does not send your work anywhere else" in text
    assert 4 <= len(lines) <= 8
