"""The start of a session on a student copy: the privacy notice, the ID check and the ticks."""
import shutil
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core.package.settings import LabSettings, save_settings
from core.textsafe import plain

ROOT = Path(__file__).resolve().parents[1]
NOT_MY_NAME = "This is the ID my instructor gave me. It is not my name."
READ_IT = "I have read what is saved and who reads it."


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    for name in ("siem_basics_practice.json", "credential_theft_vpn_siem.json"):
        shutil.copy(ROOT / "data" / "exercises" / name, root / "data" / "exercises" / name)
    for world in ("siem_practice_portal", "credential_theft_vpn"):
        shutil.copytree(ROOT / "data" / "worlds" / world, root / "data" / "worlds" / world)
    return root


def _page(project):
    src = f"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(r'{ROOT}') / 'app'))
from lab_page import hands_on_lab_page
hands_on_lab_page(Path(r'{project}'), str(Path(r'{project}') / 'chroma'), 'llama3.1:8b')
"""
    at = AppTest.from_string(src).run(timeout=30)
    assert not at.exception
    return at


def _start(at, student_id, ticks=()):
    at.text_input(key="lab_student_id").set_value(student_id)
    for label in ticks:
        next(c for c in at.checkbox if c.label == label).check()
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception
    return at


def _said(at):
    return " ".join(str(e.value) for group in (at.info, at.error, at.warning, at.caption, at.markdown) for e in group)


def test_the_notice_says_what_is_saved_and_in_which_folder(project):
    at = _page(project)
    said = _said(at)
    for words in ("This session is saved to files on this computer.", "every command you run", str(project / "logs" / "sessions"),
                  str(project / "exports" / "turnin"), "types your ID",
                  "Who reads it: your instructor", "does not ask for your name"):
        assert plain(words) in said, words
    assert not any(c.label == READ_IT for c in at.checkbox)  # only when the class settings ask for it


@pytest.mark.parametrize("student_id, words", [("maria.lopez@school.example", "email address"), ("Maria Lopez", "no space"),
                                               ("", "Enter your student ID"), ("x" * 300, "at most 40")])
def test_an_id_that_is_an_address_or_a_name_does_not_start_a_session(project, student_id, words):
    at = _start(_page(project), student_id)
    assert "lab_session" not in at.session_state and words in _said(at)
    assert not list((project / "logs").rglob("*.jsonl"))


def test_an_id_with_no_digit_needs_the_student_to_say_it_is_not_their_name(project):
    at = _start(_page(project), "maria")
    assert "lab_session" not in at.session_state and "tick the box" in _said(at)
    at = _start(at, "maria", ticks=(NOT_MY_NAME,))
    assert "lab_session" in at.session_state


def test_an_ordinary_id_starts_without_any_tick(project):
    assert "lab_session" in _start(_page(project), "p3-014").session_state


def test_when_the_class_asks_for_it_a_session_does_not_start_until_the_notice_is_ticked(project):
    save_settings(project / "data", LabSettings(require_privacy_ack=True))
    at = _start(_page(project), "p3-014")
    assert "lab_session" not in at.session_state and "tick the box to say you have" in _said(at)
    at = _start(at, "p3-014", ticks=(READ_IT,))
    assert "lab_session" in at.session_state
