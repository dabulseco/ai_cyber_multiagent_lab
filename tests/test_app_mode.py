"""Which pages a copy of the app shows, and which model a student copy uses."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core.app_mode import EXPERT_PAGES, INSTRUCTOR_PAGES, page_names, student_model_choice
from core.package.settings import LabSettings

ROOT = Path(__file__).resolve().parents[1]
MODELS = ["llama3.1:8b", "qwen2.5:7b", "gpt-oss:120b-cloud"]


def test_a_student_copy_shows_home_and_the_lab_and_nothing_else():
    assert page_names(False, LabSettings()) == ["Home", "Hands-On Lab"]


def test_the_older_pages_show_on_a_student_copy_only_when_the_class_turns_them_on():
    shown = page_names(False, LabSettings(show_expert_pages=True))
    assert shown == ["Home", "Hands-On Lab"] + list(EXPERT_PAGES)
    assert EXPERT_PAGES == ("Scenario Lab", "Crew Run", "Guided Walkthrough", "RAG Control")


@pytest.mark.parametrize("settings", [LabSettings(), LabSettings(show_expert_pages=True)])
def test_no_class_setting_puts_an_instructor_page_on_a_student_copy(settings):
    assert not set(INSTRUCTOR_PAGES) & set(page_names(False, settings))
    assert INSTRUCTOR_PAGES == ("Judge Review", "Instructor Review", "Authoring", "Instructor Dashboard")


@pytest.mark.parametrize("settings", [LabSettings(), LabSettings(show_expert_pages=True)])
def test_an_instructor_copy_shows_every_page_whatever_the_class_settings_say(settings):
    shown = page_names(True, settings)
    assert set(shown) == {"Home", "Hands-On Lab"} | set(EXPERT_PAGES) | set(INSTRUCTOR_PAGES) and len(shown) == 10


def test_the_instructors_model_is_used_when_it_is_installed():
    assert student_model_choice(MODELS, LabSettings(student_model="qwen2.5:7b")) == ("qwen2.5:7b", None)
    assert student_model_choice(MODELS, LabSettings(student_model="QWEN2.5:7B")) == ("qwen2.5:7b", None)
    assert student_model_choice(["llama3.1:latest"], LabSettings(student_model="llama3.1")) == ("llama3.1:latest", None)


def test_with_no_model_named_the_student_chooses_and_is_told_nothing():
    assert student_model_choice(MODELS, LabSettings()) == (None, None)


@pytest.mark.parametrize("models", [MODELS, [], ["No model found"]])
def test_a_named_model_that_is_not_installed_leaves_the_choice_open_and_says_so(models):
    fixed, notice = student_model_choice(models, LabSettings(student_model="mistral:7b"))
    assert fixed is None and "mistral:7b" in notice and "not installed" in notice


def test_a_named_cloud_model_is_not_used_when_the_class_forbids_cloud_models():
    settings = LabSettings(student_model="gpt-oss:120b-cloud", allow_cloud_models=False)
    fixed, notice = student_model_choice(MODELS, settings)
    assert fixed is None and "off this device" in notice


# ---- the app itself ---------------------------------------------------------------------------------

def _app(monkeypatch, instructor):
    # Set either way: a .env file on this computer may switch instructor mode on when the variable is absent.
    monkeypatch.setenv("LAB_INSTRUCTOR_MODE", "1" if instructor else "0")
    at = AppTest.from_file(str(ROOT / "app" / "main.py")).run(timeout=120)
    assert not at.exception
    return at


def test_a_student_copy_of_the_app_has_no_rag_or_run_mode_controls_in_its_sidebar(monkeypatch):
    at = _app(monkeypatch, instructor=False)
    labels = [w.label for group in (at.sidebar.selectbox, at.sidebar.checkbox, at.sidebar.slider) for w in group]
    assert "Run mode" not in labels and "Use RAG grounding" not in labels and "Top-k retrieved chunks" not in labels
    assert at.session_state["use_rag"] is True and at.session_state["top_k"] == 4  # the pages that read them still can


def test_an_instructor_copy_of_the_app_keeps_every_sidebar_control(monkeypatch):
    at = _app(monkeypatch, instructor=True)
    labels = [w.label for group in (at.sidebar.selectbox, at.sidebar.checkbox, at.sidebar.slider) for w in group]
    assert {"Run mode", "Use RAG grounding", "Top-k retrieved chunks", "Main model (tutor)"} <= set(labels)


def test_a_student_copy_writes_nothing_to_the_older_pages_log_and_an_instructor_copy_does(tmp_path):
    from core.app_mode import event_logger

    event_logger(False)(tmp_path, {"event_type": "question_asked", "question": "why?"})
    assert not list(tmp_path.rglob("*"))
    event_logger(True)(tmp_path, {"event_type": "question_asked", "question": "why?"})
    assert (tmp_path / "logs" / "interactions.jsonl").exists()


# ---- found in the final review ---------------------------------------------------------------------

def _home_text(at):
    return " ".join(str(e.value) for group in (at.markdown, at.caption, at.info, at.expander) for e in group
                    if hasattr(e, "value")) + " ".join(str(e.label) for e in at.expander)


def test_home_on_a_student_copy_points_at_the_lab_and_shows_none_of_the_older_pages_scenarios(monkeypatch):
    text = _home_text(_app(monkeypatch, instructor=False))
    assert "Hands-On Lab" in text
    assert "multi-agent crew" not in text and "Available scenarios" not in text and "campus.edu" not in text


def test_home_on_an_instructor_copy_still_lists_the_scenarios(monkeypatch):
    text = _home_text(_app(monkeypatch, instructor=True))
    assert "Available scenarios" in text and "multi-agent crew" in text


def test_the_app_does_not_send_usage_statistics_to_streamlit():
    config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert "gatherUsageStats = false" in config and "[browser]" in config
