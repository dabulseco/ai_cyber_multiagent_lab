from pathlib import Path
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


def _src(log_dir: Path) -> str:
    return f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from lab_page import hands_on_lab_page
hands_on_lab_page(ROOT, str(Path(r'{log_dir}') / 'chroma'), 'llama3.1:8b', log_dir=Path(r'{log_dir}'), export_dir=Path(r'{log_dir}') / 'turnin')
"""


def _button(at, label):
    return next(b for b in at.button if b.label == label)


def test_start_form_renders_and_no_session_exists_until_started(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    assert not at.exception
    assert any("Student ID" in t.label for t in at.text_input)
    assert "lab_session" not in at.session_state


def test_starting_without_a_student_id_is_refused(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    _button(at, "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" not in at.session_state
    assert any("student ID" in e.value for e in at.error)


def test_student_can_start_run_a_query_and_see_a_wrong_answer_rejected(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("test-01")
    _button(at, "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    session = at.session_state["lab_session"]
    assert session.step.id == "s1_orient" and session.log.path.parent == tmp_path

    at.text_input(key="lab_siem_query").set_value("search index=vpn |")
    _button(at, "Run search").click().run(timeout=30)
    assert not at.exception and any("empty command after" in c.value for c in at.code)

    at.text_area(key="lab_answer").set_value("web only")
    _button(at, "Submit answer").click().run(timeout=30)
    assert not at.exception and at.session_state["lab_session"].step.id == "s1_orient"
    assert any("Not yet." in w.value for w in at.warning)

    # The answer key must never be rendered on the page.
    page_text = " ".join(str(getattr(el, "value", "")) for el in at.main)
    assert "stats count by index" not in page_text


def test_start_page_offers_earlier_session_files_for_a_student_id(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("test-01")
    _button(at, "Start session").click().run(timeout=30)
    fresh = AppTest.from_string(_src(tmp_path)).run(timeout=30)      # like a browser refresh: state is gone
    fresh.text_input(key="lab_recover_id").set_value("test-01").run(timeout=30)
    assert not fresh.exception and "lab_session" not in fresh.session_state
    assert any("1 earlier session file" in c.value for c in fresh.caption)


def test_cloud_warning_follows_the_model_the_session_was_started_with(tmp_path):
    src = _src(tmp_path).replace("'llama3.1:8b'", "st.session_state.get('m', 'big-model:cloud')").replace(
        "import sys", "import sys, streamlit as st")
    at = AppTest.from_string(src).run(timeout=30)
    assert any("leave this computer" in w.value for w in at.warning)          # warned before starting
    at.text_input(key="lab_student_id").set_value("test-01")
    _button(at, "Start session").click().run(timeout=30)
    at.session_state["m"] = "llama3.1:8b"                                      # sidebar switched afterwards
    at.run(timeout=30)
    assert not at.exception and any("leave this computer" in w.value for w in at.warning)
