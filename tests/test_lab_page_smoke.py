from pathlib import Path
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


GRADED = "Credential Theft: Hunt and Contain with the SIEM"


def _src(log_dir: Path, root: Path = ROOT) -> str:
    return f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from lab_page import hands_on_lab_page
hands_on_lab_page(Path(r'{root}'), str(Path(r'{log_dir}') / 'chroma'), 'llama3.1:8b', log_dir=Path(r'{log_dir}'), export_dir=Path(r'{log_dir}') / 'turnin')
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
    at.selectbox(key="lab_exercise_title").set_value(GRADED)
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


# ---- practice walk-through ----------------------------------------------------

import json
import shutil


SIEM_PRACTICE = "Practice: SIEM and Response Console Basics"


def _start(at, title=SIEM_PRACTICE, student="test-01"):
    at.text_input(key="lab_student_id").set_value(student)
    if title:
        at.selectbox(key="lab_exercise_title").set_value(title)
    _button(at, "Start session").click().run(timeout=30)
    return at


def test_practice_is_offered_first_and_shows_teaching_text_and_command(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    assert at.selectbox(key="lab_exercise_title").options[0].startswith("Practice: ")
    assert any('Before "Credential Theft' in c.value for c in at.caption)
    _start(at)
    assert not at.exception and at.session_state["lab_session"].is_practice
    assert any("Not graded" in i.value for i in at.info)
    assert any(c.value == "search index=* | head 5" for c in at.code)


def test_run_step_button_refuses_then_advances(tmp_path):
    at = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30))
    _button(at, "I ran it. Next step").click().run(timeout=30)
    assert at.session_state["lab_session"].step.id == "p01_search" and any("Run the command" in w.value for w in at.warning)
    at.text_input(key="lab_siem_query").set_value("search index=* | head 5")
    _button(at, "Run search").click().run(timeout=30)
    _button(at, "I ran it. Next step").click().run(timeout=30)
    assert not at.exception and at.session_state["lab_session"].step.id == "p02_stats"


def test_model_answer_is_shown_after_a_practice_answer_and_never_in_a_graded_lab(tmp_path):
    at = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30))
    s = at.session_state["lab_session"]
    for cmd in ("search index=* | head 5", "search index=* | stats count by index"):
        s.run_query(cmd)
        s.submit("")
    at.run(timeout=30)
    at.text_area(key="lab_answer").set_value("web, auth and fileshare")
    _button(at, "Submit answer").click().run(timeout=30)
    assert any("Model answer" in x.value and "fileshare" in x.value for x in at.success)

    graded = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30), GRADED)
    graded.text_area(key="lab_answer").set_value("web vpn auth fileshare")
    _button(graded, "Submit answer").click().run(timeout=30)
    assert graded.session_state["lab_session"].step.id == "s2_detect"
    assert not any("Model answer" in x.value for x in graded.success)


def _root_with_required_practice(tmp_path):
    root = tmp_path / "root"
    shutil.copytree(ROOT / "data/exercises", root / "data/exercises")
    shutil.copytree(ROOT / "data/worlds", root / "data/worlds")
    path = root / "data/exercises/credential_theft_vpn_siem.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["prerequisite_required"] = True
    path.write_text(json.dumps(data), encoding="utf-8")
    return root


def test_required_practice_blocks_the_graded_lab_until_it_is_finished(tmp_path):
    root, logs = _root_with_required_practice(tmp_path), tmp_path / "logs"
    at = AppTest.from_string(_src(logs, root)).run(timeout=30)
    assert any("Required." in c.value for c in at.caption)
    _start(at, GRADED)
    assert "lab_session" not in at.session_state and any("first" in e.value and "Practice: " in e.value for e in at.error)

    import sys
    sys.path.insert(0, str(ROOT / "app"))
    from core.lab.session_log import SessionLog
    done = SessionLog.create(logs, "test-01")
    done.append("session_start", student_id="test-01", exercise_id="siem_basics_practice")
    done.append("session_end", steps_completed=13)
    at = _start(AppTest.from_string(_src(logs, root)).run(timeout=30), GRADED)
    assert not at.exception and at.session_state["lab_session"].step.id == "s1_orient"


def test_prerequisite_that_is_not_installed_is_ignored(tmp_path):
    root = _root_with_required_practice(tmp_path)
    (root / "data/exercises/siem_basics_practice.json").unlink()
    at = _start(AppTest.from_string(_src(tmp_path / "logs", root)).run(timeout=30), GRADED)
    assert not at.exception and "lab_session" in at.session_state


def test_revealed_practice_answer_stays_on_screen_while_the_student_checks_it(tmp_path):
    at = _start(AppTest.from_string(_src(tmp_path)).run(timeout=30))
    s = at.session_state["lab_session"]
    for cmd in ("search index=* | head 5", "search index=* | stats count by index"):
        s.run_query(cmd)
        s.submit("")
    at.run(timeout=30)
    for wrong in ("five", "seven"):
        at.text_area(key="lab_answer").set_value(wrong)
        _button(at, "Submit answer").click().run(timeout=30)
    assert any("Answer:" in w.value for w in at.warning)
    at.text_input(key="lab_siem_query").set_value("search index=* | stats count by index")
    _button(at, "Run search").click().run(timeout=30)
    assert not at.exception and any("Answer:" in w.value for w in at.warning)


def _graded_session(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("test-02")
    at.selectbox(key="lab_exercise_title").set_value(GRADED)
    _button(at, "Start session").click().run(timeout=30)
    return at


def test_a_wide_siem_result_says_how_to_see_all_its_columns(tmp_path):
    at = _graded_session(tmp_path)
    at.text_input(key="lab_siem_query").set_value("search index=vpn")
    _button(at, "Run search").click().run(timeout=30)
    assert not at.exception
    assert any("Wide view" in c.value and "| table" in c.value for c in at.caption)

    at.text_input(key="lab_siem_query").set_value("search index=vpn | stats count by index")
    _button(at, "Run search").click().run(timeout=30)
    assert not any("Wide view" in c.value for c in at.caption)


def test_wide_view_puts_the_tutor_below_the_work_area(tmp_path):
    at = _graded_session(tmp_path)
    assert len(at.columns) >= 2 and not at.toggle(key="lab_wide_view").value
    columns_before = len(at.columns)
    at.toggle(key="lab_wide_view").set_value(True).run(timeout=30)
    assert not at.exception
    assert len(at.columns) == columns_before - 2
    assert at.chat_input(key="lab_tutor_input") is not None
    assert at.text_input(key="lab_siem_query") is not None
