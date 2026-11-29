from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
EDR_PRACTICE, EDR_GRADED = "Practice: EDR Console Basics", "Ransomware: Contain a Spreading Infection with the EDR Console"
MAIL_PRACTICE, MAIL_GRADED = "Practice: Mail Console and Email Header Basics", "Invoice Fraud: Trace a Spoofed Vendor Email"


def _src(log_dir: Path) -> str:
    return f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from lab_page import hands_on_lab_page
hands_on_lab_page(ROOT, str(Path(r'{log_dir}') / 'chroma'), 'llama3.1:8b', log_dir=Path(r'{log_dir}'), export_dir=Path(r'{log_dir}') / 'turnin')
"""


def _start(tmp_path, title):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("tool-01")
    at.selectbox(key="lab_exercise_title").set_value(title)
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    return at


def _click(at, label):
    next(b for b in at.button if b.label == label).click().run(timeout=30)
    assert not at.exception
    return at


def _keys(at):
    return {t.key for t in at.text_input}


def test_an_edr_exercise_shows_only_the_edr_console(tmp_path):
    at = _start(tmp_path, EDR_PRACTICE)
    assert "lab_edr_command" in _keys(at)
    assert not {"lab_siem_query", "lab_response_command", "lab_scan_command", "lab_firewall_command", "lab_mail_command"} & _keys(at)
    assert any("locked until the Defend phase" in c.value for c in at.caption)


def test_a_mail_exercise_shows_only_the_mail_console(tmp_path):
    at = _start(tmp_path, MAIL_PRACTICE)
    assert "lab_mail_command" in _keys(at) and "lab_edr_command" not in _keys(at) and "lab_siem_query" not in _keys(at)
    assert any("locked until the Defend phase" in c.value for c in at.caption)


def test_an_edr_command_shows_its_output_and_completes_a_practice_step(tmp_path):
    at = _start(tmp_path, EDR_PRACTICE)
    at.text_input(key="lab_edr_command").set_value("show hosts")
    _click(at, "Run EDR command")
    assert any("staff-pc2" in c.value and "cat-srv1" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "p02_count"

    at.text_input(key="lab_edr_command").set_value("isolate host staff-pc2")
    _click(at, "Run EDR command")
    assert any("locked until the Defend phase" in c.value for c in at.code)
    assert [c["tool"] for c in at.session_state["lab_session"].command_history] == ["edr", "edr"]


def test_a_mail_command_shows_the_message_with_its_line_breaks(tmp_path):
    at = _start(tmp_path, MAIL_PRACTICE)
    at.text_input(key="lab_mail_command").set_value("show P-14")
    _click(at, "Run mail command")
    shown = next(c.value for c in at.code if "Quick favour" in c.value)
    assert "From:    Dana Whitfield" in shown and "\n\nDana" in shown and "quickmail" not in shown


def test_the_graded_labs_start_and_a_mistake_shows_an_error_line(tmp_path):
    at = _start(tmp_path, EDR_GRADED)
    assert at.session_state["lab_session"].step.id == "s1_orient"
    at.text_input(key="lab_edr_command").set_value("show process nosuch 1")
    _click(at, "Run EDR command")
    assert any("no machine named 'nosuch'" in c.value for c in at.code)

    at = _start(tmp_path / "mail", MAIL_GRADED)
    at.text_input(key="lab_mail_command").set_value("headers M-9999")
    _click(at, "Run mail command")
    assert any("no message with id M-9999" in c.value for c in at.code)


def test_each_graded_lab_names_its_practice_on_the_start_page(tmp_path):
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    captions = "\n".join(c.value for c in at.caption)
    assert f'Before "{EDR_GRADED}", do "{EDR_PRACTICE}".' in captions
    assert f'Before "{MAIL_GRADED}", do "{MAIL_PRACTICE}".' in captions
