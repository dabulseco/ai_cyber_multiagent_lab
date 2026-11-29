from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
DIR_PRACTICE, ACCESS = "Practice: Directory Console Basics", "Accounts and Access: Work Three Help-Desk Tickets"
TICKET_PRACTICE, TRIAGE = "Practice: Ticket Queue Basics", "Service Desk Triage: Sort the Morning Queue"
PHASE_WORDS = ("Set up", "Diagnose", "Fix", "Verify", "Document", "Detect", "Defend")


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
    at.text_input(key="lab_student_id").set_value("tool-05")
    at.selectbox(key="lab_exercise_title").set_value(title)
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    return at


def _click(at, label):
    next(b for b in at.button if b.label == label).click().run(timeout=30)
    assert not at.exception
    return at


def _run(at, tool, button, command):
    at.text_input(key=f"lab_{tool}_command").set_value(command)
    return _click(at, button)


def _keys(at):
    return {t.key for t in at.text_input}


def _strip(at):
    """The phase strip: the short markdown lines that hold a phase name."""
    return " ".join(m.value for m in at.markdown if len(m.value) < 30 and any(word in m.value for word in PHASE_WORDS))


def test_the_directory_practice_shows_the_it_phases_and_only_the_directory_console(tmp_path):
    at = _start(tmp_path, DIR_PRACTICE)
    assert "lab_directory_command" in _keys(at) and not {"lab_tickets_command", "lab_siem_query", "lab_edr_command"} & _keys(at)
    strip = _strip(at)
    assert all(word in strip for word in ("Set up", "Diagnose", "Fix", "Verify", "Document")) and "Detect" not in strip
    assert any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "directory", "Run directory command", "Get-ADUser m.haddad")
    assert any("SamAccountName" in c.value and "m.haddad" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "d02_ou"
    _run(at, "directory", "Run directory command", "Unlock-ADAccount m.haddad")
    assert any("locked until the Fix phase" in c.value for c in at.code)


def test_the_ticket_practice_has_no_fix_phase_and_its_queue_is_open_from_the_start(tmp_path):
    at = _start(tmp_path, TICKET_PRACTICE)
    assert "lab_tickets_command" in _keys(at) and "lab_directory_command" not in _keys(at)
    strip = _strip(at)
    assert "Diagnose" in strip and "Document" in strip and "Fix" not in strip
    assert not any("locked until" in c.value for c in at.caption)
    _run(at, "tickets", "Run ticket command", "show queue")
    assert any("M-104" in c.value and "Forgot my password" in c.value for c in at.code)
    _run(at, "tickets", "Run ticket command", "note M-104 Sam confirmed sign-in works at 09:05.")
    assert any("work note added" in c.value for c in at.code)


def test_the_access_lab_shows_both_consoles_and_names_its_buttons_by_phase(tmp_path):
    at = _start(tmp_path, ACCESS)
    assert {"lab_tickets_command", "lab_directory_command"} <= _keys(at)
    session = at.session_state["lab_session"]
    assert session.step.id == "s1_queue"
    for step in ("s1_queue", "s2_contract", "s3_lockout", "s4_access"):
        assert session.submit(session.exercise.answer_key[step].expected_answer).accepted
    at.run(timeout=30)
    assert any(b.label == "I'm done fixing" for b in at.button) and not any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "directory", "Run directory command", "Unlock-ADAccount r.alvarez")
    assert any("no output: the command completed" in c.value for c in at.code)
    _click(at, "I'm done fixing")
    session = at.session_state["lab_session"]
    assert session.step.phase == "verify" and not any("the command completed" in c.value for c in at.code)
    session.submit("The lockout came back at 09:02; the old laptop is still enabled, so unlocking alone did not hold.")
    at.run(timeout=30)
    assert any(b.label == "I'm done documenting" for b in at.button)


def test_the_triage_lab_starts_and_its_action_button_is_plain(tmp_path):
    at = _start(tmp_path, TRIAGE)
    session = at.session_state["lab_session"]
    for step in ("s1_queue", "s2_fault", "s3_deadline", "s4_request"):
        assert session.submit(session.exercise.answer_key[step].expected_answer).accepted
    at.run(timeout=30)
    assert any(b.label == "I'm done with this step" for b in at.button)
    assert "Fix" not in _strip(at)
