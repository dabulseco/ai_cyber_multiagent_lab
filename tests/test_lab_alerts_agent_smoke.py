from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
ALERTS_PRACTICE, ALERTS_LAB = "Practice: Alert Queue Basics", "Alert Queue: Find the Intrusion in a Morning's Alerts"
AGENT_PRACTICE, AGENT_LAB = "Practice: AI Agent Activity Basics", "AI Assistant: Trace What a Fooled Agent Did"
CHANGES_CLOSED = "changes are not open yet"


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
    at.text_input(key="lab_student_id").set_value("tool-alerts-agent")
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


def _printed(at, text):
    return any(text in c.value for c in at.code)


def test_the_alert_practice_shows_the_queue_and_the_siem_and_records_a_decision(tmp_path):
    at = _start(tmp_path, ALERTS_PRACTICE)
    assert "lab_alerts_command" in _keys(at) and "lab_agent_command" not in _keys(at)
    _run(at, "alerts", "Run alert command", "show alert MU-05")
    assert _printed(at, "severity medium (set by the rule)") and _printed(at, "Declined card payments from one address")
    _run(at, "alerts", "Run alert command", "close MU-01 Her badge opened the staff door at 06:02, so she came in early.")
    assert _printed(at, "Alert MU-01: closed.")
    _run(at, "alerts", "Run alert command", "show events")
    assert _printed(at, "Nothing has followed from your decisions yet.")


def test_the_alert_lab_shows_the_queue_and_leaves_decisions_open_until_verify(tmp_path):
    at = _start(tmp_path, ALERTS_LAB)
    assert "lab_alerts_command" in _keys(at)
    _run(at, "alerts", "Run alert command", "show rule Bulk record reads")
    assert _printed(at, "Threshold: 100 or more")
    _run(at, "alerts", "Run alert command", "escalate A-106")
    assert _printed(at, "Alert A-106: escalated.")
    _run(at, "alerts", "Run alert command", "reopen A-106")
    assert not _printed(at, "Error")
    assert not at.exception and at.session_state["lab_session"].step.phase == "setup"


def test_the_agent_practice_shows_only_the_agent_console_and_keeps_settings_for_defend(tmp_path):
    at = _start(tmp_path, AGENT_PRACTICE)
    assert "lab_agent_command" in _keys(at) and "lab_alerts_command" not in _keys(at)
    _run(at, "agent", "Run agent command", "show agent boxoffice-helper")
    assert _printed(at, "Acts as:     j.penhallow (person)")
    _run(at, "agent", "Run agent command", "mark b07 outside It opened the notes file, not the rider.")
    assert _printed(at, "Call b07: marked outside.")  # a mark is the student's own note and is open from the first step
    _run(at, "agent", "Run agent command", "revoke tool boxoffice-helper export_patrons")
    assert _printed(at, CHANGES_CLOSED)


def test_the_agent_lab_shows_both_consoles_and_marks_calls_before_defend(tmp_path):
    at = _start(tmp_path, AGENT_LAB)
    assert {"lab_agent_command"} <= _keys(at)
    _run(at, "agent", "Run agent command", "show runs")
    assert _printed(at, "run-0738") and _printed(at, "req-4472")
    _run(at, "agent", "Run agent command", "mark c13 outside It read the whole ledger straight after the request.")
    assert _printed(at, "Call c13: marked outside.")
    _run(at, "agent", "Run agent command", "show marks")
    assert _printed(at, "c13") and _printed(at, "read_ledger")
    _run(at, "agent", "Run agent command", "revoke tool tenant-assist read_ledger")
    assert _printed(at, CHANGES_CLOSED)
