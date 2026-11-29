from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
PRACTICE = "Practice: Port Scanner and Firewall Basics"
GRADED = "OT Exposure: Find and Close a Firewall Gap"
SIEM_LAB = "Credential Theft: Hunt and Contain with the SIEM"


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
    at.text_input(key="lab_student_id").set_value("net-01")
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


def test_a_network_exercise_shows_the_scanner_and_the_firewall_and_not_the_siem(tmp_path):
    at = _start(tmp_path, PRACTICE)
    assert {"lab_scan_command", "lab_firewall_command"} <= _keys(at)
    assert "lab_siem_query" not in _keys(at) and "lab_response_command" not in _keys(at)
    assert any("read-only until the Defend phase" in c.value for c in at.caption)


def test_the_siem_lab_still_shows_only_its_own_consoles(tmp_path):
    at = _start(tmp_path, SIEM_LAB)
    assert "lab_siem_query" in _keys(at) and not {"lab_scan_command", "lab_firewall_command"} & _keys(at)


def test_a_scan_and_a_firewall_command_show_their_output(tmp_path):
    at = _start(tmp_path, PRACTICE)
    at.text_input(key="lab_scan_command").set_value("nmap 10.10.5.30")
    _click(at, "Run scan")
    assert any("443/tcp open  https" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "p02_open"

    at.text_input(key="lab_firewall_command").set_value("show rules")
    _click(at, "Run firewall command")
    assert any("TEMP contractor database migration" in c.value for c in at.code)
    assert any("443/tcp open  https" in c.value for c in at.code)            # the last scan stays on screen

    at.text_input(key="lab_firewall_command").set_value("disable rule 40")
    _click(at, "Run firewall command")
    assert any("read-only until the Defend phase" in c.value for c in at.code)
    history = at.session_state["lab_session"].command_history
    assert [c["tool"] for c in history] == ["scan", "firewall", "firewall"]


def test_a_mistyped_scan_shows_the_error_and_the_graded_lab_starts(tmp_path):
    at = _start(tmp_path, GRADED)
    assert at.session_state["lab_session"].step.id == "s1_orient"
    at.text_input(key="lab_scan_command").set_value("nmap -p http 10.40.2.5")
    _click(at, "Run scan")
    assert any("port specifications are illegal" in c.value for c in at.code)
    assert not any("Defend phase" in e.value for e in at.error)
