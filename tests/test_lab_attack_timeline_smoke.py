from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
ATTACK_PRACTICE, ATTACK_GRADED = "Practice: ATT&CK Mapping Board Basics", "Leaked API Key: Map the Attack to ATT&CK"
TIME_PRACTICE, TIME_GRADED = "Practice: Timeline Builder Basics", "Insider Sabotage: Rebuild the Timeline"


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
    at.text_input(key="lab_student_id").set_value("tool-03")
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


def test_a_board_exercise_shows_only_the_board_and_mapping_is_open_from_the_start(tmp_path):
    at = _start(tmp_path, ATTACK_PRACTICE)
    assert "lab_attack_command" in _keys(at) and not {"lab_timeline_command", "lab_siem_query", "lab_vuln_command"} & _keys(at)
    assert not any("locked until the Defend phase" in c.value for c in at.caption)
    at.text_input(key="lab_attack_command").set_value("show observations")
    _click(at, "Run board command")
    assert any("P-1" in c.value and "mail gateway" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "a02_source"
    at.text_input(key="lab_attack_command").set_value("map P-5 T1053.005")
    _click(at, "Run board command")
    assert any("more than one tactic" in c.value for c in at.code)
    at.text_input(key="lab_attack_command").set_value("map P-6 none")
    _click(at, "Run board command")
    assert any("not attacker behaviour" in c.value for c in at.code)


def test_a_timeline_exercise_shows_only_the_builder(tmp_path):
    at = _start(tmp_path, TIME_PRACTICE)
    assert "lab_timeline_command" in _keys(at) and not {"lab_attack_command", "lab_firewall_command", "lab_edr_command"} & _keys(at)
    at.text_input(key="lab_timeline_command").set_value("show sources")
    _click(at, "Run timeline command")
    assert any("door" in c.value and "not set" in c.value for c in at.code)
    at.text_input(key="lab_timeline_command").set_value("set zone door UTC-99")
    _click(at, "Run timeline command")
    assert any("Usage: set zone" in c.value for c in at.code)
    at.text_input(key="lab_timeline_command").set_value("set zone door UTC-6")
    _click(at, "Run timeline command")
    assert any("UTC-06:00" in c.value for c in at.code)


def test_both_graded_labs_start(tmp_path):
    assert _start(tmp_path / "a", ATTACK_GRADED).session_state["lab_session"].step.id == "s1_orient"
    assert _start(tmp_path / "b", TIME_GRADED).session_state["lab_session"].step.id == "s1_orient"
