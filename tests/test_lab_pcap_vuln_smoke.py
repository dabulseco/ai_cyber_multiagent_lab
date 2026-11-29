from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
PCAP_PRACTICE, PCAP_GRADED = "Practice: Packet Viewer Basics", "Data Exfiltration: Read the Packets, Then Close the Path"
VULN_PRACTICE, VULN_GRADED = "Practice: Vulnerability Report Basics", "Supply Chain: Triage a Compromised Dependency"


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
    at.text_input(key="lab_student_id").set_value("tool-02")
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


def test_a_packet_exercise_shows_the_viewer_and_the_firewall(tmp_path):
    at = _start(tmp_path, PCAP_PRACTICE)
    assert {"lab_pcap_command", "lab_firewall_command"} <= _keys(at) and "lab_siem_query" not in _keys(at)
    at.text_input(key="lab_pcap_command").set_value("summary")
    _click(at, "Run packet command")
    assert any("555 packets" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "c02_proto"
    at.text_input(key="lab_pcap_command").set_value("packets ip.adr == 1.2.3.4")
    _click(at, "Run packet command")
    assert any("is not a valid field" in c.value for c in at.code)


def test_a_report_exercise_shows_only_the_report_and_locks_triage(tmp_path):
    at = _start(tmp_path, VULN_PRACTICE)
    assert "lab_vuln_command" in _keys(at) and not {"lab_pcap_command", "lab_firewall_command", "lab_edr_command"} & _keys(at)
    assert any("Triage is locked until the Defend phase" in c.value for c in at.caption)
    at.text_input(key="lab_vuln_command").set_value("triage VS-502 p1")
    _click(at, "Run report command")
    assert any("locked until the Defend phase" in c.value for c in at.code)
    at.text_input(key="lab_vuln_command").set_value("show findings")
    _click(at, "Run report command")
    assert any("VS-501" in c.value and "9.8" in c.value for c in at.code)


def test_both_graded_labs_start(tmp_path):
    assert _start(tmp_path / "a", PCAP_GRADED).session_state["lab_session"].step.id == "s1_orient"
    assert _start(tmp_path / "b", VULN_GRADED).session_state["lab_session"].step.id == "s1_orient"
