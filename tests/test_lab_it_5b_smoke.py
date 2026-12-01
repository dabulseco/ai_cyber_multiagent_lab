from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
NET_PRACTICE, NET_LAB = "Practice: Network Configuration Basics", "Office Network: Work Three Connection Tickets"
BACKUP_PRACTICE, BACKUP_LAB = "Practice: Backup and Restore Basics", "Backup and Restore: Work Three Restore Tickets"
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
    at.text_input(key="lab_student_id").set_value("tool-5b")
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


def test_the_network_practice_shows_the_it_phases_and_only_the_network_console(tmp_path):
    at = _start(tmp_path, NET_PRACTICE)
    assert "lab_netconfig_command" in _keys(at) and not {"lab_tickets_command", "lab_backup_command", "lab_siem_query"} & _keys(at)
    strip = _strip(at)
    assert all(word in strip for word in ("Set up", "Diagnose", "Fix", "Verify", "Document")) and "Detect" not in strip
    assert any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "netconfig", "Run network command", "show hosts")
    assert any("TILL-2" in c.value and "ADDRESSING" in c.value for c in at.code)
    _click(at, "I ran it. Next step")
    assert at.session_state["lab_session"].step.id == "k02_segments"
    _run(at, "netconfig", "Run network command", "on TILL-2 ipconfig")
    assert any("Autoconfiguration IPv4 Address" in c.value and "169.254.18.2" in c.value for c in at.code)
    _run(at, "netconfig", "Run network command", "set host KIOSK gateway 192.168.10.1")
    assert any("locked until the Fix phase" in c.value for c in at.code)


def test_the_backup_practice_shows_only_the_backup_console_and_keeps_restores_for_fix(tmp_path):
    at = _start(tmp_path, BACKUP_PRACTICE)
    assert "lab_backup_command" in _keys(at) and not {"lab_tickets_command", "lab_netconfig_command"} & _keys(at)
    assert any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "backup", "Run backup command", "show jobs")
    assert any("Office-Nightly" in c.value and "14 days" in c.value for c in at.code)
    _run(at, "backup", "Run backup command", "verify N-12")
    assert any("6 of 6 files read back and matched" in c.value for c in at.code)  # reading a restore point back is not a change
    _run(at, "backup", "Run backup command", r"restore N-12 \\NS01\Office\Letters\trip-consent.docx to original")
    assert any("locked until the Fix phase" in c.value for c in at.code)


def test_the_network_lab_shows_both_consoles_and_closes_the_network_at_verify(tmp_path):
    at = _start(tmp_path, NET_LAB)
    assert {"lab_tickets_command", "lab_netconfig_command"} <= _keys(at)
    session = at.session_state["lab_session"]
    for step in ("s1_queue", "s2_address", "s3_name", "s4_station"):
        assert session.submit(session.exercise.answer_key[step].expected_answer).accepted
    at.run(timeout=30)
    assert any(b.label == "I'm done fixing" for b in at.button) and not any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "netconfig", "Run network command", "set host SCAN-PC gateway 10.40.10.1")
    assert any("gateway is now 10.40.10.1" in c.value for c in at.code)
    _click(at, "I'm done fixing")
    session = at.session_state["lab_session"]
    assert session.step.phase == "verify" and not any("gateway is now" in c.value for c in at.code)
    _run(at, "netconfig", "Run network command", "set host SCAN-PC gateway none")
    assert any("can no longer be changed" in c.value for c in at.code)
    _run(at, "netconfig", "Run network command", "on SCAN-PC ping 10.40.20.20")
    assert any("Reply from 10.40.20.20" in c.value for c in at.code)
    session.submit("The scanning station replies from the document server now; the other two tickets did not hold, as their replies say.")
    at.run(timeout=30)
    assert any(b.label == "I'm done documenting" for b in at.button)


def test_the_restore_lab_shows_both_consoles_and_its_restore_result(tmp_path):
    at = _start(tmp_path, BACKUP_LAB)
    assert {"lab_tickets_command", "lab_backup_command"} <= _keys(at)
    session = at.session_state["lab_session"]
    for step in ("s1_queue", "s2_version", "s3_folder", "s4_cover"):
        assert session.submit(session.exercise.answer_key[step].expected_answer).accepted
    at.run(timeout=30)
    _run(at, "backup", "Run backup command", r"restore P-0325 \\QA-FS01\Projects\Harbour-Quarter to original")
    assert any("4 of the replaced files were newer than the copy written over them" in c.value for c in at.code)
    _click(at, "I'm done fixing")
    assert at.session_state["lab_session"].step.phase == "verify"
    _run(at, "tickets", "Run ticket command", "show ticket B-7301")
    assert any("site plan I saved at 08:20" in c.value for c in at.code)
