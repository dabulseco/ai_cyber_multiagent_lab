from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
PATCH_PRACTICE, PATCH_LAB = "Practice: Patch Manager Basics", "Patch Rollout: Work Three Patch Tickets"
MDM_PRACTICE, MDM_LAB = "Practice: Device Management Basics", "Managed Devices: Work Three Device Tickets"
CHANGE_LAB = "Change Request: Plan an Emergency Patch"
PHASE_WORDS = ("Set up", "Diagnose", "Fix", "Verify", "Document", "Detect", "Defend")
NO_FIX_NOTE = "This exercise has no Fix phase: the console is read-only."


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
    at.text_input(key="lab_student_id").set_value("tool-5c")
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


def _answer(at, steps):
    session = at.session_state["lab_session"]
    for step in steps:
        assert session.submit(session.exercise.answer_key[step].expected_answer).accepted
    at.run(timeout=30)
    return session


def test_the_patch_practice_shows_the_it_phases_and_only_the_patch_manager(tmp_path):
    at = _start(tmp_path, PATCH_PRACTICE)
    assert "lab_patch_command" in _keys(at) and not {"lab_tickets_command", "lab_mdm_command", "lab_backup_command"} & _keys(at)
    strip = _strip(at)
    assert all(word in strip for word in ("Set up", "Diagnose", "Fix", "Verify", "Document")) and "Detect" not in strip
    assert any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "patch", "Run patch command", "show rings")
    assert any("thu 22:00 to 23:30" in c.value for c in at.code)
    _run(at, "patch", "Run patch command", "approve KB5044010 Office")
    assert any("locked until the Fix phase" in c.value for c in at.code)


def test_the_device_practice_shows_only_the_device_console_and_keeps_actions_for_fix(tmp_path):
    at = _start(tmp_path, MDM_PRACTICE)
    assert "lab_mdm_command" in _keys(at) and not {"lab_tickets_command", "lab_patch_command"} & _keys(at)
    assert any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "mdm", "Run device command", "show devices")
    assert any("SHOP-TAB" in c.value and "not compliant" in c.value for c in at.code)
    _run(at, "mdm", "Run device command", "sync Y-03")
    assert any("No answer from Y-03" in c.value for c in at.code)  # asking a device to check in is not a change
    _run(at, "mdm", "Run device command", "wipe Y-03")
    assert any("locked until the Fix phase" in c.value for c in at.code)


def test_the_patch_lab_shows_both_consoles_and_the_night_passes_at_verify(tmp_path):
    at = _start(tmp_path, PATCH_LAB)
    assert {"lab_tickets_command", "lab_patch_command"} <= _keys(at)
    _answer(at, ("s1_queue", "s2_failed", "s3_ledger", "s4_server"))
    assert any(b.label == "I'm done fixing" for b in at.button) and not any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "patch", "Run patch command", "move FS-01 Servers")
    assert any("FS-01 moved from Workstations to Servers" in c.value for c in at.code)
    _click(at, "I'm done fixing")
    session = at.session_state["lab_session"]
    assert session.step.phase == "verify" and not any("moved from Workstations" in c.value for c in at.code)
    _run(at, "patch", "Run patch command", "restart FS-01")
    assert any("Nothing can be changed any more" in c.value or "nothing can be changed any more" in c.value for c in at.code)
    _run(at, "patch", "Run patch command", "show history FS-01")
    assert any("2026-11-12 22:00:00  FS-01    KB5046120  installed" in c.value for c in at.code)
    session.submit("The file server restarted in its window and took the update; the other two tickets did not hold, as their replies say.")
    at.run(timeout=30)
    assert any(b.label == "I'm done documenting" for b in at.button)


def test_the_device_lab_shows_both_consoles_and_what_was_sent(tmp_path):
    at = _start(tmp_path, MDM_LAB)
    assert {"lab_tickets_command", "lab_mdm_command"} <= _keys(at)
    _answer(at, ("s1_queue", "s2_lost", "s3_tablet", "s4_leaver"))
    _run(at, "mdm", "Run device command", "retire Nia-Phone")
    assert any("2 devices are named Nia-Phone" in c.value for c in at.code)
    _run(at, "mdm", "Run device command", "retire H-0131")
    assert any("'retire' queued" in c.value for c in at.code)
    _click(at, "I'm done fixing")
    assert at.session_state["lab_session"].step.phase == "verify"
    _run(at, "tickets", "Run ticket command", "show ticket D-9301")
    assert any("everything of mine is still there" in c.value for c in at.code)
    _run(at, "mdm", "Run device command", "show device H-0131")
    assert any("[retired]" in c.value for c in at.code)


def test_the_change_request_has_no_fix_phase_and_says_the_patch_manager_is_read_only(tmp_path):
    at = _start(tmp_path, CHANGE_LAB)
    assert {"lab_tickets_command", "lab_patch_command"} <= _keys(at)
    strip = _strip(at)
    assert all(word in strip for word in ("Set up", "Diagnose", "Verify", "Document")) and "Fix" not in strip
    assert any(c.value == NO_FIX_NOTE for c in at.caption) and not any("locked until the Fix phase" in c.value for c in at.caption)
    _run(at, "patch", "Run patch command", "approve KB5048210 Servers")
    assert any("this exercise has no Fix phase" in c.value for c in at.code)
    _run(at, "patch", "Run patch command", "show compliance KB5048210")
    assert any("not applicable" in c.value for c in at.code)
    session = _answer(at, ("s1_queue", "s2_scope", "s3_fail", "s4_risk"))
    assert not any(b.label == "I'm done fixing" for b in at.button)
    _run(at, "tickets", "Run ticket command", "assign C-8201 Infrastructure")
    assert any("assigned to Infrastructure" in c.value for c in at.code)
    session.submit("done")
    at.run(timeout=30)
    assert at.session_state["lab_session"].step.phase == "verify"
    assert any(c.value == NO_FIX_NOTE for c in at.caption)  # still read-only, and it still says why
    _run(at, "patch", "Run patch command", "install KB5048210 WEB-PRINT")
    assert any("this exercise has no Fix phase" in c.value for c in at.code)
