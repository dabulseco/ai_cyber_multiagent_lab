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
    at.text_input(key="lab_student_id").set_value("tool-7a")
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


# ---- rule tuning: the hint, and the phase rule for 'set rule', on a small made-up world ----------------

TUNING_HINT_WORDS = ("`show history <rule>`", "`try rule`")


def _captions(at):
    return " ".join(c.value for c in at.caption)


def _tuning_project(tmp_path, tuned):
    import copy
    import json
    import sys
    sys.path.insert(0, str(ROOT / "tests" / "lab"))
    from test_alerts import SPEC as plain_alerts
    from test_alerts_tuning import SPEC as tuned_alerts
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    alerts = copy.deepcopy(tuned_alerts if tuned else plain_alerts)
    alerts["followups"] = []
    (root / "data" / "worlds" / "w" / "world.json").write_text(
        json.dumps({"id": "w", "events_file": "events.csv", "alerts": alerts}), encoding="utf-8")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    steps = [("s1", "detect", "fact"), ("s2", "defend", "action"), ("s3", "verify", "fact")]
    exercise = {
        "id": "ex", "title": "Tuning On A Small World", "track": "cyber", "tool": "alerts", "scenario_id": "x", "world": "w",
        "mode": "graded", "tools": ["alerts"],
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []}, "answer_key": {sid: dict(key) for sid, _, _ in steps},
    }
    (root / "data" / "exercises" / "ex.json").write_text(json.dumps(exercise), encoding="utf-8")
    return root


def _start_in(tmp_path, root):
    src = _src(tmp_path).replace(f"ROOT = Path(r'{ROOT}')", f"ROOT = Path(r'{ROOT}')\nDATA = Path(r'{root}')").replace(
        "hands_on_lab_page(ROOT,", "hands_on_lab_page(DATA,")
    at = AppTest.from_string(src).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("tool-7b")
    at.selectbox(key="lab_exercise_title").set_value("Tuning On A Small World")
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    return at


def test_the_alert_queue_hint_names_the_tuning_commands_only_on_a_world_that_can_be_tuned(tmp_path):
    for title in (ALERTS_PRACTICE, ALERTS_LAB):
        at = _start(tmp_path / title[:8].strip(), title)
        assert "Start with `show queue` and `show rules`." in _captions(at)
        assert not [word for word in TUNING_HINT_WORDS if word in _captions(at)]
    plain = _start_in(tmp_path / "plain", _tuning_project(tmp_path / "plain", tuned=False))
    assert not [word for word in TUNING_HINT_WORDS if word in _captions(plain)]
    tuned = _start_in(tmp_path / "tuned", _tuning_project(tmp_path / "tuned", tuned=True))
    assert all(word in _captions(tuned) for word in TUNING_HINT_WORDS) and "Start with `show queue`" in _captions(tuned)


def test_on_the_page_a_setting_can_be_tried_at_once_and_set_only_in_defend(tmp_path):
    at = _start_in(tmp_path, _tuning_project(tmp_path, tuned=True))
    _run(at, "alerts", "Run alert command", "try rule Many failed sign-ins counting different accounts tried at 5")
    assert _printed(at, "Alerts it would have raised: 3") and _printed(at, "Incidents it would not have alerted on: 0")
    _run(at, "alerts", "Run alert command", "set rule Many failed sign-ins counting different accounts tried at 5")
    assert _printed(at, "rule settings are read-only until the Defend phase")
    assert not at.exception and at.session_state["lab_session"].step.phase == "detect"
