"""The payments console on the lab page, on a small made-up world (no exercise ships with it yet)."""
import copy
import json
import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
TITLE = "Payments On A Small World"
CHANGES_CLOSED = "changes are not open yet"


def _project(tmp_path, phases=("detect", "defend", "verify"), tools=("payments",)):
    sys.path.insert(0, str(ROOT / "tests" / "lab"))
    from test_payments_console import BASE
    payments = copy.deepcopy(BASE)
    payments["followups"].pop()  # the last one reads the alert queue, and this world has none
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    (root / "data" / "worlds" / "w" / "world.json").write_text(
        json.dumps({"id": "w", "events_file": "events.csv", "payments": payments}), encoding="utf-8")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    steps = [(f"s{n}", phase, "action" if phase == "defend" else "fact") for n, phase in enumerate(phases, 1)]
    exercise = {
        "id": "ex", "title": TITLE, "track": "cyber", "tool": "payments", "scenario_id": "x", "world": "w",
        "mode": "graded", "tools": list(tools),
        "steps": [{"id": sid, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None} for sid, phase, kind in steps],
        "rubric": {"criteria": []}, "answer_key": {sid: dict(key) for sid, _, _ in steps},
    }
    (root / "data" / "exercises" / "ex.json").write_text(json.dumps(exercise), encoding="utf-8")
    return root


def _start(tmp_path, root):
    src = f"""
from pathlib import Path
import sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from lab_page import hands_on_lab_page
hands_on_lab_page(Path(r'{root}'), str(Path(r'{tmp_path}') / 'chroma'), 'llama3.1:8b', log_dir=Path(r'{tmp_path}'), export_dir=Path(r'{tmp_path}') / 'turnin')
"""
    at = AppTest.from_string(src).run(timeout=30)
    at.text_input(key="lab_student_id").set_value("tool-7d")
    at.selectbox(key="lab_exercise_title").set_value(TITLE)
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    return at


def _click(at, label):
    next(b for b in at.button if b.label == label).click().run(timeout=30)
    assert not at.exception
    return at


def _run(at, command):
    at.text_input(key="lab_payments_command").set_value(command)
    return _click(at, "Run payments command")


def _printed(at, text):
    return any(text in c.value for c in at.code)


def _captions(at):
    return " ".join(c.value for c in at.caption)


def test_the_page_shows_the_console_with_its_hint_and_no_other(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    keys = {t.key for t in at.text_input}
    assert "lab_payments_command" in keys and not {"lab_apps_command", "lab_alerts_command", "lab_response_command"} & keys
    assert any("Payments console" in m.value for m in at.markdown)
    assert "Start with `show payees` and `show changes`." in _captions(at) and "open in the Defend phase" in _captions(at)
    _run(at, "show payees")
    assert _printed(at, "Asha Verma") and _printed(at, "Copperline Bank ending 9034") and _printed(at, "Friday rider payments")
    _run(at, "show change C-3")
    assert _printed(at, "Channel:  email request") and _printed(at, "a mobile ending 77")
    _run(at, "show events")
    assert _printed(at, "Nothing has followed yet.")


def test_on_the_page_changes_can_be_linked_at_once_and_a_change_to_the_system_waits_for_defend(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    _run(at, "link C-1 C-3")
    assert _printed(at, "Group G-1: C-1, C-3.")  # a group is the student's own record and is open from the first step
    _run(at, "show groups")
    assert _printed(at, "G-1: C-1, C-3")
    _run(at, "lock payee R-1")
    assert _printed(at, CHANGES_CLOSED)
    _run(at, "x" * 950)
    assert _printed(at, "Error: unknown command.") and not at.exception
    session = at.session_state["lab_session"]
    assert session.step.phase == "detect" and session.world.snapshot()["payee_changes"] == []
    session.submit("yes")
    at.run(timeout=30)
    assert session.step.phase == "defend"
    _run(at, "lock payee R-1")
    assert _printed(at, "Payee R-1: locked.")
    assert session.world.snapshot()["payee_changes"] == [{"payee": "R-1", "restored": False, "locked": True, "contacted": []}]


def test_on_the_page_verify_shows_what_followed_and_fixes_the_payments(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    session = at.session_state["lab_session"]
    session.submit("yes")
    at.run(timeout=30)
    _run(at, "hold payment P-2")
    assert _printed(at, "Payment P-2: held.")
    _click(at, "I'm done containing")
    assert session.step.phase == "verify"
    _run(at, "show events")
    assert _printed(at, "was held and not sent. R-2 was not paid in this run.") and _printed(at, "her pay has not come")
    assert _printed(at, "was sent to Tidewater Bank ending 5512.")
    _run(at, "release payment P-2")
    assert _printed(at, "Verify has begun, so the groups, the notes, the payments and the payees are fixed.")


def test_with_no_defend_phase_the_page_does_not_promise_one(tmp_path):
    at = _start(tmp_path, _project(tmp_path, phases=("detect", "investigate")))
    _run(at, "contact payee R-1 by phone on file")
    assert _printed(at, "this console is read-only from start to finish") and not _printed(at, CHANGES_CLOSED)
    _run(at, "link C-1 C-3")
    assert _printed(at, "Group G-1: C-1, C-3.")
