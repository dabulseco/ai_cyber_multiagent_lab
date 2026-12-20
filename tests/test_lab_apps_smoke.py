"""The connected apps console on the lab page, on a small made-up world (no exercise ships with it yet)."""
import copy
import json
import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
TITLE = "Apps On A Small World"
CHANGES_CLOSED = "changes are not open yet"


def _project(tmp_path, phases=("detect", "defend", "verify"), tools=("apps",)):
    sys.path.insert(0, str(ROOT / "tests" / "lab"))
    from test_apps_console import spec
    apps = spec()
    apps["followups"].pop()  # the last one reads the firewall, and this world has no network
    root = tmp_path / "project"
    (root / "data" / "exercises").mkdir(parents=True)
    (root / "data" / "worlds" / "w").mkdir(parents=True)
    (root / "data" / "worlds" / "w" / "events.csv").write_text(
        "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n", encoding="utf-8")
    (root / "data" / "worlds" / "w" / "world.json").write_text(
        json.dumps({"id": "w", "events_file": "events.csv", "apps": copy.deepcopy(apps)}), encoding="utf-8")
    key = {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": []}
    steps = [(f"s{n}", phase, "action" if phase == "defend" else "fact") for n, phase in enumerate(phases, 1)]
    exercise = {
        "id": "ex", "title": TITLE, "track": "cyber", "tool": "apps", "scenario_id": "x", "world": "w",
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
    at.text_input(key="lab_student_id").set_value("tool-7c")
    at.selectbox(key="lab_exercise_title").set_value(TITLE)
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception and "lab_session" in at.session_state
    return at


def _click(at, label):
    next(b for b in at.button if b.label == label).click().run(timeout=30)
    assert not at.exception
    return at


def _run(at, command):
    at.text_input(key="lab_apps_command").set_value(command)
    return _click(at, "Run apps command")


def _printed(at, text):
    return any(text in c.value for c in at.code)


def _captions(at):
    return " ".join(c.value for c in at.caption)


def test_the_page_shows_the_console_with_its_hint_and_no_other(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    keys = {t.key for t in at.text_input}
    assert "lab_apps_command" in keys and not {"lab_agent_command", "lab_alerts_command", "lab_response_command"} & keys
    assert any("Connected apps console" in m.value for m in at.markdown)
    assert "Start with `show apps` and `show signins <app>`." in _captions(at) and "open in the Defend phase" in _captions(at)
    _run(at, "show apps")
    assert _printed(at, "LoadPlan") and _printed(at, "Cratewise Ltd") and _printed(at, "kept for 30 days")
    _run(at, "show app LoadPlan")
    assert _printed(at, "read every mailbox   (open and search the mail of every person)")
    _run(at, "show events")
    assert _printed(at, "Nothing has followed yet.")


def test_on_the_page_a_sign_in_can_be_marked_at_once_and_a_change_waits_for_defend(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    _run(at, "mark S-103 outside An address it never used, at lunchtime.")
    assert _printed(at, "Sign-in S-103: marked outside.")  # a mark is the student's own note and is open from the first step
    _run(at, "show marks")
    assert _printed(at, "203.0.113.77") and _printed(at, "An address it never used, at lunchtime.")
    _run(at, "remove key LoadPlan k2")
    assert _printed(at, CHANGES_CLOSED)
    _run(at, "x" * 950)
    assert _printed(at, "Error: unknown command.") and not at.exception
    session = at.session_state["lab_session"]
    assert session.step.phase == "detect" and session.world.snapshot()["app_settings"][0]["keys"] == ["k1", "k2"]
    session.submit("yes")
    at.run(timeout=30)
    assert session.step.phase == "defend"
    _run(at, "remove key LoadPlan k2")
    assert _printed(at, "App LoadPlan: key k2 removed. It no longer works.")
    assert session.world.snapshot()["app_settings"][0]["keys"] == ["k1", "k2 (removed)"]


def test_on_the_page_verify_shows_what_followed_and_fixes_the_settings(tmp_path):
    at = _start(tmp_path, _project(tmp_path))
    session = at.session_state["lab_session"]
    session.submit("yes")
    at.run(timeout=30)
    _run(at, "turn off app LoadPlan")
    assert _printed(at, "App LoadPlan: turned off.")
    _click(at, "I'm done containing")
    assert session.step.phase == "verify"
    _run(at, "show events")
    assert _printed(at, "Result: not run (app is off).") and _printed(at, "The crews had no job list this morning.")
    _run(at, "turn on app LoadPlan")
    assert _printed(at, "Verify has begun, so the records, the marks and the settings are fixed.")


def test_with_no_defend_phase_the_page_does_not_promise_one(tmp_path):
    at = _start(tmp_path, _project(tmp_path, phases=("detect", "investigate")))
    _run(at, "preserve records LoadPlan")
    assert _printed(at, "this console is read-only from start to finish") and not _printed(at, CHANGES_CLOSED)
    _run(at, "mark S-103 outside a new address")
    assert _printed(at, "Sign-in S-103: marked outside.")
