import shutil
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core.lab.session_log import read_session
from core.package.settings import LabSettings, save_settings

ROOT = Path(__file__).resolve().parents[1]
GRADED = "Credential Theft: Hunt and Contain with the SIEM"


@pytest.fixture
def project(tmp_path):
    """A temporary project root holding a copy of the shipped exercises and worlds."""
    root = tmp_path / "project"
    shutil.copytree(ROOT / "data" / "exercises", root / "data" / "exercises")
    shutil.copytree(ROOT / "data" / "worlds", root / "data" / "worlds")
    return root


def _src(project: Path, model: str = "llama3.1:8b") -> str:
    return f"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(r'{ROOT}') / 'app'))
from lab_page import hands_on_lab_page
P = Path(r'{project}')
hands_on_lab_page(P, str(P / 'chroma'), {model!r}, log_dir=P / 'logs', export_dir=P / 'turnin')
"""


def _start(project, model="llama3.1:8b", title=GRADED):
    at = AppTest.from_string(_src(project, model)).run(timeout=30)
    assert not at.exception
    next(t for t in at.text_input if t.key == "lab_student_id").input("s-1")
    next(s for s in at.selectbox if s.key == "lab_exercise_title").select(title)
    for box in at.checkbox:  # the class, or a damaged settings file, may ask the student to tick that they read what is saved
        if box.key == "lab_privacy_ack":
            box.check()
    next(b for b in at.button if b.label == "Start session").click().run(timeout=30)
    assert not at.exception
    return at


def _labels(at):
    return [s.label for s in at.selectbox]


def test_without_a_settings_file_the_student_chooses_the_class_level(project):
    at = AppTest.from_string(_src(project)).run(timeout=30)
    assert not at.exception and "Class level" in _labels(at) and not at.warning


def test_a_set_class_level_is_used_and_the_package_is_recorded(project):
    save_settings(project / "data", LabSettings(title="Period 3", audience="high_school", package_hash="pkg-abc-123456789"))
    at = AppTest.from_string(_src(project)).run(timeout=30)
    assert "Class level" not in _labels(at) and any("Period 3" in c.value for c in at.caption)
    at = _start(project)
    assert "lab_session" in at.session_state
    start = read_session(next((project / "logs").glob("*.jsonl")))[0]
    assert start["audience"] == "high_school" and start["package_hash"] == "pkg-abc-123456789"


def test_a_cloud_model_cannot_start_a_session_when_the_instructor_forbids_it(project):
    save_settings(project / "data", LabSettings(allow_cloud_models=False))
    at = _start(project, model="gpt-oss:120b-cloud")
    assert "lab_session" not in at.session_state
    assert any("turned off models that run off this device" in e.value for e in at.error)
    assert "lab_session" in _start(project, model="llama3.1:8b").session_state


def test_practice_can_be_made_required_for_the_whole_class(project):
    save_settings(project / "data", LabSettings(require_practice=True))
    at = _start(project)
    assert "lab_session" not in at.session_state and any("first" in e.value for e in at.error)
    assert any("Required." in c.value for c in at.caption)


def test_the_track_setting_limits_the_exercises_offered(project):
    save_settings(project / "data", LabSettings(track="it"))
    at = AppTest.from_string(_src(project)).run(timeout=30)
    offered = next(b for b in at.selectbox if b.key == "lab_exercise_title").options
    assert not at.exception and "Practice: Ticket Queue Basics" in offered and not any("SIEM" in title for title in offered)
    save_settings(project / "data", LabSettings(track="it", exercise_ids=["credential_theft_vpn_siem"]))
    at = AppTest.from_string(_src(project)).run(timeout=30)
    assert not at.exception and any("None of the installed exercises matches" in w.value for w in at.warning)


def test_a_damaged_settings_file_gives_a_warning_and_a_working_lab(project):
    (project / "data" / "lab_settings.json").write_text("{ not json", encoding="utf-8")
    at = AppTest.from_string(_src(project)).run(timeout=30)
    assert any("standard settings are in use" in w.value for w in at.warning)
    assert "lab_session" in _start(project).session_state
