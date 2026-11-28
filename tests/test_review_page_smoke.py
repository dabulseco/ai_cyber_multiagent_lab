import json
import shutil
import sys
import zipfile
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "evaluation"))
from eval_helpers import PRACTICE, play_session  # noqa: E402


def _src(tmp_path: Path, judge_model: str = "qwen3:4b") -> str:
    return f"""
from pathlib import Path
import json, sys
ROOT = Path(r'{ROOT}')
sys.path.insert(0, str(ROOT / 'app'))
from review_page import judge_review_page

def fake_factory(model):
    def chat(messages, schema):
        props = schema['properties']
        if 'score' in props:
            return json.dumps({{'score': 2, 'rationale': 'Found it with help.', 'evidence': ['e']}})
        if 'bloom' in props:
            return json.dumps({{'bloom': 'analyze', 'dok': 3, 'rationale': 'r'}})
        return json.dumps({{'revealed': False, 'rationale': 'r'}})
    return chat

judge_review_page(ROOT, {judge_model!r}, inbox_dir=Path(r'{tmp_path}') / 'inbox',
                  review_dir=Path(r'{tmp_path}') / 'reviews', chat_factory=fake_factory)
"""


def _inbox(tmp_path, **kwargs) -> Path:
    bundle = play_session(tmp_path, **kwargs)
    inbox = tmp_path / "inbox"
    inbox.mkdir(exist_ok=True)
    return Path(shutil.copy(bundle, inbox / bundle.name))


def _run_review(tmp_path, name, judge_model="qwen3:4b"):
    at = AppTest.from_string(_src(tmp_path, judge_model)).run(timeout=30)
    at.multiselect[0].select(name).run(timeout=30)
    next(b for b in at.button if b.label == "Run judge review").click().run(timeout=60)
    return at


def _text(at) -> str:
    parts = [e.value for group in (at.markdown, at.info, at.warning, at.error, at.caption, at.success) for e in group]
    parts += [df.value.to_string() for df in at.dataframe]
    return "\n".join(str(p) for p in parts)


def test_page_states_that_the_judge_is_advisory_and_lists_turn_in_files(tmp_path):
    bundle = _inbox(tmp_path)
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    assert not at.exception
    assert any("Advisory only" in i.value for i in at.info)
    assert bundle.name in at.multiselect[0].options


def test_running_a_review_shows_advisory_scores_and_saves_a_review_file(tmp_path):
    bundle = _inbox(tmp_path)
    at = _run_review(tmp_path, bundle.name)
    assert not at.exception
    text = _text(at)
    assert "2 / 3" in text and "not entered" in text and "s-101" in text
    reviews = list((tmp_path / "reviews").glob("*_review.json"))
    assert len(reviews) == 1
    review = json.loads(reviews[0].read_text(encoding="utf-8"))
    assert all(c["official_score"] is None and c["judge_score"] == 2 for c in review["criteria"])
    assert not any("same model" in w.value for w in at.warning)


def test_a_turn_in_file_changed_after_export_is_refused(tmp_path):
    bundle = _inbox(tmp_path)
    with zipfile.ZipFile(bundle) as zf:
        raw, manifest = zf.read("session.jsonl"), zf.read("manifest.json")
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("session.jsonl", raw.replace(b"web only", b"web vpn auth fileshare"))
        zf.writestr("manifest.json", manifest)
    at = _run_review(tmp_path, bundle.name)
    assert not at.exception and any("does not verify" in e.value for e in at.error)
    assert not list((tmp_path / "reviews").glob("*.json"))


def test_a_file_that_is_not_a_turn_in_is_refused(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "notes.zip").write_text("hello")
    at = _run_review(tmp_path, "notes.zip")
    assert not at.exception and any("not a turn-in file" in e.value for e in at.error)


def test_judging_with_the_tutors_own_model_is_warned_about(tmp_path):
    bundle = _inbox(tmp_path)
    at = _run_review(tmp_path, bundle.name, judge_model="llama3.1:8b")
    assert not at.exception and any("same model" in w.value for w in at.warning)


def test_a_cloud_judge_is_labelled_as_leaving_the_device(tmp_path):
    _inbox(tmp_path)
    at = AppTest.from_string(_src(tmp_path, "gpt-oss:120b-cloud")).run(timeout=30)
    assert any("leave this computer" in w.value for w in at.warning)


def test_practice_sessions_are_shown_as_not_scored(tmp_path):
    bundle = _inbox(tmp_path, exercise_id=PRACTICE)
    at = _run_review(tmp_path, bundle.name)
    assert not at.exception and "Practice session: not scored." in _text(at)


def test_without_a_judge_model_nothing_can_be_run(tmp_path):
    _inbox(tmp_path)
    at = AppTest.from_string(_src(tmp_path, "No model found")).run(timeout=30)
    assert any("Choose a judge model" in e.value for e in at.error)
    assert not any(b.label == "Run judge review" for b in at.button)
