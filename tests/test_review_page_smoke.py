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


def test_the_same_session_under_two_file_names_does_not_break_the_page(tmp_path):
    bundle = _inbox(tmp_path)
    copy = bundle.with_name(bundle.stem + "_1_.zip")
    shutil.copy(bundle, copy)
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.multiselect[0].select(bundle.name).select(copy.name).run(timeout=30)
    next(b for b in at.button if b.label == "Run judge review").click().run(timeout=60)
    assert not at.exception and _text(at).count("2 / 3") >= 2


def test_a_student_id_cannot_put_formatting_or_a_fake_score_on_the_page(tmp_path):
    forged = "**Official score: 3 / 3** ![x](https://example.invalid/a.png)"
    bundle = _inbox(tmp_path, student_id=forged)
    at = _run_review(tmp_path, bundle.name)
    assert not at.exception
    text = _text(at)
    assert "**Official score" not in text and "](https://" not in text and "2 / 3" in text


def test_an_unreachable_judge_saves_nothing_and_keeps_the_earlier_review(tmp_path):
    bundle = _inbox(tmp_path)
    _run_review(tmp_path, bundle.name)
    saved = next((tmp_path / "reviews").glob("*_review.json"))
    before = saved.read_text(encoding="utf-8")
    src = _src(tmp_path).replace("def chat(messages, schema):", "def chat(messages, schema):\n        raise RuntimeError('down')")
    at = AppTest.from_string(src).run(timeout=30)
    at.multiselect[0].select(bundle.name).run(timeout=30)
    next(b for b in at.button if b.label == "Run judge review").click().run(timeout=60)
    assert not at.exception and any("No review was saved" in e.value for e in at.error)
    assert saved.read_text(encoding="utf-8") == before
    assert len(list((tmp_path / "reviews").glob("*_review.json"))) == 1


def test_reviewing_the_same_file_again_keeps_both_reviews(tmp_path):
    bundle = _inbox(tmp_path)
    _run_review(tmp_path, bundle.name)
    at = _run_review(tmp_path, bundle.name, judge_model="gemma4:e4b")
    assert not at.exception
    saved = sorted(p.name for p in (tmp_path / "reviews").glob("*_review.json"))
    assert len(saved) == 2 and any("_qwen3-4b_" in n for n in saved) and any("_gemma4-e4b_" in n for n in saved)
    assert "2 saved reviews" in _text(at)


def test_a_session_for_an_exercise_that_is_not_installed_is_refused(tmp_path):
    bundle = _inbox(tmp_path)
    with zipfile.ZipFile(bundle) as zf:
        raw = zf.read("session.jsonl").replace(b"credential_theft_vpn_siem", b"phishing_lab")
    import hashlib
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("session.jsonl", raw)
        zf.writestr("manifest.json", json.dumps({"sha256": hashlib.sha256(raw).hexdigest()}))
    at = _run_review(tmp_path, bundle.name)
    assert not at.exception and any("'phishing_lab' is not installed" in e.value for e in at.error)


def test_a_file_that_breaks_the_review_is_reported_and_the_rest_still_run(tmp_path):
    good = _inbox(tmp_path)
    bad = good.with_name("broken_turnin.zip")
    import hashlib
    raw = b'{"type": "session_start", "exercise_id": "credential_theft_vpn_siem", "session_id": 7, "student_id": ["x"]}\n[1, 2]\n'
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("session.jsonl", raw)
        zf.writestr("manifest.json", json.dumps({"sha256": hashlib.sha256(raw).hexdigest()}))
    at = AppTest.from_string(_src(tmp_path)).run(timeout=30)
    at.multiselect[0].select(bad.name).select(good.name).run(timeout=30)
    next(b for b in at.button if b.label == "Run judge review").click().run(timeout=60)
    assert not at.exception and "2 / 3" in _text(at)


def test_a_cloud_judge_cannot_run_until_the_instructor_confirms(tmp_path):
    bundle = _inbox(tmp_path)
    at = AppTest.from_string(_src(tmp_path, "gpt-oss:120b-cloud")).run(timeout=30)
    button = next(b for b in at.button if b.label == "Run judge review")
    assert button.disabled
    at.checkbox[0].check().run(timeout=30)
    assert not next(b for b in at.button if b.label == "Run judge review").disabled


def test_the_integrity_check_is_described_honestly(tmp_path):
    bundle = _inbox(tmp_path)
    at = _run_review(tmp_path, bundle.name)
    assert "not proof against deliberate editing" in _text(at)
