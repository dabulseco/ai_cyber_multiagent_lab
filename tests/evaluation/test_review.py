import json
import zipfile
from datetime import datetime

import pytest
from eval_helpers import PRACTICE, ROOT, load

from core.evaluation.classify import load_taxonomy
from core.evaluation.review import build_review, exercise_for, write_review
from core.lab.session_log import read_bundle

TAXONOMY = load_taxonomy(ROOT / "data/taxonomy/bloom_dok.json")


def by_schema():
    calls = []

    def chat(messages, schema):
        calls.append(schema)
        props = schema["properties"]
        if "score" in props:
            return json.dumps({"score": 2, "rationale": "partly", "evidence": ["e"]})
        if "bloom" in props:
            return json.dumps({"bloom": "apply", "dok": 2, "rationale": "r"})
        return json.dumps({"revealed": False, "rationale": "r"})

    chat.calls = calls
    return chat


def review_of(bundle, exercise=None, judge_model="qwen3:4b", chat=None, minute=0):
    return build_review(read_bundle(bundle), exercise or load(), chat or by_schema(), judge_model, TAXONOMY,
                        now=lambda: datetime(2026, 11, 28, 9, minute, 0))


def test_a_graded_review_holds_advisory_scores_and_no_official_score(play):
    review = review_of(play())
    assert review["advisory"] is True and review["version"] == 1 and review["generated"] == "2026-11-28T09:00:00"
    assert [c["criterion_id"] for c in review["criteria"]] == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert all(c["judge_score"] == 2 and c["max_score"] == 3 and c["official_score"] is None for c in review["criteria"])
    assert "score" not in review["criteria"][0]
    assert (review["student_id"], review["exercise_id"], review["mode"]) == ("s-101", "credential_theft_vpn_siem", "graded")
    assert review["exercise_title"] == load().title
    assert review["turns"][0]["bloom"] == "apply" and review["bloom_counts"]["apply"] == 1 and review["dok_counts"]["2"] == 1
    assert len(review["tutor_audit"]) == 1 and review["tutor_audit"][0]["judge_leak"] is False


def test_the_review_is_tied_to_the_exact_session_it_read(play):
    bundle = play()
    before = bundle.read_bytes()
    review = review_of(bundle)
    assert review["session_sha256"] == read_bundle(bundle).sha256
    assert bundle.read_bytes() == before


def test_same_model_as_the_tutor_is_recorded(play):
    assert review_of(play(), judge_model="llama3.1:8b")["same_model"] is True
    assert review_of(play(), judge_model="qwen3:4b")["same_model"] is False
    assert review_of(play())["main_model"] == "llama3.1:8b" and review_of(play())["judge_model"] == "qwen3:4b"


def test_a_practice_session_is_tagged_but_never_scored(play):
    review = review_of(play(exercise_id=PRACTICE), load(PRACTICE))
    assert review["criteria"] == [] and review["mode"] == "practice" and len(review["turns"]) == 1


def test_a_session_changed_after_export_is_refused_before_any_model_call(play):
    bundle = play()
    with zipfile.ZipFile(bundle) as zf:
        raw, manifest = zf.read("session.jsonl"), zf.read("manifest.json")
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("session.jsonl", raw.replace(b"web only", b"web vpn auth fileshare"))
        zf.writestr("manifest.json", manifest)
    chat = by_schema()
    with pytest.raises(ValueError, match="does not verify"):
        review_of(bundle, chat=chat)
    assert chat.calls == []


def test_a_session_for_another_exercise_is_refused(play):
    with pytest.raises(ValueError, match="credential_theft_vpn_siem"):
        review_of(play(), load(PRACTICE))


def test_exercise_for_finds_the_installed_exercise_or_nothing(play):
    bundle = read_bundle(play())
    assert exercise_for(bundle, [load(PRACTICE), load()]).id == "credential_theft_vpn_siem"
    assert exercise_for(bundle, [load(PRACTICE)]) is None


def test_the_review_file_is_named_for_the_student_and_session(play, tmp_path):
    review = review_of(play())
    path = write_review(review, tmp_path / "reviews")
    assert path.name == f"s-101_{review['session_id'][:8]}_qwen3-4b_20261128-090000_review.json"
    assert json.loads(path.read_text(encoding="utf-8")) == review


def test_every_review_run_is_kept_as_its_own_file(play, tmp_path):
    bundle, out = play(), tmp_path / "reviews"
    first = write_review(review_of(bundle), out)
    again = write_review(review_of(bundle), out)                       # same judge, same second
    other = write_review(review_of(bundle, judge_model="gemma4:e4b"), out)
    assert len({first, again, other}) == 3 and len(list(out.glob("*_review.json"))) == 3
    assert again.name.endswith("_20261128-090000_2_review.json") and "_gemma4-e4b_" in other.name
    assert json.loads(first.read_text(encoding="utf-8"))["judge_model"] == "qwen3:4b"


def test_review_history_lists_a_sessions_reviews_oldest_first(play, tmp_path):
    from core.evaluation.review import review_history
    bundle, out = play(), tmp_path / "reviews"
    # Written newest first, with a judge name that sorts the other way, so only the review time can order them.
    second = write_review(review_of(bundle, judge_model="gemma4:e4b", minute=5), out)
    first = write_review(review_of(bundle, minute=1), out)
    write_review(review_of(play(student_id="s-202")), out)
    review = review_of(bundle)
    assert review_history(out, review["student_id"], review["session_id"]) == [first, second]
