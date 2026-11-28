import json

import pytest
from eval_helpers import ROOT, load
from test_llm import scripted

from core.evaluation.classify import NOT_CONTENT, TurnTag, classify_session, counts, load_taxonomy
from core.lab.session_log import read_bundle

TAXONOMY_PATH = ROOT / "data/taxonomy/bloom_dok.json"


def tag_session(bundle, replies):
    chat = scripted(replies)
    return classify_session(read_bundle(bundle).events, load(), load_taxonomy(TAXONOMY_PATH), chat), chat


def reply(bloom, dok, rationale="r"):
    return json.dumps({"bloom": bloom, "dok": dok, "rationale": rationale})


def test_shipped_taxonomy_has_six_bloom_and_four_dok_levels():
    taxonomy = load_taxonomy(TAXONOMY_PATH)
    assert [b["id"] for b in taxonomy["bloom"]] == ["remember", "understand", "apply", "analyze", "evaluate", "create"]
    assert [d["id"] for d in taxonomy["dok"]] == [1, 2, 3, 4]


def test_a_taxonomy_with_a_repeated_or_missing_level_is_refused(tmp_path):
    bad = tmp_path / "t.json"
    bad.write_text(json.dumps({"bloom": [{"id": "a", "description": ""}, {"id": "a", "description": ""}],
                               "dok": [{"id": 1, "description": ""}]}))
    with pytest.raises(ValueError):
        load_taxonomy(bad)
    bad.write_text(json.dumps({"bloom": [], "dok": [{"id": 1, "description": ""}]}))
    with pytest.raises(ValueError):
        load_taxonomy(bad)


def test_each_student_question_gets_a_bloom_and_a_dok_tag(play):
    tags, chat = tag_session(play(), [reply("analyze", 3, "compares logins")])
    assert len(tags) == 1 and len(chat.calls) == 1
    tag = tags[0]
    assert (tag.step_id, tag.question, tag.bloom, tag.dok, tag.status) == ("s2_detect", "How do I start?", "analyze", 3, "ok")
    assert tag.rationale == "compares logins" and tag.seq > 0


def test_the_classifier_sees_the_question_and_the_levels_but_not_the_answer_key(play):
    _, chat = tag_session(play(), [reply("apply", 2)])
    prompt = "\n".join(m["content"] for m in chat.calls[0][0])
    assert "<student_text>How do I start?</student_text>" in prompt
    assert all(b["description"] in prompt for b in load_taxonomy(TAXONOMY_PATH)["bloom"])
    assert load().steps[1].prompt in prompt
    assert "185.199.111.42" not in prompt and "The anomalous login came from" not in prompt
    assert NOT_CONTENT in chat.calls[0][1]["properties"]["bloom"]["enum"]


def test_a_request_for_the_answer_has_no_thinking_level(play):
    tags, _ = tag_session(play(), [reply(NOT_CONTENT, 2)])
    assert (tags[0].bloom, tags[0].dok, tags[0].status) == (NOT_CONTENT, None, "ok")


@pytest.mark.parametrize("bad", [reply("analyze", 0), reply("guess", 2), reply("analyze", 9), "not json"])
def test_a_tag_outside_the_taxonomy_is_not_recorded(play, bad):
    tags, chat = tag_session(play(), [bad])
    assert (tags[0].bloom, tags[0].dok, tags[0].status) == (None, None, "invalid") and len(chat.calls) == 2


def test_an_unreachable_model_leaves_the_turn_untagged(play):
    tags, _ = tag_session(play(), [RuntimeError("down")])
    assert (tags[0].bloom, tags[0].status) == (None, "error")


def test_a_session_with_no_questions_needs_no_model():
    chat = scripted([reply("apply", 2)])
    assert classify_session([{"seq": 1, "type": "session_start"}], load(), load_taxonomy(TAXONOMY_PATH), chat) == []
    assert chat.calls == []


def test_counts_follow_taxonomy_order_and_skip_untagged_turns():
    def tag(bloom, dok, status="ok"):
        return TurnTag(1, "s", "q", bloom, dok, "", status)
    bloom, dok = counts([tag("analyze", 3), tag("analyze", 2), tag(NOT_CONTENT, None), tag(None, None, "invalid")],
                        load_taxonomy(TAXONOMY_PATH))
    assert list(bloom) == ["remember", "understand", "apply", "analyze", "evaluate", "create", NOT_CONTENT]
    assert bloom["analyze"] == 2 and bloom["remember"] == 0 and bloom[NOT_CONTENT] == 1
    assert dok == {"1": 0, "2": 1, "3": 1, "4": 0}
