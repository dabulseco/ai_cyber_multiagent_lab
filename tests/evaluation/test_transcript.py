from eval_helpers import load
from test_review import review_of

from core.evaluation.transcript import build
from core.lab.session import MSG_NOT_YET
from core.lab.session_log import read_bundle


def test_the_transcript_follows_the_exercise_step_by_step(play):
    steps = build(read_bundle(play()).events, load())
    assert [s["step_id"] for s in steps] == [s.id for s in load().steps]
    first = steps[0]
    assert first["prompt"] == load().steps[0].prompt and first["criterion_id"] == "c_detect" and first["reached"]
    assert first["attempts"] == [
        {"answer": "web only", "accepted": False, "message": MSG_NOT_YET},
        {"answer": "web vpn auth fileshare", "accepted": True, "message": "Recorded."},
    ]
    assert first["expected_answer"].strip() and first["seconds"] is not None


def test_the_tutor_conversation_is_shown_with_its_hint_level(play):
    second = build(read_bundle(play(tutor_reply="What stands out?")).events, load())[1]
    assert second["commands"] == [{"tool": "siem", "command": "search index=* | head 5", "error": None, "total": 5, "output": ""}]
    assert second["tutor"] == [{"question": "How do I start?", "reply": "What stands out?", "level_name": "socratic_question",
                                "source": "model", "bloom": None, "dok": None}]


def test_bloom_and_dok_tags_come_from_a_review_when_there_is_one(play):
    bundle = play()
    second = build(read_bundle(bundle).events, load(), review_of(bundle))[1]
    assert (second["tutor"][0]["bloom"], second["tutor"][0]["dok"]) == ("apply", 2)


def test_containment_checks_are_carried(play):
    contain = build(read_bundle(play(contain=False)).events, load())[4]
    assert contain["state_evidence"]["blocked_ips_include"] is True and contain["state_evidence"]["accounts_disabled"] is False


def test_steps_the_student_never_reached_are_marked(play):
    steps = build(read_bundle(play(stop_after="s2_detect")).events, load())
    assert [s["reached"] for s in steps] == [True, True, True, False, False, False]
    assert steps[4]["attempts"] == [] and steps[4]["tutor"] == []


def test_malformed_events_are_skipped():
    events = ["junk", {"type": "tutor_turn", "step_id": ["x"]}, {"type": "tutor_turn", "step_id": "s1_orient", "question": 5,
              "reply": None, "level": "x", "source": None, "seq": "a"},
              {"type": "submission", "step_id": "s1_orient", "answer": None, "accepted": 1, "message": 7}]
    first = build(events, load(), {"turns": "not a list"})[0]
    assert first["tutor"] == [{"question": "5", "reply": "", "level_name": "socratic_question", "source": "", "bloom": None, "dok": None}]
    assert first["attempts"] == [{"answer": "", "accepted": True, "message": "7"}]
