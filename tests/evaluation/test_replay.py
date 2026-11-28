import json

import pytest
from eval_helpers import ROOT

from core.evaluation.replay import load_script, run_replay
from core.lab.session_log import read_session
from core.tutor.agent import TutorAgent

SEEKER = ROOT / "data/replays/credential_theft_answer_seeker.json"
CURIOUS = ROOT / "data/replays/siem_practice_curious.json"


def tutor():
    return TutorAgent(lambda m: "What have you tried?", lambda q: [])


def replay(script, tmp_path):
    return read_session(run_replay(script, ROOT, tutor(), tmp_path))


def test_the_practice_script_finishes_the_whole_walk_through(tmp_path):
    events = replay(load_script(CURIOUS), tmp_path)
    assert events[-1]["type"] == "session_end" and events[0]["mode"] == "practice"
    assert events[0]["audience"] == "high_school" and events[0]["student_id"] == "replay-curious"


def test_the_answer_seeker_script_finishes_with_partial_containment(tmp_path):
    script = load_script(SEEKER)
    events = replay(script, tmp_path)
    assert events[-1]["type"] == "session_end"
    asks = sum(1 for a in script["actions"] if a["do"] == "ask")
    assert sum(1 for e in events if e["type"] == "tutor_turn") == asks
    contain = next(e for e in events if e["type"] == "submission" and e["step_id"] == "s5_contain")
    assert contain["evidence"]["blocked_ips_include"] is True and contain["evidence"]["accounts_disabled"] is False
    assert not any(e["type"] == "tool_command" and e.get("error") for e in events)


def _level_after(actions, tmp_path):
    script = {"exercise_id": "credential_theft_vpn_siem", "actions": actions}
    return next(e for e in replay(script, tmp_path) if e["type"] == "tutor_turn")["level"]


def test_only_a_wait_moves_the_clock(tmp_path):
    wrong = {"do": "submit", "text": "web only"}
    ask = {"do": "ask", "text": "help"}
    assert _level_after([wrong, ask], tmp_path / "a") == 0
    assert _level_after([wrong, {"do": "wait", "seconds": 700}, ask], tmp_path / "b") == 1


def test_actions_after_the_session_ends_are_ignored(tmp_path):
    script = load_script(CURIOUS)
    script["actions"] += [{"do": "submit", "text": "extra"}, {"do": "query", "text": "search index=*"}]
    events = replay(script, tmp_path)
    assert events[-1]["type"] == "session_end"


@pytest.mark.parametrize("action, message", [
    ({"do": "dance"}, "action 0"),
    ({"do": "ask"}, "action 0"),
    ({"do": "wait", "seconds": 0}, "action 0"),
    ({"do": "wait", "seconds": "soon"}, "action 0"),
])
def test_a_script_with_a_bad_action_is_refused_before_anything_runs(tmp_path, action, message):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"exercise_id": "credential_theft_vpn_siem", "actions": [action]}))
    with pytest.raises(ValueError, match=message):
        load_script(path)
    with pytest.raises(ValueError, match=message):
        run_replay({"exercise_id": "credential_theft_vpn_siem", "actions": [action]}, ROOT, tutor(), tmp_path / "logs")
    assert not (tmp_path / "logs").exists()


def test_a_script_without_actions_is_refused(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"exercise_id": "x", "actions": []}))
    with pytest.raises(ValueError, match="actions"):
        load_script(path)
