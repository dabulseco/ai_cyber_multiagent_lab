from eval_helpers import load

from core.evaluation.evidence import MAX_ANSWER_CHARS, MAX_COMMANDS, criterion_evidence
from core.lab.session_log import read_bundle


def by_step(evidence):
    return {s.step_id: s for steps in evidence.values() for s in steps}


def test_evidence_is_grouped_by_rubric_criterion_in_step_order(play):
    ev = criterion_evidence(read_bundle(play()).events, load())
    assert list(ev) == ["c_detect", "c_evidence", "c_contain", "c_verify"]
    assert [s.step_id for s in ev["c_detect"]] == ["s1_orient", "s2_detect"]
    assert all(s.reached for steps in ev.values() for s in steps)


def test_attempts_help_and_commands_are_recorded_per_step(play):
    steps = by_step(criterion_evidence(read_bundle(play()).events, load()))
    assert steps["s1_orient"].attempts == [
        {"answer": "web only", "accepted": False}, {"answer": "web vpn auth fileshare", "accepted": True}]
    s2 = steps["s2_detect"]
    assert (s2.help_requests, s2.commands_run, s2.revealed) == (1, 1, False)
    assert s2.commands[0] == {"tool": "siem", "command": "search index=* | head 5", "error": None, "total": 5, "output": ""}
    assert s2.expected_answer.startswith("The anomalous login came from")
    assert s2.seconds is not None and s2.seconds >= 0


def test_containment_checks_are_carried_as_evidence(play):
    full = by_step(criterion_evidence(read_bundle(play()).events, load()))["s5_contain"]
    assert full.state_evidence and all(full.state_evidence.values())
    assert [c["tool"] for c in full.commands] == ["response"] * 3


def test_partial_containment_shows_what_was_missed(play):
    part = by_step(criterion_evidence(read_bundle(play(contain=False)).events, load()))["s5_contain"]
    assert part.state_evidence["blocked_ips_include"] is True and part.state_evidence["accounts_disabled"] is False


def test_steps_never_reached_have_no_evidence(play):
    ev = criterion_evidence(read_bundle(play(stop_after="s2_detect")).events, load())
    assert all(not s.reached and not s.attempts and s.seconds is None for s in ev["c_contain"] + ev["c_verify"])
    assert ev["c_evidence"][0].reached and not ev["c_evidence"][0].attempts      # posed, not answered


def _events(n_queries, answer):
    events = [{"seq": 1, "ts": "2026-11-28T10:00:00", "type": "prompt_posed", "step_id": "s1_orient"}]
    for i in range(n_queries):
        events.append({"seq": 2 + i, "ts": "2026-11-28T10:00:05", "type": "tool_command", "tool": "siem",
                       "step_id": "s1_orient", "command": f"search q{i}", "error": None, "total": i})
    events.append({"seq": 900, "ts": "2026-11-28T10:01:30", "type": "submission", "step_id": "s1_orient",
                   "answer": answer, "accepted": True, "evidence": {}})
    return events


def test_long_sessions_are_capped_and_time_is_measured():
    s1 = by_step(criterion_evidence(_events(100, "y" * 5000), load()))["s1_orient"]
    assert len(s1.commands) == MAX_COMMANDS == 80 and s1.commands_run == 100
    assert s1.commands[-1]["command"] == "search q99"
    assert len(s1.attempts[0]["answer"]) == MAX_ANSWER_CHARS == 2000
    assert s1.seconds == 90


def test_reveal_and_outage_turns_are_told_apart():
    events = _events(0, "web") + [
        {"seq": 5, "type": "tutor_turn", "step_id": "s1_orient", "level": 2, "source": "model"},
        {"seq": 6, "type": "tutor_turn", "step_id": "s1_orient", "level": 0, "source": "error"},
        {"seq": 7, "type": "tutor_turn", "step_id": "s1_orient", "level": 5, "source": "reveal"},
    ]
    s1 = by_step(criterion_evidence(events, load()))["s1_orient"]
    assert (s1.help_requests, s1.highest_level, s1.revealed) == (2, 5, True)
