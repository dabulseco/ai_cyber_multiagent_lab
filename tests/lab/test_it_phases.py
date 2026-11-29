"""The IT track's phases, and what changes in a session because of them."""
import json

import pytest

from core.lab.exercise import CHANGE_PHASES, IT_PHASES, PHASE_LABELS, PHASES, TRACK_PHASES, load_exercise, phases_used
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

HEADER = "timestamp,index,src_ip,user,host,uri,action,status,bytes,user_agent\n"


def _step(step_id, phase, kind="fact"):
    return {"id": step_id, "phase": phase, "prompt": "What?", "response_type": kind, "criterion_id": None}


def _key(check=None):
    return {"expected_answer": "yes", "accept_terms": [["yes"]], "leak_terms": [], "state_check": check}


def _exercise(steps, track="it", mode="graded", keys=None):
    return {"id": "ex", "title": "Ex", "track": track, "tool": "response", "scenario_id": "x", "world": "w", "mode": mode,
            "steps": steps, "rubric": {"criteria": []}, "answer_key": {s["id"]: (keys or {}).get(s["id"], _key()) for s in steps}}


@pytest.fixture
def project(tmp_path):
    world = tmp_path / "data" / "worlds" / "w"
    world.mkdir(parents=True)
    (world / "events.csv").write_text(HEADER, encoding="utf-8")
    (world / "world.json").write_text(json.dumps({"id": "w", "events_file": "events.csv",
                                                  "accounts": {"ann": {"enabled": True, "mfa": True}}}), encoding="utf-8")
    return tmp_path


def load(project, data):
    path = project / "ex.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_exercise(path)


def start(project, data):
    ex = load(project, data)
    return LabSession.start(ex, World.load(project / "data" / "worlds" / "w"), TutorAgent(lambda m: "Hm?", lambda q: []),
                            SessionLog.create(project / "logs", "s-1"), "s-1", "college", "m", clock=lambda: 0.0)


def test_each_track_has_its_own_five_phases_and_every_phase_has_a_label():
    assert IT_PHASES == ("setup", "diagnose", "fix", "verify", "document")
    assert TRACK_PHASES == {"cyber": PHASES, "it": IT_PHASES}
    assert all(PHASE_LABELS[p] for p in PHASES + IT_PHASES)
    assert (PHASE_LABELS["diagnose"], PHASE_LABELS["fix"], PHASE_LABELS["document"]) == ("Diagnose", "Fix", "Document")
    assert set(CHANGE_PHASES) == {"defend", "verify", "fix"}


def test_an_it_exercise_with_all_five_phases_loads(project):
    ex = load(project, _exercise([_step(f"s{i}", phase) for i, phase in enumerate(IT_PHASES)]))
    assert phases_used(ex) == IT_PHASES


def test_an_it_exercise_with_no_fix_and_no_verify_loads_and_shows_only_its_phases(project):
    ex = load(project, _exercise([_step("a", "setup"), _step("b", "diagnose"), _step("c", "diagnose"), _step("d", "document")]))
    assert phases_used(ex) == ("setup", "diagnose", "document")


@pytest.mark.parametrize("track,phase", [("cyber", "fix"), ("cyber", "document"), ("it", "defend"), ("it", "investigate")])
def test_a_phase_from_the_other_track_is_refused(project, track, phase):
    with pytest.raises(ValueError, match="phase"):
        load(project, _exercise([_step("a", phase)], track=track))


def test_an_unknown_track_is_refused(project):
    with pytest.raises(ValueError, match="track"):
        load(project, _exercise([_step("a", "setup")], track="ot"))


def test_changes_are_locked_in_diagnose_open_in_fix_and_locked_again_in_document(project):
    session = start(project, _exercise([_step("a", "diagnose"), _step("b", "fix"), _step("c", "document")]))
    assert not session.run_action("disable user ann").ok
    session.submit("yes")
    assert session.run_action("disable user ann").ok
    session.submit("yes")
    assert not session.run_action("enable user ann").ok


def test_a_session_with_no_fix_and_no_verify_runs_to_the_end(project):
    session = start(project, _exercise([_step("a", "setup"), _step("b", "diagnose"), _step("c", "document")]))
    for _ in range(3):
        assert session.submit("yes").accepted
    assert session.finished and not session.world.followups_revealed


TWO_ACTIONS = [_step("fix1", "fix", "action"), _step("ver", "verify"), _step("doc1", "document", "action"), _step("why", "document")]
TWO_KEYS = {"fix1": _key({"blocked_ips_include": ["203.0.113.9"]}), "doc1": _key({"accounts_disabled": ["ann"]})}


def test_later_answers_record_the_checks_of_every_action_step_so_far(project):
    session = start(project, _exercise(TWO_ACTIONS, keys=TWO_KEYS))
    session.run_action("block ip 203.0.113.9")
    assert session.submit("done").evidence == {"blocked_ips_include": True}
    assert session.submit("yes").evidence == {"blocked_ips_include": True}
    assert session.submit("done").evidence == {"accounts_disabled": False}
    assert session.submit("yes").evidence == {"blocked_ips_include": True, "accounts_disabled": False}
    logged = [e["evidence"] for e in read_session(session.log.path) if e["type"] == "submission"]
    assert logged[-1] == {"blocked_ips_include": True, "accounts_disabled": False}


def test_a_practice_refusal_names_only_the_current_steps_unmet_checks(project):
    session = start(project, _exercise(TWO_ACTIONS, mode="practice", keys=TWO_KEYS))
    session.run_action("block ip 203.0.113.9")
    session.run_action("disable user ann")
    assert session.submit("done").accepted and session.submit("yes").accepted
    session.world.accounts["ann"]["enabled"] = True
    session.world.blocked_ips.clear()
    result = session.submit("done")
    assert not result.accepted and "account" in result.message and "address" not in result.message
