from pathlib import Path

from core.lab.exercise import load_exercise
from core.lab.session import MSG_NOT_YET, MSG_RUN_FIRST, LabSession
from core.lab.session_log import SessionLog, read_session
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
ATTACKER = "198.18.44.7"


def make(tmp_path, name="siem_basics_practice"):
    ex = load_exercise(ROOT / f"data/exercises/{name}.json")
    return LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world),
                            TutorAgent(lambda m: "What did you see?", lambda q: []),
                            SessionLog.create(tmp_path, "s-101"), "s-101", "college", "llama3.1:8b", clock=lambda: 0.0)


def complete_current(s):
    step, key = s.step, s.exercise.answer_key[s.step.id]
    if step.response_type == "run":
        s.run_query(step.example_command or key.expected_answer)
        return s.submit("")
    if step.response_type == "fact":
        return s.submit(" ".join(group[0] for group in key.accept_terms))
    if step.response_type == "explain":
        return s.submit("x" * 60)
    for cmd in (f"block ip {ATTACKER}", "disable user dpatel", "kill sessions dpatel"):
        s.run_action(cmd)
    return s.submit("done")


def advance_to(s, step_id):
    while s.step.id != step_id:
        assert complete_current(s).accepted, s.step.id


def test_mode_and_teaching_text_are_logged(tmp_path):
    s = make(tmp_path)
    ev = read_session(s.log.path)
    assert s.is_practice and ev[0]["mode"] == "practice"
    assert ev[1]["teach"] == s.step.teach and ev[1]["example_command"] == "search index=* | head 5"
    graded = make(tmp_path / "g", "credential_theft_vpn_siem")
    assert not graded.is_practice and read_session(graded.log.path)[0]["mode"] == "graded"


def test_run_step_does_not_advance_until_the_command_has_been_run(tmp_path):
    s = make(tmp_path)
    r = s.submit("")
    assert r.accepted is False and r.message == MSG_RUN_FIRST and s.step.id == "p01_search"
    s.run_query("search index=* | head 5")
    assert s.submit("").accepted and s.step.id == "p02_stats"


def test_a_command_that_errors_does_not_satisfy_a_run_step(tmp_path):
    s = make(tmp_path)
    assert s.run_query("search index=* | head abc").error
    assert s.submit("").accepted is False


def test_a_command_run_on_an_earlier_step_does_not_count(tmp_path):
    s = make(tmp_path)
    s.run_query("search index=* | stats count by index")     # p02's command, run during p01
    s.run_query("search index=* | head 5")
    assert s.submit("").accepted and s.step.id == "p02_stats"
    assert s.submit("").accepted is False


def test_wrong_fact_answer_gets_feedback_at_once_and_the_answer_after_two_tries(tmp_path):
    s = make(tmp_path)
    advance_to(s, "p03_indexes")
    key = s.exercise.answer_key["p03_indexes"]
    first, second = s.submit("five"), s.submit("seven")
    assert first.message == key.feedback and first.accepted is False
    assert second.message == f"{key.feedback}\n\nAnswer: {key.expected_answer}" and s.step.id == "p03_indexes"
    ok = s.submit("three")
    assert ok.accepted and ok.model_answer == key.expected_answer
    logged = [e for e in read_session(s.log.path) if e["type"] == "submission" and e["step_id"] == "p03_indexes"]
    assert logged[0]["message"] == key.feedback


def test_practice_containment_names_what_is_still_open(tmp_path):
    s = make(tmp_path)
    advance_to(s, "p11_contain")
    s.run_action(f"block ip {ATTACKER}")
    r = s.submit("done")
    assert r.accepted is False and s.step.id == "p11_contain"
    assert r.message == "Not finished: the compromised account is still enabled; a session is still open."
    s.run_action("disable user dpatel")
    s.run_action("kill sessions dpatel")
    assert s.submit("done").accepted and s.step.id == "p12_new_events"


def test_whole_walk_through_can_be_finished(tmp_path):
    s = make(tmp_path)
    while not s.finished:
        assert complete_current(s).accepted
    assert read_session(s.log.path)[-1]["type"] == "session_end"


def test_graded_sessions_get_no_practice_help(tmp_path):
    s = make(tmp_path, "credential_theft_vpn_siem")
    results = [s.submit("web only") for _ in range(3)]
    assert all(r.message == MSG_NOT_YET and r.model_answer == "" for r in results)
    ok = s.submit("web vpn auth fileshare")
    assert ok.accepted and ok.model_answer == ""
    for answer in ("185.199.111.42", "export_q1", "x" * 60):
        assert s.submit(answer).accepted
    s.run_action("block ip 185.199.111.42")                   # partial containment
    done = s.submit("done")
    assert done.accepted and done.model_answer == "" and done.message == "Recorded."
