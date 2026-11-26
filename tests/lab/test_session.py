from pathlib import Path
from core.lab.exercise import load_exercise
from core.lab.world import World
from core.lab.session_log import SessionLog, read_session
from core.lab.session import LabSession
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]


def make(tmp_path, chat=lambda m: "What have you tried so far?", audience="college"):
    t = [0.0]
    s = LabSession.start(load_exercise(ROOT / "data/exercises/credential_theft_vpn_siem.json"),
                         World.load(ROOT / "data/worlds/credential_theft_vpn"), TutorAgent(chat, lambda q: []),
                         SessionLog.create(tmp_path, "s-101"), "s-101", audience, "llama3.1:8b", clock=lambda: t[0])
    return s, t


def types(s):
    return [e["type"] for e in read_session(s.log.path)]


def test_start_logs_what_was_posed(tmp_path):
    s, _ = make(tmp_path)
    ev = read_session(s.log.path)
    assert types(s) == ["session_start", "prompt_posed"] and ev[1]["step_id"] == "s1_orient" and ev[1]["prompt"] == s.step.prompt
    assert ev[0]["audience"] == "college" and ev[0]["judge_model"] is None


def test_wrong_fact_answer_is_friction_and_counts_toward_the_ladder(tmp_path):
    s, _ = make(tmp_path)
    r = s.submit("web only")
    assert r.accepted is False and r.message.startswith("Not yet.") and s.step.id == "s1_orient" and s.progress.failed_attempts == 1


def test_queries_and_tutor_turns_are_logged_with_level_and_null_tags(tmp_path):
    s, t = make(tmp_path)
    assert s.run_query("search index=vpn | stats count by status").error is None
    t[0] = 70.0
    s.ask_tutor("stuck")
    reply = s.ask_tutor("still stuck")
    ev = read_session(s.log.path)
    turn = [e for e in ev if e["type"] == "tutor_turn"][-1]
    assert reply.level == 1 and turn["level"] == 1 and turn["bloom"] is None and turn["question"] == "still stuck"
    assert [e for e in ev if e["type"] == "tool_command"][0]["command"].startswith("search index=vpn")


def test_response_console_locked_before_defend(tmp_path):
    s, _ = make(tmp_path)
    r = s.run_action("block ip 185.199.111.42")
    assert r.ok is False and "locked until the Defend phase" in r.message
    assert "185.199.111.42" not in s.world.blocked_ips


def test_full_run_records_evidence_and_reveals_followups(tmp_path):
    s, _ = make(tmp_path)
    assert s.submit("web, vpn, auth, fileshare").accepted
    assert s.submit("185.199.111.42").accepted
    assert s.submit("export_q1.csv").accepted
    assert s.submit("short").accepted is False
    assert s.submit("Phish at 08:02, three failed VPN logins, success at 08:13, export at 08:19. Confirmed compromise.").accepted
    s.run_action("block ip 185.199.111.42")           # incomplete on purpose
    r = s.submit("done")
    assert r.accepted and r.evidence == {"blocked_ips_include": True, "accounts_disabled": False, "sessions_killed": False}
    assert s.step.id == "s6_verify" and s.run_query("search src_ip=45.83.64.19").rows[0]["status"] == "success"
    assert s.submit("Containment did not hold: a new IP logged in as jlee at 09:09. Enforce MFA on VPN.").accepted
    assert s.finished and types(s)[-1] == "session_end"
    sub = [e for e in read_session(s.log.path) if e["type"] == "submission"]
    assert all(e["official_score"] is None and e["judge_score"] is None for e in sub)


def test_time_and_progress_restart_on_each_new_step(tmp_path):
    s, t = make(tmp_path)
    t[0] = 500.0
    s.ask_tutor("help")
    assert s.progress.help_requests == 1
    s.submit("web, vpn, auth, fileshare")
    assert s.step.id == "s2_detect" and s.progress.help_requests == 0
    t[0] = 510.0
    assert s.ask_tutor("help").level == 0      # only 10 seconds on the new step


def test_tutor_sees_conversation_history_and_recent_commands(tmp_path):
    seen = []
    s, _ = make(tmp_path, chat=lambda m: seen.append(m) or "What is normal for this account?")
    s.run_query("search index=vpn user=jlee")
    s.ask_tutor("first question")
    s.ask_tutor("second question")
    blob = str(seen[-1])
    assert "first question" in blob and "What is normal for this account?" in blob and "search index=vpn user=jlee" in blob


def test_nothing_is_accepted_after_the_session_ends(tmp_path):
    s, _ = make(tmp_path)
    for answer in ("web, vpn, auth, fileshare", "185.199.111.42", "export_q1.csv", "x" * 50, "done", "y" * 50):
        s.submit(answer)
    assert s.finished
    count = len(read_session(s.log.path))
    assert s.submit("more").accepted is False and s.run_query("search *").error is not None
    assert len(read_session(s.log.path)) == count


def test_high_school_audience_uses_the_faster_ladder(tmp_path):
    s, t = make(tmp_path, audience="high_school")
    t[0] = 35.0
    s.ask_tutor("stuck")
    assert s.ask_tutor("still stuck").level == 1


def test_tutor_outage_does_not_climb_the_ladder_toward_a_reveal(tmp_path):
    def down(m):
        raise ConnectionError("ollama unreachable")
    s, t = make(tmp_path, chat=down)
    s.submit("web, vpn, auth, fileshare")
    t[0] = 700.0
    replies = [s.ask_tutor("help") for _ in range(5)]
    s.submit("junk")
    last = s.ask_tutor("help")
    assert {r.source for r in replies} == {"error"} and last.source == "error"
    assert s.progress.help_requests == 0 and s.progress.highest_level_given == 0
    assert "185.199" not in last.text


def test_a_revealed_answer_is_never_sent_to_the_model_on_later_steps(tmp_path):
    seen = []
    s, t = make(tmp_path, chat=lambda m: seen.append(m) or "What have you tried so far?")
    s.submit("web, vpn, auth, fileshare")
    for secs in (60, 180, 300, 480, 600):
        t[0] = secs
        s.ask_tutor("help")
    s.submit("junk")
    assert s.ask_tutor("help").source == "reveal"
    s.submit("185.199.111.42")
    seen.clear()
    s.ask_tutor("what next?")
    assert "failed three times" not in str(seen) and "scripted client" not in str(seen)


def test_session_remembers_the_model_it_was_started_with(tmp_path):
    s, _ = make(tmp_path)
    assert s.main_model == "llama3.1:8b"


def test_tutor_can_echo_an_earlier_accepted_answer_on_the_timeline_step(tmp_path):
    s, _ = make(tmp_path, chat=lambda m: "You have 185.199.111.42 and export_q1.csv. What order did they happen in?")
    s.submit("web, vpn, auth, fileshare")
    s.submit("185.199.111.42")
    s.submit("export_q1.csv")
    assert s.step.id == "s4_timeline"
    assert s.ask_tutor("what belongs in a timeline?").source == "model"
