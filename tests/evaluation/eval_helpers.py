"""Shared helper: play a real lab session with a fake tutor and return its turn-in zip."""
from pathlib import Path

from core.lab.exercise import load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, export_bundle
from core.lab.world import World
from core.tutor.agent import TutorAgent

ROOT = Path(__file__).resolve().parents[2]
GRADED = "credential_theft_vpn_siem"
PRACTICE = "siem_basics_practice"
EXPLANATION = "At 08:13 the login succeeded from the outside address, and at 08:19 it read the finance export."


def load(exercise_id=GRADED):
    return load_exercise(ROOT / f"data/exercises/{exercise_id}.json")


def play_session(tmp_path, exercise_id=GRADED, stop_after=None, answers=None, tutor_reply="What did you see?",
                 main_model="llama3.1:8b", student_id="s-101", contain=True):
    answers = answers or {}
    ex = load(exercise_id)
    tutor = TutorAgent(lambda m: tutor_reply, lambda q: [])
    s = LabSession.start(ex, World.load(ROOT / "data/worlds" / ex.world), tutor,
                         SessionLog.create(tmp_path / "sessions", student_id), student_id, "college", main_model,
                         clock=lambda: 0.0)
    index = 0
    while not s.finished:
        step, key = s.step, ex.answer_key[s.step.id]
        if index == 1:
            s.run_query("search index=* | head 5")
            s.ask_tutor("How do I start?")
        if step.response_type == "run":
            s.run_query(step.example_command or key.expected_answer)
            s.submit("")
        elif step.response_type == "fact":
            if index == 0:
                s.submit("web only")
            s.submit(answers.get(step.id, " ".join(group[0] for group in key.accept_terms)))
        elif step.response_type == "explain":
            s.submit(answers.get(step.id, EXPLANATION))
        else:
            check = key.state_check or {}
            commands = [f"block ip {ip}" for ip in check.get("blocked_ips_include", [])]
            if contain:
                commands += [f"disable user {u}" for u in check.get("accounts_disabled", [])]
                commands += [f"kill sessions {u}" for u in check.get("sessions_killed", [])]
            for command in commands:
                s.run_action(command)
            s.submit("done")
            if s.step.id == step.id and not s.finished:   # practice refuses partial containment
                break
        if stop_after == step.id:
            break
        index += 1
    return export_bundle(s.log.path, tmp_path / "turnin")
