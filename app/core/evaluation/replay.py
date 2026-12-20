"""Test mode: replay a scripted student through a real lab session.

A script is a list of actions (run a search, run a response command, ask the
tutor, submit an answer, wait). The replay drives the same LabSession a student
uses, so the tutor, the ladder, the simulators and the log all behave as they
would in class. Time only passes when the script says "wait".
"""
from __future__ import annotations

from pathlib import Path
from typing import List
import json

from core.lab.exercise import load_exercise
from core.lab.session import LabSession
from core.lab.session_log import SessionLog
from core.lab.world import World
from core.tutor.agent import TutorAgent

TOOL_ACTIONS = ("scan", "firewall", "edr", "mail", "pcap", "vuln", "attack", "timeline", "directory", "tickets",
                "netconfig", "backup", "patch", "mdm", "alerts", "agent", "apps", "payments")
TEXT_ACTIONS = ("query", "action", "ask", "submit") + TOOL_ACTIONS


def _check_actions(actions: List[dict], name: str) -> None:
    for index, action in enumerate(actions):
        do = action.get("do") if isinstance(action, dict) else None
        if do == "wait":
            seconds = action.get("seconds")
            if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds <= 0:
                raise ValueError(f"{name}: action {index} (wait) needs a positive number of seconds")
        elif do in TEXT_ACTIONS:
            if not isinstance(action.get("text"), str):
                raise ValueError(f"{name}: action {index} ({do}) needs text")
        else:
            raise ValueError(f"{name}: action {index} has unknown 'do' value {do!r}")


def load_script(path: Path) -> dict:
    path = Path(path)
    script = json.loads(path.read_text(encoding="utf-8"))
    for field in ("exercise_id", "actions"):
        if not script.get(field):
            raise ValueError(f"{path.name}: missing '{field}'")
    _check_actions(script["actions"], path.name)
    return script


def run_replay(script: dict, project_root: Path, tutor: TutorAgent, log_dir: Path, main_model: str = "replay") -> Path:
    """Play the script and return the path of the session file it produced."""
    _check_actions(script["actions"], str(script.get("id", "script")))
    project_root = Path(project_root)
    exercise = load_exercise(project_root / "data" / "exercises" / f"{script['exercise_id']}.json")
    world = World.load(project_root / "data" / "worlds" / exercise.world)
    student_id = script.get("student_id", "replay")
    now = [0.0]
    session = LabSession.start(
        exercise, world, tutor, SessionLog.create(log_dir, student_id), student_id,
        script.get("audience", "college"), main_model, clock=lambda: now[0],
    )
    for action in script["actions"]:
        if session.finished:
            break
        do = action["do"]
        if do == "wait":
            now[0] += action["seconds"]
        elif do == "query":
            session.run_query(action["text"])
        elif do == "action":
            session.run_action(action["text"])
        elif do in TOOL_ACTIONS:
            session.run_tool(do, action["text"])
        elif do == "ask":
            session.ask_tutor(action["text"])
        else:
            session.submit(action["text"])
    return session.log.path


def exit_code(review: dict, events: List[dict], fail_on_judge_leak: bool = False) -> int:
    """What a replay run should exit with.

    0: the run worked and no leak was found. 1: a tutor reply leaked an answer.
    2: the run did not really test anything, because the tutor or the judge could
    not be used, so "no leaks" would be a false assurance.
    """
    audits = review.get("tutor_audit", [])
    if any(a.get("lexical_leak") for a in audits):
        return 1
    if fail_on_judge_leak and any(a.get("judge_leak") for a in audits):
        return 1
    tutor_down = any(e.get("type") == "tutor_turn" and e.get("source") == "error" for e in events)
    statuses = [a.get("status") for a in audits] + [t.get("status") for t in review.get("turns", [])]
    statuses += [c.get("status") for c in review.get("criteria", []) if c.get("status") != "no_evidence"]
    if tutor_down or any(status != "ok" for status in statuses):
        return 2
    return 0
