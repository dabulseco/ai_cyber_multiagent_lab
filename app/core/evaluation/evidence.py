"""Gather, from a finished session, what a marker needs to see for each rubric criterion.

This only reads logged events. It decides nothing: the judge model and the
instructor do the judging.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from core.lab.exercise import Exercise

MAX_COMMANDS = 80
MAX_ANSWER_CHARS = 2000
MAX_OUTPUT_CHARS = 2000
MAX_RULES_SHOWN = 60
MAX_STATE_ROWS = 100
MAX_TRIAL_ROWS = 200  # the alert queue keeps this many settings tried, and the marker sees every one
# Parts of the logged world snapshot that Instructor Review shows as a table: the tool they belong to and the heading.
STATE_TABLES = {"edr_hosts": ("edr", "Machines"), "mail_state": ("mail", "Mail"), "vuln_triage": ("vuln", "Triage"),
                "attack_map": ("attack", "ATT&CK map"), "timeline_entries": ("timeline", "Timeline"),
                "timeline_clocks": ("timeline", "Clock settings"), "directory_changes": ("directory", "Directory changes"),
                "ticket_state": ("tickets", "Tickets"), "network_changes": ("netconfig", "Network changes"),
                "backup_changes": ("backup", "Backup changes"), "patch_changes": ("patch", "Patch changes"),
                "device_changes": ("mdm", "Device changes"), "alert_decisions": ("alerts", "Alert decisions"),
                "rule_settings": ("alerts", "Rule settings"), "rule_trials": ("alerts", "Settings tried"),
                "agent_marks": ("agent", "Marked calls"), "agent_settings": ("agent", "Agent settings"),
                "agent_keys": ("agent", "Keys"), "agent_preserved": ("agent", "Preserved runs"),
                "app_marks": ("apps", "Marked sign-ins"), "app_settings": ("apps", "App settings"),
                "app_preserved": ("apps", "Preserved records"),
                "payment_groups": ("payments", "Groups"), "payment_holds": ("payments", "Payments"),
                "payee_changes": ("payments", "Payees")}


@dataclass
class StepEvidence:
    step_id: str
    phase: str
    prompt: str
    response_type: str
    expected_answer: str
    reached: bool = False
    attempts: List[dict] = field(default_factory=list)   # {"answer", "accepted"}
    commands: List[dict] = field(default_factory=list)   # {"tool", "command", "error", "total", "output"}, the most recent ones
    commands_run: int = 0
    help_requests: int = 0
    highest_level: int = 0
    revealed: bool = False
    seconds: Optional[int] = None
    state_evidence: Dict[str, bool] = field(default_factory=dict)
    firewall_rules: List[dict] = field(default_factory=list)  # the rule table at the last answer on this step
    state_tables: Dict[str, List[dict]] = field(default_factory=dict)  # what the student left, by heading


def _seconds_between(start: Optional[str], end: Optional[str]) -> Optional[int]:
    try:
        return max(0, int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()))
    except (TypeError, ValueError):
        return None


def _rows(value, limit: int, width: int) -> List[dict]:
    """Rows from a session file, cut down to plain values. The file may have been edited by hand."""
    if not isinstance(value, list):
        return []
    return [
        {str(k)[:40]: v if type(v) in (int, bool) else str(v)[:width] for k, v in list(row.items())[:12]}
        for row in value[:limit] if isinstance(row, dict)
    ]


def _as_int(value, default):
    return value if type(value) is int else default


def step_evidence(events: List[dict], exercise: Exercise) -> Dict[str, StepEvidence]:
    """Evidence for every step of the exercise, keyed by step id."""
    steps = {
        s.id: StepEvidence(s.id, s.phase, s.prompt, s.response_type, exercise.answer_key[s.id].expected_answer)
        for s in exercise.steps
    }
    posed_at: Dict[str, str] = {}
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("step_id"), str):
            continue
        item = steps.get(event["step_id"])
        if item is None:
            continue
        kind = event.get("type")
        if kind == "prompt_posed":
            item.reached = True
            posed_at.setdefault(item.step_id, event.get("ts"))
        elif kind == "tool_command":
            item.commands_run += 1
            error = event.get("error")
            if event.get("tool") == "response" and not event.get("ok", True):
                error = event.get("message")
            tool = str(event.get("tool") or "")
            # Only a SIEM search has a row count. The other tools print text, which the marker needs to see.
            message = event.get("message")
            item.commands.append(
                {"tool": tool, "command": str(event.get("command") or ""),
                 "error": str(error) if error else None,
                 "total": _as_int(event.get("total"), None) if tool == "siem" else None,
                 "output": message[:MAX_OUTPUT_CHARS] if isinstance(message, str) and tool != "siem" else ""}
            )
        elif kind == "tutor_turn":
            # An outage or a canned fallback is not help the student received (the hint ladder agrees).
            if event.get("source") not in ("error", "fallback"):
                item.help_requests += 1
                item.highest_level = max(item.highest_level, _as_int(event.get("level"), 0))
            item.revealed = item.revealed or event.get("source") == "reveal"
        elif kind == "submission":
            accepted = bool(event.get("accepted"))
            answer = event.get("answer")
            item.attempts.append({"answer": str("" if answer is None else answer)[:MAX_ANSWER_CHARS], "accepted": accepted})
            checks = event.get("evidence")
            item.state_evidence = {str(k): bool(v) for k, v in checks.items()} if isinstance(checks, dict) else {}
            snapshot = event.get("world_snapshot")
            snapshot = snapshot if isinstance(snapshot, dict) else {}
            item.firewall_rules = _rows(snapshot.get("firewall_rules"), MAX_RULES_SHOWN, 120)
            tables = {title: _rows(snapshot.get(key), MAX_TRIAL_ROWS if key == "rule_trials" else MAX_STATE_ROWS, 1000)
                      for key, (tool, title) in STATE_TABLES.items() if tool in exercise.tools}
            # A machine table with nothing isolated and nothing killed tells the marker nothing, so it is left out.
            item.state_tables = {
                title: rows for title, rows in tables.items()
                if rows and (title != "Machines" or any(row.get("isolated") is True or row.get("killed") for row in rows))
            }
            if accepted and item.seconds is None:
                item.seconds = _seconds_between(posed_at.get(item.step_id), event.get("ts"))
    for item in steps.values():
        item.commands = item.commands[-MAX_COMMANDS:]
    return steps


def criterion_evidence(events: List[dict], exercise: Exercise) -> Dict[str, List[StepEvidence]]:
    """The steps that count toward each rubric criterion, in exercise order."""
    steps = step_evidence(events, exercise)
    return {
        criterion["id"]: [steps[s.id] for s in exercise.steps if s.criterion_id == criterion["id"]]
        for criterion in exercise.rubric.get("criteria", [])
    }
