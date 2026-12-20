"""Exercise definitions.

An exercise file holds the steps a student sees, the instructor's rubric, and an
answer key. The loader keeps them apart on purpose: `Step` carries only what may
be shown to a student or sent to the tutor model, and `StepKey` carries what must
never be (expected answers, the terms that accept or refuse an answer, and the
terms that would give one away).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Union
import json
import re

PHASES = ("setup", "detect", "investigate", "defend", "verify")  # the Cyber track
IT_PHASES = ("setup", "diagnose", "fix", "verify", "document")
TRACK_PHASES = {"cyber": PHASES, "it": IT_PHASES}
PHASE_LABELS = {"setup": "Set up", "detect": "Detect", "investigate": "Investigate", "defend": "Defend", "verify": "Verify",
                "diagnose": "Diagnose", "fix": "Fix", "document": "Document"}
CHANGE_PHASES = ("defend", "verify", "fix")  # when a student may change the organisation's systems
RESPONSE_TYPES = ("fact", "explain", "action", "run")
MODES = ("graded", "practice")
TOOLS = ("siem", "response", "scan", "firewall", "edr", "mail", "pcap", "vuln", "attack", "timeline",
         "directory", "tickets", "netconfig", "backup", "patch", "mdm", "alerts", "agent", "apps",
         "payments")
DEFAULT_TOOLS = ("siem", "response")  # exercises written before there was a choice
NETWORK_TOOLS = ("scan", "firewall")
FLOW_CHECKS = ("exposure_closed", "needed_connections_kept")
MAX_REJECT_TERMS = 40  # per step
MAX_REJECT_TERM_CHARS = 80
# The part of the world file each tool reads, and the tool that can change what each state check looks at.
TOOL_SECTIONS = {"scan": "network", "firewall": "network", "edr": "edr", "mail": "mail", "pcap": "capture", "vuln": "vulns",
                 "attack": "attack", "timeline": "timeline", "directory": "directory", "tickets": "tickets",
                 "netconfig": "netconfig", "backup": "backup", "patch": "patch", "mdm": "mdm", "alerts": "alerts", "agent": "agents",
                 "apps": "apps", "payments": "payments"}
# The student's own record rather than the organisation's systems: open from the first step, not only from Defend or Fix.
NOTEBOOK_TOOLS = ("attack", "timeline", "tickets", "alerts")
CHECK_TOOLS = {
    "exposure_closed": "firewall", "needed_connections_kept": "firewall",
    "hosts_isolated": "edr", "hosts_kept_online": "edr", "processes_stopped": "edr",
    "senders_blocked": "mail", "senders_not_blocked": "mail", "messages_quarantined": "mail",
    "messages_not_quarantined": "mail",
    "findings_first": "vuln", "findings_not_first": "vuln", "findings_dismissed": "vuln", "findings_not_dismissed": "vuln",
    "findings_soon": "vuln",
    "observations_mapped": "attack", "tactics_mapped": "attack", "observations_not_attack": "attack",
    "observations_not_dismissed": "attack",
    "clocks_corrected": "timeline", "timeline_includes": "timeline", "timeline_excludes": "timeline", "timeline_order": "timeline",
    **{name: "directory" for name in ("dir_unlocked", "dir_enabled", "dir_disabled", "dir_password_reset", "dir_password_not_reset",
                                      "dir_must_change", "dir_unchanged", "dir_members", "dir_not_members", "dir_expiry",
                                      "dir_not_expired")},
    **{name: "tickets" for name in ("tickets_priority", "tickets_category", "tickets_assigned", "tickets_grouped", "tickets_resolved",
                                    "tickets_not_resolved", "tickets_noted", "tickets_replied", "tickets_not_replied")},
    **{name: "netconfig" for name in ("net_reaches", "net_resolves", "net_addressed", "net_keeps_address", "net_no_conflicts",
                                      "net_unchanged")},
    **{name: "backup" for name in ("backup_restored", "backup_in_place", "backup_not_overwritten", "backup_verified", "backup_protects", "backup_fresh",
                                   "backup_points_kept", "backup_jobs_unchanged")},
    **{name: "patch" for name in ("patch_installed", "patch_not_installed", "patch_not_removed", "patch_apps_working", "patch_no_restart_pending",
                                  "patch_not_restarted_at_work", "patch_approved", "patch_not_approved", "patch_ring", "patch_unchanged")},
    **{name: "mdm" for name in ("mdm_company_data_removed", "mdm_personal_data_kept", "mdm_wiped", "mdm_locked", "mdm_compliant",
                                "mdm_not_exempt", "mdm_profiles", "mdm_not_profiles", "mdm_records_kept", "mdm_unchanged")},
    **{name: "alerts" for name in ("alerts_decided", "alerts_not_closed", "alerts_not_escalated", "alerts_grouped", "alerts_reasoned",
                                   "rules_set", "rules_unchanged")},
    **{name: "agent" for name in ("calls_marked_outside", "calls_not_marked_outside", "agent_tools_revoked", "agent_tools_kept",
                                  "agent_approvals", "keys_rotated", "agent_own_account", "runs_preserved", "injection_contained",
                                  "agent_work_done")},
    **{name: "apps" for name in ("signins_marked_outside", "signins_not_marked_outside", "app_keys_removed", "app_keys_kept",
                                 "app_keys_replaced", "app_permissions_removed", "app_permissions_kept", "apps_restricted", "apps_on",
                                 "apps_off", "app_records_preserved", "app_attempts_stopped", "app_work_done")},
    **{name: "payments" for name in ("changes_grouped", "payments_safe", "payments_paid", "payees_restored", "payees_not_restored",
                                     "payees_locked", "payees_contacted", "payees_not_locked", "payees_reached")},
}


@dataclass(frozen=True)
class Step:
    id: str
    phase: str
    prompt: str
    objective: str
    response_type: str  # "fact" | "explain" | "action" | "run" (practice only: run a command to continue)
    criterion_id: Optional[str]
    teach: str = ""  # practice: the explanation shown above the prompt
    example_command: str = ""  # practice: a command the student types themselves


@dataclass(frozen=True)
class StepKey:
    expected_answer: str
    accept_terms: List[List[str]]
    leak_terms: List[Union[str, List[str]]]  # a string, or a list of words that must all appear
    state_check: Optional[dict]
    run_terms: List[List[str]] = field(default_factory=list)  # a run step needs a command with one term from every group
    feedback: str = ""  # practice: coaching line shown at once after a wrong answer
    reject_terms: List[str] = field(default_factory=list)  # an answer that holds any of these is not accepted


@dataclass(frozen=True)
class Exercise:
    id: str
    title: str
    track: str
    tool: str
    scenario_id: str
    world: str
    briefing: str
    steps: List[Step]
    rubric: dict
    answer_key: Dict[str, StepKey]
    mode: str = "graded"  # "graded" | "practice"
    prerequisite: Optional[str] = None  # id of the practice exercise to do first
    prerequisite_required: bool = False
    tools: List[str] = field(default_factory=lambda: list(DEFAULT_TOOLS))  # the consoles this exercise shows


def load_exercise(path: Path) -> Exercise:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    rubric = data.get("rubric") or {"criteria": []}
    criterion_ids = {c["id"] for c in rubric.get("criteria", [])}
    raw_key = data.get("answer_key") or {}
    mode = data.get("mode", "graded")
    if mode not in MODES:
        raise ValueError(f"{path.name}: unknown mode '{mode}'")

    track = data.get("track")
    if track not in TRACK_PHASES:
        raise ValueError(f"{path.name}: the track must be one of: {', '.join(TRACK_PHASES)}")

    steps: List[Step] = []
    seen = set()
    for raw in data.get("steps", []):
        step_id = raw["id"]
        if step_id in seen:
            raise ValueError(f"{path.name}: duplicate step id '{step_id}'")
        seen.add(step_id)
        if raw["phase"] not in TRACK_PHASES[track]:
            raise ValueError(f"{path.name}: step '{step_id}' has the phase '{raw['phase']}', which the {track} track "
                             f"does not have. Its phases are: {', '.join(TRACK_PHASES[track])}")
        if raw["response_type"] not in RESPONSE_TYPES:
            raise ValueError(f"{path.name}: step '{step_id}' has unknown response_type '{raw['response_type']}'")
        criterion = raw.get("criterion_id")
        if criterion is not None and criterion not in criterion_ids:
            raise ValueError(f"{path.name}: step '{step_id}' refers to rubric criterion '{criterion}', which does not exist")
        if step_id not in raw_key:
            raise ValueError(f"{path.name}: step '{step_id}' has no answer_key entry")
        if raw["response_type"] == "run":
            if mode != "practice":
                raise ValueError(f"{path.name}: step '{step_id}' is a run step, which is only allowed in a practice exercise")
            if not raw_key[step_id].get("run_terms"):
                raise ValueError(f"{path.name}: run step '{step_id}' needs run_terms")
        if isinstance(raw_key[step_id], dict) and not _reject_terms_ok(raw_key[step_id].get("reject_terms", [])):
            raise ValueError(f"{path.name}: step '{step_id}' has reject_terms that must be a list of at most {MAX_REJECT_TERMS} "
                             f"pieces of text, each with something in it and at most {MAX_REJECT_TERM_CHARS} characters long")
        steps.append(Step(
            step_id, raw["phase"], raw["prompt"], raw.get("objective", ""), raw["response_type"], criterion,
            teach=raw.get("teach", ""), example_command=raw.get("example_command", ""),
        ))
    if not steps:
        raise ValueError(f"{path.name}: exercise has no steps")

    tools = data.get("tools", list(DEFAULT_TOOLS))
    if (not isinstance(tools, list) or not tools or len(set(map(str, tools))) != len(tools)
            or any(tool not in TOOLS for tool in tools)):
        raise ValueError(f"{path.name}: tools must be a list, without repeats, from: {', '.join(TOOLS)}")

    required = data.get("prerequisite_required", False)
    if not isinstance(required, bool):
        raise ValueError(f"{path.name}: prerequisite_required must be true or false")

    answer_key = {
        step.id: StepKey(
            expected_answer=raw_key[step.id].get("expected_answer", ""),
            accept_terms=[list(group) for group in raw_key[step.id].get("accept_terms", [])],
            leak_terms=list(raw_key[step.id].get("leak_terms", [])),
            state_check=raw_key[step.id].get("state_check"),
            run_terms=[list(group) for group in raw_key[step.id].get("run_terms", [])],
            feedback=raw_key[step.id].get("feedback", ""),
            reject_terms=list(raw_key[step.id].get("reject_terms", [])),
        )
        for step in steps
    }
    return Exercise(
        id=data["id"],
        title=data["title"],
        track=data["track"],
        tool=data["tool"],
        scenario_id=data["scenario_id"],
        world=data["world"],
        briefing=data.get("briefing", ""),
        steps=steps,
        rubric=rubric,
        answer_key=answer_key,
        mode=mode,
        prerequisite=data.get("prerequisite") or None,
        prerequisite_required=required,
        tools=list(tools),
    )


def phases_used(exercise: Exercise) -> tuple:
    """The phases this exercise has, in its track's order. An IT exercise may have no Fix phase."""
    used = {step.phase for step in exercise.steps}
    return tuple(phase for phase in TRACK_PHASES[exercise.track] if phase in used)


def has_change_phase(exercise: Exercise) -> bool:
    """Whether the exercise has a Defend or a Fix phase: without one, the organisation's systems are never the student's to change."""
    return any(phase in ("defend", "fix") for phase in phases_used(exercise))


def exercise_fits_world(exercise: Exercise, world) -> Optional[str]:
    """A plain reason why this exercise cannot run on this world, or None when it can."""
    from core.lab.world import valid_flow

    needs_network = any(tool in NETWORK_TOOLS for tool in exercise.tools)
    if needs_network and world.network is None:
        return f"exercise '{exercise.id}' uses the scanner or the firewall, but its world has no network section"
    for tool in exercise.tools:
        section = TOOL_SECTIONS.get(tool)
        if section and getattr(world, section, None) is None:
            return f"exercise '{exercise.id}' uses the {tool} console, but its world has no {section} section"
    for step in exercise.steps:
        check = exercise.answer_key[step.id].state_check or {}
        if not isinstance(check, dict):
            return f"exercise '{exercise.id}', step {step.id}: the state check must be a set of named checks"
        for name, value in check.items():
            tool = CHECK_TOOLS.get(name)
            if tool is None:
                continue
            if tool not in exercise.tools:
                return (f"exercise '{exercise.id}', step {step.id}: the check '{name}' needs the {tool} console, "
                        "which the exercise does not list in its tools")
            if name not in FLOW_CHECKS and not getattr(world, TOOL_SECTIONS[tool]).valid_check(name, value):
                return (f"exercise '{exercise.id}', step {step.id}: the check '{name}' must be a list that names "
                        "only things its world has")
        for name in FLOW_CHECKS:
            if name not in check:
                continue
            flows = check[name]
            if world.network is None or not isinstance(flows, list) or not flows or not all(valid_flow(f) for f in flows):
                return (f"exercise '{exercise.id}', step {step.id}: every '{name}' entry must be "
                        "[tcp or udp, source address, destination address, port], on a world with a network")
    return None


def list_exercises(exercise_dir: Path) -> List[Exercise]:
    exercise_dir = Path(exercise_dir)
    if not exercise_dir.is_dir():
        return []
    return [load_exercise(p) for p in sorted(exercise_dir.glob("*.json"))]


def _reject_terms_ok(value) -> bool:
    return (isinstance(value, list) and len(value) <= MAX_REJECT_TERMS
            and all(isinstance(term, str) and term.strip() and len(term) <= MAX_REJECT_TERM_CHARS for term in value))


def answer_matches(answer: str, key: StepKey) -> bool:
    """True when the answer contains at least one term from every accept group, and no term the key refuses."""
    text = (answer or "").lower()
    if not all(any(_term_in(term.lower(), text) for term in group) for group in key.accept_terms):
        return False
    return not any(_term_in(term.lower(), text) for term in key.reject_terms)


def _term_in(term: str, text: str) -> bool:
    """Whether the answer holds the term. A bare number must stand alone: 13 is not found inside 203.0.113.61 or 130."""
    if not term.isdigit():
        if term[:1].isdigit() or term[-1:].isdigit():  # 192.168.10.1 is not found inside 192.168.10.12, nor n-12 inside n-120
            pattern = ("(?<![\\d.])" if term[:1].isdigit() else "") + re.escape(term) + ("(?!\\d)" if term[-1:].isdigit() else "")
            return re.search(pattern, text) is not None
        return term in text
    return re.search(rf"(?<!\d)(?<!\d\.){re.escape(term)}(?!\d)(?!\.\d)", text) is not None


def command_matches(command: str, key: StepKey) -> bool:
    """True when the command contains at least one term from every run_terms group.

    Spacing and case are ignored on both sides, so a term can name a whole pipe
    stage ("|statscountbyindex") and still match however the student spaced it.
    """
    if not key.run_terms:
        return False
    text = _squash(command)
    return all(any(_squash(term) in text for term in group) for group in key.run_terms)


def _squash(text: str) -> str:
    return "".join((text or "").lower().split())
