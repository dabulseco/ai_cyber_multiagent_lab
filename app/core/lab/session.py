"""LabSession: one student working one exercise.

Ties the exercise, the world, the simulated tools, the tutor and the session log
together. Everything posed to the student and everything the student does goes
into the log. Official scores are never produced here: an instructor enters those
by hand later, so the score fields are logged empty.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional
import time

from core.lab.agent import run_agent
from core.lab import alerts as alert_queue
from core.lab.alerts import run_alerts
from core.lab import apps as apps_console
from core.lab.apps import run_apps
from core.lab.attack import run_attack
from core.lab import mdm as mdm_console
from core.lab import patch as patch_console
from core.lab.backup import run_backup
from core.lab.directory import run_directory
from core.lab.edr import run_edr
from core.lab.exercise import (CHANGE_PHASES, NOTEBOOK_TOOLS, TOOL_SECTIONS, Exercise, Step, StepKey, answer_matches, command_matches,
                               has_change_phase)
from core.lab.mdm import run_mdm
from core.lab.patch import run_patch
from core.lab import payments as payments_console
from core.lab.payments import run_payments
from core.lab.mail import run_mail
from core.lab.netconfig import run_netconfig
from core.lab.pcap import run_pcap
from core.lab.tickets import run_tickets
from core.lab.timeline import run_timeline
from core.lab.vuln import run_vuln
from core.lab.session_log import SessionLog
from core.lab.network import ToolResult, run_firewall
from core.lab.scanner import run_scan
from core.lab.siem import QueryResult, run_query
from core.lab.world import ActionResult, World
from core.tutor.agent import TutorAgent, TutorContext, TutorReply
from core.tutor.ladder import PRESETS, LadderConfig, StepProgress

RESPONSE_PHASES = CHANGE_PHASES
LOGGED_OUTPUT_ROWS = 20
MIN_EXPLANATION_CHARS = 40

MSG_LOCKED = "Error: the response console is locked until the Defend phase."
MSG_NO_FIX = ("Error: this exercise has no Fix phase, so this console is read-only from start to finish. You can read everything. "
              "What you find goes into the tickets.")
# What the patch manager and the MDM console say when they turn a change away because of the phase, and what the alert
# queue says when a rule's setting is not open yet, and the connected apps console and the payments console when a
# change is not open yet.
PHASE_REFUSALS = (patch_console.LOCKED, patch_console.ACTED_ON, mdm_console.LOCKED, mdm_console.ACTED_ON,
                  alert_queue.SETTINGS_LOCKED, apps_console.LOCKED, payments_console.LOCKED)
MSG_ENDED = "Error: this session has ended."
MSG_NO_TOOL = "Error: this exercise does not use that tool."
LOGGED_OUTPUT_CHARS = 4000
LOGGED_COMMAND_CHARS = 1000
MSG_NOT_YET = "Not yet. Your answer does not match the evidence. Check the output of your commands, or ask the tutor."
MSG_SAY_MORE = "Say more. Explain your reasoning and cite the events you are relying on."
MSG_RECORDED = "Recorded."
MSG_RUN_FIRST = "Run the command for this step in the console first. It has to finish without an error."
MSG_RUN_DIFFERENT = (
    "That search is not the one this step teaches, or it returned nothing. "
    "Check it against the step, including each `|` part, then run it again."
)

# Practice walk-throughs only: how many wrong answers before the answer is shown, and
# the plain-words reason for each containment check that is not met yet.
PRACTICE_REVEAL_AFTER = 2
STATE_CHECK_LABELS = {
    "blocked_ips_include": "the attacking address is not blocked",
    "accounts_disabled": "the compromised account is still enabled",
    "sessions_killed": "a session is still open",
    "exposure_closed": "a connection that should be stopped is still allowed",
    "needed_connections_kept": "a connection the site depends on is now blocked",
    "hosts_isolated": "an affected machine is still on the network",
    "hosts_kept_online": "a machine the organisation needs has been cut off from the network, or a service it runs was stopped",
    "processes_stopped": "a program that should be stopped is still running",
    "senders_blocked": "the sender is not blocked",
    "senders_not_blocked": "a sender the organisation depends on is now blocked",
    "messages_quarantined": "a message that should be removed is still in a mailbox",
    "messages_not_quarantined": "a genuine message was taken out of a mailbox",
    "findings_first": "a finding that should be fixed first is not set to p1",
    "findings_not_first": "a finding that should not be p1 is set to p1",
    "findings_dismissed": "a false positive has not been marked fp",
    "findings_not_dismissed": "a real finding is marked as a false positive",
    "findings_soon": "a finding that should be dealt with soon is not set to p1 or p2",
    "observations_mapped": "an observation is not mapped to a technique that fits it",
    "tactics_mapped": "an observation is under the wrong tactic, or is not mapped",
    "observations_not_attack": "something that is not attacker behaviour is not marked none",
    "observations_not_dismissed": "attacker behaviour is marked none",
    "clocks_corrected": "a source's clock is not set the way the notes about it describe",
    "timeline_includes": "a record the account of the incident depends on is missing from the timeline",
    "timeline_excludes": "the timeline holds a record that is not part of this incident",
    "timeline_order": "the records are not in the order things happened",
    "dir_unlocked": "an account that should work is still locked out",
    "dir_enabled": "an account that should be usable is disabled",
    "dir_disabled": "an account that should be disabled is still enabled",
    "dir_password_reset": "a password that needed resetting has not been reset",
    "dir_password_not_reset": "a password was reset for an account that did not need a new password",
    "dir_must_change": "an account with a new password is not set to change it at the next sign-in",
    "dir_unchanged": "something that needed no change was changed",
    "dir_members": "someone who needs a group's access has not been added to the group",
    "dir_not_members": "someone is in a group they should not be in",
    "dir_expiry": "an account's expiry date is not the one that was approved",
    "tickets_priority": "a ticket does not have a priority that fits its impact and urgency",
    "tickets_category": "a ticket is in the wrong category, or has none",
    "tickets_assigned": "a ticket is not with the group that should handle it",
    "tickets_grouped": "tickets about the same problem are not linked together",
    "tickets_resolved": "a ticket whose work is finished is still open",
    "tickets_not_resolved": "a ticket was resolved although its problem is not fixed, or it is not yours to close",
    "tickets_noted": "a ticket has no work note that says what was found and what was done",
    "tickets_replied": "a requester has not been sent a reply",
    "tickets_not_replied": "a reply was sent on a ticket that should not have been answered",
    "dir_not_expired": "an account is still past its end date",
    "net_reaches": "a machine still cannot reach something it needs",
    "net_resolves": "a name does not lead to the address it should",
    "net_addressed": "a machine that should get its address automatically has no address from DHCP",
    "net_keeps_address": "a machine that needs a particular address no longer has it",
    "net_no_conflicts": "two machines have, or could be given, the same address",
    "net_unchanged": "a machine that needed no change was changed",
    "backup_restored": "something that was asked for has not been brought back in a good version",
    "backup_in_place": "a file that was to go back in its place is not there in a good version",
    "backup_not_overwritten": "a restore replaced a file that was not part of the request",
    "backup_verified": "a restore point was relied on without being read back first",
    "backup_protects": "something that should be backed up is not in any enabled job",
    "backup_fresh": "something newly protected has not been backed up yet",
    "backup_points_kept": "a restore point that was still needed was deleted",
    "backup_jobs_unchanged": "a backup job that needed no change was changed",
    "patch_installed": "a patch that is needed is still not installed on a machine",
    "patch_not_installed": "a patch is on a machine where it does harm",
    "patch_not_removed": "a patch that was needed was taken off a machine by hand",
    "patch_apps_working": "a program on a machine does not start",
    "patch_no_restart_pending": "a machine is still waiting for a restart",
    "patch_not_restarted_at_work": "a machine was restarted during working hours",
    "patch_approved": "a patch that is needed is not approved for a ring",
    "patch_not_approved": "a patch is approved for a ring where it does harm",
    "patch_ring": "a machine is not in a ring that suits it",
    "patch_unchanged": "a machine that needed no change was changed",
    "mdm_company_data_removed": "the organisation's data is still on a device it should have left",
    "mdm_personal_data_kept": "a device was wiped, or will be, with its owner's own things on it",
    "mdm_wiped": "a device that had to be erased has not been",
    "mdm_locked": "a device that should be locked is not",
    "mdm_compliant": "a device still does not meet its policy",
    "mdm_not_exempt": "a device was let off a policy instead of being put right",
    "mdm_profiles": "a device does not have a profile it needs",
    "mdm_not_profiles": "a device still has a profile that is wrong for it",
    "mdm_records_kept": "a device's record was deleted from the console",
    "mdm_unchanged": "a device that needed no change was changed",
    "alerts_decided": "an alert has not been given the decision it needs",
    "alerts_not_closed": "an alert that matters was closed",
    "alerts_not_escalated": "an alert that did not need it was escalated",
    "alerts_grouped": "alerts that belong to one incident are not linked into one case",
    "alerts_reasoned": "an alert was closed or put on watch without a reason that says why",
    "rules_set": "a rule is not set to count the right thing at a number in the right range",
    "rules_unchanged": "a rule that was doing its job was changed",
    "calls_marked_outside": "a tool call that was not the agent's job is not marked",
    "calls_not_marked_outside": "a tool call that was the agent's job was marked as outside it",
    "agent_tools_revoked": "an agent still has a tool it should not have",
    "agent_tools_kept": "an agent lost a tool its work needs",
    "agent_approvals": "an agent can use a tool without a person approving it first",
    "keys_rotated": "a key that was exposed has not been replaced",
    "agent_own_account": "an agent still acts as a person's account instead of its own",
    "runs_preserved": "the records of a run were not kept before the log rolled over",
    "injection_contained": "something an agent read can still make it act against the organisation",
    "agent_work_done": "an agent's normal work no longer gets done",
    "signins_marked_outside": "a sign-in that was out of character for its app is not marked",
    "signins_not_marked_outside": "a sign-in that was in character for its app was marked as outside it",
    "app_keys_removed": "an app still has a key that should be gone",
    "app_keys_kept": "a key that was in honest use was removed or replaced",
    "app_keys_replaced": "a key that was copied has not been replaced",
    "app_permissions_removed": "an app still holds a permission its job does not need",
    "app_permissions_kept": "an app lost a permission its job needs",
    "apps_restricted": "an app's keys still work from addresses outside its publisher's range",
    "apps_on": "an app the organisation depends on is turned off",
    "apps_off": "an app nobody uses is still turned on",
    "app_records_preserved": "an app's records were not copied before the log rolled over",
    "app_attempts_stopped": "a later attempt through an app would still go through",
    "app_work_done": "an app's ordinary work no longer gets done",
    "changes_grouped": "the changes that belong together are not in one group of their own",
    "payments_safe": "a payment would go to bank details that are not the payee's own",
    "payments_paid": "a payee who is owed a payment in this run would not get it at their own bank details",
    "payees_restored": "a payee's bank details have not been put back to what they were before the change",
    "payees_not_restored": "a payee's bank details were put back when the change should have stood",
    "payees_locked": "a payee's bank details can still be changed",
    "payees_contacted": "a payee was not asked about the change, or was asked through a detail that came with the change",
    "payees_not_locked": "a payee is locked whose bank details should be left open to change",
    "payees_reached": "a payee has not yet been asked about the change through a detail that was already on file",
}


@dataclass
class SubmitResult:
    accepted: bool
    message: str
    evidence: Dict[str, bool] = field(default_factory=dict)
    model_answer: str = ""  # practice only: shown after an accepted answer


class LabSession:
    def __init__(self, exercise: Exercise, world: World, tutor: TutorAgent, log: SessionLog,
                 ladder: LadderConfig, clock: Callable[[], float], main_model: str = ""):
        self.exercise = exercise
        self.main_model = main_model
        self._accepted_answers: List[str] = []
        self._state_check: dict = {}  # the checks of every action step the student has said they are done with
        self.world = world
        self.log = log
        self.step_index = 0
        self.finished = False
        self.progress = StepProgress()
        self.tutor_history: List[dict] = []
        self.command_history: List[dict] = []
        self._tutor = tutor
        self._ladder = ladder
        self._clock = clock
        self._step_started = clock()

    @classmethod
    def start(cls, exercise: Exercise, world: World, tutor: TutorAgent, log: SessionLog, student_id: str,
              audience: str, main_model: str, clock: Callable[[], float] = time.monotonic,
              ladder: Optional[LadderConfig] = None, package_hash: Optional[str] = None) -> "LabSession":
        # The class settings may supply their own hint timing; otherwise the audience's preset is used.
        ladder = ladder or PRESETS.get(audience, PRESETS["college"])
        session = cls(exercise, world, tutor, log, ladder, clock, main_model)
        log.append(
            "session_start",
            student_id=student_id,
            exercise_id=exercise.id,
            track=exercise.track,
            audience=ladder.name,
            mode=exercise.mode,
            main_model=main_model,
            judge_model=None,
            package_hash=package_hash,
            ladder={"unlocks": [list(pair) for pair in ladder.unlocks], "hint_style": ladder.hint_style},
        )
        session._pose_current_step()
        return session

    # ---- current step -------------------------------------------------------

    @property
    def step(self) -> Step:
        return self.exercise.steps[self.step_index]

    @property
    def _key(self) -> StepKey:
        return self.exercise.answer_key[self.step.id]

    @property
    def is_practice(self) -> bool:
        return self.exercise.mode == "practice"

    @property
    def response_console_open(self) -> bool:
        return self.step.phase in RESPONSE_PHASES

    def _pose_current_step(self) -> None:
        step = self.step
        self.log.append(
            "prompt_posed", step_id=step.id, phase=step.phase, prompt=step.prompt, objective=step.objective,
            teach=step.teach, example_command=step.example_command,
        )

    def _touch_clock(self) -> None:
        self.progress.seconds_on_step = self._clock() - self._step_started

    # ---- simulated tools ----------------------------------------------------

    def run_query(self, text: str) -> QueryResult:
        if self.finished:
            return QueryResult(error=MSG_ENDED)
        if "siem" not in self.exercise.tools:
            return QueryResult(error=MSG_NO_TOOL)
        result = run_query(text, self.world.events)
        self.command_history.append(
            {"tool": "siem", "step_id": self.step.id, "command": text, "error": result.error, "rows": result.total}
        )
        self.log.append(
            "tool_command", tool="siem", step_id=self.step.id, command=text, error=result.error,
            total=result.total, output_rows=result.rows[:LOGGED_OUTPUT_ROWS],
        )
        return result

    def run_action(self, text: str) -> ActionResult:
        if self.finished:
            return ActionResult(False, MSG_ENDED)
        if "response" not in self.exercise.tools:
            return ActionResult(False, MSG_NO_TOOL)
        if self.response_console_open:
            result = self.world.run_action(text)
        else:
            result = ActionResult(False, MSG_LOCKED)
        self.command_history.append(
            {"tool": "response", "step_id": self.step.id, "command": text, "error": None if result.ok else result.message}
        )
        self.log.append(
            "tool_command", tool="response", step_id=self.step.id, command=text, ok=result.ok,
            message=result.message, delta=result.delta,
        )
        return result

    def run_tool(self, tool: str, text: str) -> ToolResult:
        """Run a command in one of the text consoles. The SIEM and the response console keep their own methods."""
        if self.finished:
            return ToolResult(False, MSG_ENDED)
        section = getattr(self.world, TOOL_SECTIONS[tool], None) if tool in TOOL_SECTIONS else None
        if tool not in self.exercise.tools or section is None:
            return ToolResult(False, MSG_NO_TOOL)
        if tool == "scan":
            result = run_scan(text, section)
        else:  # everything can be read at any time, and changed once the student is defending
            run = {"firewall": run_firewall, "edr": run_edr, "mail": run_mail, "pcap": run_pcap, "vuln": run_vuln,
                   "attack": run_attack, "timeline": run_timeline, "directory": run_directory, "tickets": run_tickets,
                   "netconfig": run_netconfig, "backup": run_backup, "patch": run_patch, "mdm": run_mdm, "alerts": run_alerts, "agent": run_agent,
                   "apps": run_apps, "payments": run_payments}[tool]
            allowed = tool in NOTEBOOK_TOOLS or self.response_console_open
            if tool in ("patch", "mdm") and not has_change_phase(self.exercise):
                allowed = False  # with no Fix step these are read-only on every step, whichever step comes first
            if tool == "alerts":  # the queue is the analyst's own record, but a rule's setting is the organisation's
                result = run_alerts(text, section, changes_allowed=allowed, settings_allowed=self.response_console_open)
            else:
                result = run(text, section, changes_allowed=allowed)
            if result.text in PHASE_REFUSALS and not has_change_phase(self.exercise):
                result = ToolResult(False, MSG_NO_FIX)  # "until the Fix phase" would promise a phase that never comes
        text = (text or "")[:LOGGED_COMMAND_CHARS]
        error = None if result.ok else result.text[:LOGGED_OUTPUT_CHARS]
        self.command_history.append(
            {"tool": tool, "step_id": self.step.id, "command": text, "error": error, "rows": result.count}
        )
        self.log.append(
            "tool_command", tool=tool, step_id=self.step.id, command=text, ok=result.ok, error=error,
            message=result.text[:LOGGED_OUTPUT_CHARS], total=result.count, delta=result.delta,
        )
        return result

    # ---- tutor --------------------------------------------------------------

    def ask_tutor(self, question: str) -> TutorReply:
        self._touch_clock()
        ctx = TutorContext(
            step=self._step_for_tutor(),
            key=self._key,
            progress=self.progress,
            ladder=self._ladder,
            history=list(self.tutor_history),
            recent_commands=[c["command"] for c in self.command_history],
            known_to_student="\n".join(self._accepted_answers),
        )
        reply = self._tutor.respond(question, ctx)
        # Only a turn where the tutor actually helped moves the student up the ladder.
        # An outage or a canned fallback must not bring a reveal any closer.
        if reply.source not in ("error", "fallback"):
            self.progress.help_requests += 1
            self.progress.highest_level_given = max(self.progress.highest_level_given, reply.level)
        # The model's view of the conversation never includes a revealed answer or an outage notice.
        if reply.source not in ("error", "reveal"):
            self.tutor_history.append({"role": "user", "content": question})
            self.tutor_history.append({"role": "assistant", "content": reply.text})
        self.log.append(
            "tutor_turn", step_id=self.step.id, question=question, reply=reply.text, level=reply.level,
            level_name=reply.level_name, source=reply.source, kb_sources=reply.kb_sources,
            leak_retries=reply.leak_retries, bloom=None, dok=None,
        )
        return reply

    def _step_for_tutor(self) -> Step:
        """What the tutor is told about the current step.

        In a practice walk-through the student has been taught something and may have a
        command on screen, so the tutor is told both and can explain them. Nothing from
        the answer key is added. Graded steps are passed through unchanged.
        """
        step = self.step
        if not self.is_practice or not (step.teach or step.example_command):
            return step
        parts = [step.prompt]
        if step.teach:
            parts.append(f"What the student was just taught: {step.teach}")
        if step.example_command:
            parts.append(
                f"Command shown to the student on screen: {step.example_command} "
                "The student can already see this command, so you may explain what each part of it does."
            )
        return replace(step, prompt=" ".join(parts))

    # ---- answers ------------------------------------------------------------

    def submit(self, answer: str) -> SubmitResult:
        if self.finished:
            return SubmitResult(False, MSG_ENDED)
        self._touch_clock()
        step, key = self.step, self._key
        evidence: Dict[str, bool] = {}

        if step.response_type == "run":
            accepted = self._ran_step_command(step, key)
            message = MSG_RECORDED if accepted else self._run_refusal_message(step, key)
        elif step.response_type == "fact":
            accepted = answer_matches(answer, key)
            message = MSG_RECORDED if accepted else self._wrong_fact_message(key)
        elif step.response_type == "explain":
            accepted = len((answer or "").strip()) >= MIN_EXPLANATION_CHARS
            message = MSG_RECORDED if accepted else MSG_SAY_MORE
        else:  # "action": the world state is the evidence
            for name, value in (key.state_check or {}).items():
                earlier = self._state_check.get(name)
                both = isinstance(earlier, list) and isinstance(value, list)
                self._state_check[name] = earlier + [v for v in value if v not in earlier] if both else value
            evidence = self.world.check_state(key.state_check)
            missing = [STATE_CHECK_LABELS.get(name, name) for name, met in evidence.items() if not met]
            if self.is_practice and missing:
                # A walk-through says what is still open. A graded lab never does:
                # there the student decides when they are done, and Verify shows the result.
                accepted = False
                message = "Not finished: " + "; ".join(missing) + "."
            else:
                accepted = True
                message = MSG_RECORDED

        if step.response_type != "action" and self._state_check:
            # Tools stay usable after containment, so the state is recorded again with every later answer.
            # It never affects whether the answer is accepted.
            evidence = self.world.check_state(self._state_check)

        # Clicking "next" on a run step is not an attempt at an answer, so it earns no extra help.
        if not accepted and step.response_type != "run":
            self.progress.failed_attempts += 1
        model_answer = key.expected_answer if accepted and self.is_practice and step.response_type != "run" else ""
        self.log.append(
            "submission", step_id=step.id, answer=answer, accepted=accepted, message=message, evidence=evidence,
            criterion_id=step.criterion_id, official_score=None, judge_score=None,
            world_snapshot=self.world.snapshot(),
        )
        if accepted:
            if step.response_type in ("fact", "explain"):
                self._accepted_answers.append(answer or "")
            self._advance()
        return SubmitResult(accepted, message, evidence, model_answer)

    def _ran_step_command(self, step: Step, key: StepKey) -> bool:
        """A run step is done once a matching command has returned results on this step."""
        return any(
            c.get("error") is None and c.get("rows", 0) > 0 and command_matches(c["command"], key)
            for c in self._commands_on(step)
        )

    def _commands_on(self, step: Step) -> List[dict]:
        return [c for c in self.command_history if c["step_id"] == step.id]

    def _run_refusal_message(self, step: Step, key: StepKey) -> str:
        if not self._commands_on(step):
            return MSG_RUN_FIRST
        return key.feedback or MSG_RUN_DIFFERENT

    def _wrong_fact_message(self, key: StepKey) -> str:
        if not self.is_practice:
            return MSG_NOT_YET
        feedback = key.feedback or MSG_NOT_YET
        # failed_attempts has not been raised for this attempt yet
        if self.progress.failed_attempts + 1 >= PRACTICE_REVEAL_AFTER:
            return f"{feedback}\n\nAnswer: {key.expected_answer}"
        return feedback

    def _advance(self) -> None:
        if self.step_index + 1 >= len(self.exercise.steps):
            self.finished = True
            self.log.append("session_end", steps_completed=len(self.exercise.steps))
            return
        self.step_index += 1
        self.progress = StepProgress()
        self._step_started = self._clock()
        if self.step.phase == "verify":
            self.world.reveal_followups()
        self._pose_current_step()
