"""Hands-On Lab page: a student works one exercise with simulated tools and a Socratic tutor.

This page only draws the screen. The rules live in core/lab (tools, session, log)
and core/tutor (the tutor). Nothing from the answer key, the rubric or the
instructor's evidence checks is ever shown here.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import pandas as pd
import streamlit as st

from core.lab.exercise import CHANGE_PHASES, PHASE_LABELS, has_change_phase, list_exercises, phases_used
from core.lab.privacy import FIRST_LINE, privacy_notice
from core.lab.session import LabSession
from core.lab.session_log import SessionLog, completed_exercise_ids, export_bundle, find_sessions
from core.lab.student_id import id_problem, may_be_a_name
from core.lab.world import World
from core.model_choice import is_cloud_model
from core.package.kb import load_package_bytes
from core.textsafe import plain
from core.package.settings import ladder_for, load_settings, visible_exercises
from core.ollama_client import OLLAMA_URL, chat
from core.tutor.agent import TutorAgent
from core.tutor.retrieval import make_search_fn

AUDIENCES = {"College": "college", "High school": "high_school"}
DONE_LABELS = {"defend": "I'm done containing", "fix": "I'm done fixing", "document": "I'm done documenting"}
DONE_LABEL = "I'm done with this step"
CLOSED_NOTE = "Your changes have taken effect. This console is now read-only."
NO_FIX_NOTE = "This exercise has no Fix phase: the console is read-only."
SOURCE_LABELS = {
    "instructor_kb": "from instructor material",
    "model": "from the model",
    "reveal": "full answer",
    "fallback": "standard prompt",
    "error": "tutor unavailable",
}
PRIVACY_NOTE = FIRST_LINE
NOT_MY_NAME = "This is the ID my instructor gave me. It is not my name."
READ_IT = "I have read what is saved and who reads it."
CLOUD_WARNING = "This model runs off this device. Your questions to the tutor will leave this computer."
CLOUD_BLOCKED = "Your instructor has turned off models that run off this device. Choose a different model in the sidebar."
AUDIENCE_LABELS = {"college": "College", "high_school": "High school"}
PRACTICE_NOTE = "Practice walk-through. Not graded. Your instructor can see that you completed it."
STATE_KEYS = (
    "lab_session", "lab_chat", "lab_last_query", "lab_last_action", "lab_last_scan", "lab_last_firewall",
    "lab_last_edr", "lab_last_mail", "lab_last_pcap", "lab_last_vuln", "lab_last_attack", "lab_last_timeline",
    "lab_last_directory", "lab_last_tickets", "lab_last_netconfig", "lab_last_backup", "lab_last_patch",
    "lab_last_mdm", "lab_last_alerts", "lab_last_agent", "lab_last_apps", "lab_last_payments", "lab_feedback",
    "lab_model_answer",
)
# The consoles that print plain text: heading, hint, prompt and button for each.
TEXT_CONSOLES = {
    "scan": (
        "Network scanner",
        "Runs `nmap` from the machine named on the first line of the output. "
        "Example: `nmap -Pn -p 1-1024 10.1.2.3`. Type `nmap -h` for the options.",
        "scan>", "Run scan",
    ),
    "firewall": (
        "Firewall console",
        "Type `help` to list the commands. You can read and test the rules at any time.",
        "firewall>", "Run firewall command",
    ),
    "edr": (
        "EDR console",
        "Shows what the agent on each machine has seen. Type `help` to list the commands. "
        "Start with `show hosts` and `show alerts`.",
        "edr>", "Run EDR command",
    ),
    "mail": (
        "Mail console",
        "Type `help` to list the commands. `list` shows the messages; `headers` and `analyze` show what a mail "
        "program hides.",
        "mail>", "Run mail command",
    ),
    "pcap": (
        "Packet viewer",
        "A capture of network traffic. Start with `summary` and `conversations`. Filter with `packets <filter>`, for example "
        "`packets ip.addr == 10.1.2.3 && tls`. Type `help` for the filter fields.",
        "packets>", "Run packet command",
    ),
    "vuln": (
        "Vulnerability report",
        "The results of a vulnerability scan. Type `help` to list the commands. Start with `show assets` and `show findings`.",
        "report>", "Run report command",
    ),
    "attack": (
        "ATT&CK mapping board",
        "What was seen during the incident, and a catalogue of attacker techniques to map it to. Start with "
        "`show observations` and `show tactics`. Type `help` to list the commands. You can map until the Verify step begins.",
        "board>", "Run board command",
    ),
    "timeline": (
        "Timeline builder",
        "Records from several sources whose clocks do not agree. Start with `show sources`. Type `help` to list the "
        "commands. You can build the timeline until the Verify step begins.",
        "timeline>", "Run timeline command",
    ),
    "tickets": (
        "Ticket queue",
        "The help desk's tickets, support groups and knowledge articles. Start with `show queue` and `show kb`. Type `help` to "
        "list the commands. Notes, replies and resolving are open to the end; priority, category, group and links until the "
        "Verify step begins.",
        "tickets>", "Run ticket command",
    ),
    "directory": (
        "Directory console",
        "Accounts, computers and groups, read and changed with a set of the Active Directory PowerShell commands. Type `help` "
        "to list them. Example: `Get-ADUser j.smith -Properties *`.",
        "PS>", "Run directory command",
    ),
    "netconfig": (
        "Network configuration console",
        "The organisation's networks, machines, DHCP scopes and DNS records. Type `help` to list the commands. Run a Windows tool "
        "on a machine with `on <host>`, for example `on PC-07 ipconfig /all` or `on PC-07 ping 10.1.20.15`.",
        "net>", "Run network command",
    ),
    "backup": (
        "Backup console",
        "The backup jobs, their runs, and the restore points with the files each one holds. Type `help` to list the commands. "
        "Start with `show jobs` and `show points`. `find <text>` shows every copy of a file.",
        "backup>", "Run backup command",
    ),
    "patch": (
        "Patch manager",
        "The machines, the rings they are patched in, the patches, and the history of every install. Type `help` to list the "
        "commands. Start with `show rings` and `show compliance`. `show patch <id>` shows what a patch needs and the vendor's notes.",
        "patch>", "Run patch command",
    ),
    "mdm": (
        "Device management console",
        "The phones, tablets and laptops enrolled with the organisation, the policies they must meet and the profiles that set "
        "them up. Type `help` to list the commands. Start with `show devices`. `show compliance <device>` shows each rule a device fails.",
        "mdm>", "Run device command",
    ),
    "alerts": (
        "Alert queue",
        "The alerts the detection rules raised. Start with `show queue` and `show rules`. Type `help` for the commands. "
        "Severity is the rule's opinion. You can change a decision until the Verify step begins.",
        "alerts>", "Run alert command",
    ),
    "agent": (
        "AI agent console",
        "The organisation's AI agents: the account each acts as, its tools, its keys, and a log of every tool call. Start with "
        "`show agents` and `show runs`. Type `help` for the commands. You can mark calls at any time; settings open in the "
        "Defend phase.",
        "agent>", "Run agent command",
    ),
    "apps": (
        "Connected apps console",
        "The outside apps the organisation has let in: who approved each, its permissions, its keys, where it signs in from and "
        "what it did. Start with `show apps` and `show signins <app>`. Type `help` for the commands. You can mark sign-ins at "
        "any time; changes to apps open in the Defend phase.",
        "apps>", "Run apps command",
    ),
    "payments": (
        "Payments console",
        "The payee side of the payment system: who is paid, the bank details on file and every change to them, and the "
        "payments waiting for the next run. Start with `show payees` and `show changes`. Type `help` for the commands. You can "
        "link changes and write notes at any time; holding a payment and changes to payees open in the Defend phase.",
        "payments>", "Run payments command",
    ),
}
# Added to the alert queue's hint only when the world says which rules can be tuned.
TUNING_HINT = ("Some rules here can be tuned. `show history <rule>` lists a rule's past events, and `try rule` tests a setting "
               "against them without changing anything. `set rule` opens in the Defend phase.")
LOCKED_NOTES = {
    "firewall": "The rules are read-only until the Defend phase.",
    "edr": "Isolating machines and killing processes are locked until the Defend phase.",
    "mail": "Blocking senders and quarantining messages are locked until the Defend phase.",
    "vuln": "Triage is locked until the Defend phase.",
    "directory": "Changes to accounts and groups are locked until the Fix phase.",
    "netconfig": "Changes to DHCP, DNS and machine settings are locked until the Fix phase.",
    "backup": "Restores and changes to jobs are locked until the Fix phase.",
    "patch": "Approvals, installs, moves and restarts are locked until the Fix phase.",
    "mdm": "Actions on devices, profiles and exemptions are locked until the Fix phase.",
}


def _reset_state() -> None:
    for key in STATE_KEYS:
        st.session_state.pop(key, None)


def _recover_earlier_sessions(log_dir: Path, export_dir: Path) -> None:
    """After a refresh or restart the on-screen session is gone, but its file is not."""
    with st.expander("Lost your place? Download an earlier session file"):
        st.caption(
            "If the page was refreshed or the app restarted, the work you did is still saved. "
            "Enter your student ID to download it and turn it in."
        )
        student_id = st.text_input("Student ID", key="lab_recover_id")
        if not student_id.strip():
            return
        found = find_sessions(log_dir, student_id)
        if not found:
            st.caption("No earlier session files were found for this ID on this computer.")
            return
        st.caption(f"{len(found)} earlier session file(s) found for this ID, newest first.")
        for path in found:
            bundle = export_bundle(path, export_dir)
            st.download_button(
                f"Download {bundle.name}", data=bundle.read_bytes(), file_name=bundle.name,
                mime="application/zip", key=f"lab_recover_{path.stem}",
            )


def _load_package(project_root: Path, db_dir: str) -> None:
    """Students load the class package their instructor gave them."""
    with st.expander("Load a package from your instructor"):
        st.caption(
            "Your instructor gives you one file for the class. Loading it sets up the exercises, "
            "the tutor's course material and the class settings on this computer."
        )
        upload = st.file_uploader("Class package (.zip)", type=["zip"], key="lab_package_upload")

        def load() -> None:
            outcome = load_package_bytes(upload.getvalue(), project_root, db_dir)
            st.session_state["lab_package_msg"] = (outcome.ok, outcome.lines)

        st.button("Load package", key="lab_package_load", on_click=load, disabled=upload is None)
        _, lines = st.session_state.pop("lab_package_msg", (None, []))
        show = {"ok": st.success, "warn": st.warning, "error": st.error}
        for kind, line in lines:
            show.get(kind, st.info)(plain(line))  # titles and file names come from the package: show them as written


def _start_form(project_root: Path, db_dir: str, model: str, log_dir: Path, export_dir: Optional[Path] = None) -> None:
    settings, settings_warning = load_settings(project_root / "data")
    if settings_warning:
        st.warning(settings_warning)
    exercises = visible_exercises(list_exercises(project_root / "data" / "exercises"), settings)
    if not exercises:
        if list_exercises(project_root / "data" / "exercises"):
            st.warning("None of the installed exercises matches this class's settings. Tell your instructor.")
        else:
            st.warning("No exercises are installed for this class. Ask your instructor for the class package.")
        return
    if settings.package_hash:
        st.caption(f"Class package: {plain(settings.title or 'untitled')} ({plain(settings.package_hash[:12])})")
    notice = privacy_notice(log_dir, OLLAMA_URL, model, export_dir)
    st.info(notice[0])
    with st.expander("What is saved about you, and who reads it", expanded=settings.require_privacy_ack):
        for line in notice[1:]:
            st.markdown(f"- {plain(line)}")
    cloud_blocked = is_cloud_model(model) and not settings.allow_cloud_models
    if cloud_blocked:
        st.error(CLOUD_BLOCKED)
    elif is_cloud_model(model):
        st.warning(CLOUD_WARNING)
    audience_fixed = settings.audience != "student_chooses"
    # Practice walk-throughs come first: they teach the commands the graded labs use.
    exercises = sorted(exercises, key=lambda ex: (ex.mode != "practice", ex.title))
    by_title = {ex.title: ex for ex in exercises}
    by_id = {ex.id: ex for ex in exercises}

    def start() -> None:
        student_id = (st.session_state.get("lab_student_id") or "").strip()
        problem = id_problem(st.session_state.get("lab_student_id"))
        if problem:
            st.session_state["lab_start_error"] = problem
            return
        if may_be_a_name(student_id) and not st.session_state.get("lab_not_my_name"):
            st.session_state["lab_start_error"] = (
                "Student IDs normally have a number in them, and this one has none. Do not use your name. "
                "If this is the ID your instructor gave you, tick the box under the ID and start again."
            )
            return
        if settings.require_privacy_ack and not st.session_state.get("lab_privacy_ack"):
            st.session_state["lab_start_error"] = (
                'Read "What is saved about you, and who reads it" above, tick the box to say you have, and start again.'
            )
            return
        if cloud_blocked:
            st.session_state["lab_start_error"] = CLOUD_BLOCKED
            return
        exercise = by_title[st.session_state["lab_exercise_title"]]
        # A prerequisite that is not installed on this computer is ignored.
        required = exercise.prerequisite_required or settings.require_practice
        practice = by_id.get(exercise.prerequisite) if required else None
        if practice and practice.id not in completed_exercise_ids(log_dir, student_id):
            st.session_state["lab_start_error"] = (
                f'Finish "{practice.title}" first. It teaches the commands this lab uses.'
            )
            return
        world = World.load(project_root / "data" / "worlds" / exercise.world)
        tutor = TutorAgent(
            chat_fn=lambda messages: chat(model, messages, temperature=0.3),
            search_fn=make_search_fn(db_dir),
        )
        log = SessionLog.create(log_dir, student_id)
        _reset_state()
        audience = settings.audience if audience_fixed else AUDIENCES[st.session_state["lab_audience"]]
        st.session_state["lab_session"] = LabSession.start(
            exercise, world, tutor, log, student_id, audience, model,
            ladder=ladder_for(settings, audience), package_hash=settings.package_hash,
        )
        st.session_state["lab_chat"] = []

    with st.form("lab_start_form"):
        st.text_input("Student ID (the one your instructor gave you, not your name or email)", key="lab_student_id")
        st.checkbox(NOT_MY_NAME, key="lab_not_my_name", help="Needed only when your ID has no number in it.")
        if settings.require_privacy_ack:
            st.checkbox(READ_IT, key="lab_privacy_ack")
        st.selectbox("Exercise", list(by_title), key="lab_exercise_title")
        if not audience_fixed:
            st.selectbox("Class level", list(AUDIENCES), key="lab_audience")
        st.form_submit_button("Start session", type="primary", on_click=start)
    error = st.session_state.pop("lab_start_error", None)
    if error:
        st.error(error)
    for ex in exercises:
        practice = by_id.get(ex.prerequisite)
        if practice:
            required = " Required." if ex.prerequisite_required or settings.require_practice else ""
            st.caption(f'Before "{ex.title}", do "{practice.title}".{required}')


def _phase_strip(session: LabSession) -> None:
    phases = phases_used(session.exercise)
    current = phases.index(session.step.phase)
    for col, (i, phase) in zip(st.columns(len(phases)), enumerate(phases)):
        label = PHASE_LABELS[phase]
        if session.finished or i < current:
            col.markdown(f"✅ {label}")
        elif i == current:
            col.markdown(f"**▶ {label}**")
        else:
            col.markdown(f":gray[{label}]")


# A SIEM result with more columns than this does not fit the work column on a small screen.
WIDE_TABLE_COLUMNS = 6


def _siem_console(session: LabSession) -> None:
    st.markdown("#### SIEM console")
    st.caption(
        "Commands: `search`, `where`, `stats`, `table`, `sort`, `head`, joined with `|`. "
        "Example: `search index=web status=200 | stats count by host`"
    )
    with st.form("lab_siem_form"):
        query = st.text_input("siem>", key="lab_siem_query")
        run = st.form_submit_button("Run search")
    if run:
        st.session_state["lab_last_query"] = (query, session.run_query(query))
    last = st.session_state.get("lab_last_query")
    if not last:
        return
    query, result = last
    st.caption(f"Last search: `{query}`")
    if result.error:
        st.code(result.error, language=None)
    elif not result.rows:
        st.caption("No events matched.")
    else:
        st.dataframe(pd.DataFrame(result.rows, columns=result.columns), hide_index=True, use_container_width=True)
        if len(result.columns) > WIDE_TABLE_COLUMNS:
            st.caption(
                f"{len(result.columns)} columns: scroll the table sideways, turn on Wide view at the top, "
                "or keep only the fields you need with `| table field1 field2`."
            )
        if result.truncated:
            st.caption(f"Showing {len(result.rows)} of {result.total} events. Narrow your search to see the rest.")
        else:
            st.caption(f"{result.total} result(s).")


def _text_console(session: LabSession, tool: str) -> None:
    """A console whose output is plain text, exactly as the tool printed it."""
    heading, hint, prompt, button = TEXT_CONSOLES[tool]
    st.markdown(f"#### {heading}")
    if tool == "alerts" and getattr(session.world.alerts, "tuning", None):
        hint = f"{hint} {TUNING_HINT}"
    st.caption(hint)
    if tool in LOCKED_NOTES and not has_change_phase(session.exercise):
        st.caption(NO_FIX_NOTE)
    elif tool in LOCKED_NOTES and not session.response_console_open:
        phases = phases_used(session.exercise)
        opens = min((phases.index(p) for p in CHANGE_PHASES if p in phases), default=len(phases))
        st.caption(LOCKED_NOTES[tool] if phases.index(session.step.phase) < opens else CLOSED_NOTE)
    with st.form(f"lab_{tool}_form"):
        command = st.text_input(prompt, key=f"lab_{tool}_command")
        run = st.form_submit_button(button)
    if run:
        st.session_state[f"lab_last_{tool}"] = (command, session.run_tool(tool, command))
    last = st.session_state.get(f"lab_last_{tool}")
    if last:
        command, result = last
        st.caption(f"Last command: `{command}`")
        st.code(result.text, language=None)


def _consoles(session: LabSession) -> None:
    """One console for each tool the exercise uses, in the order the exercise lists them."""
    for tool in session.exercise.tools:
        if tool == "siem":
            _siem_console(session)
        elif tool == "response":
            if session.response_console_open:
                _response_console(session)
        elif tool in TEXT_CONSOLES:
            _text_console(session, tool)


def _response_console(session: LabSession) -> None:
    st.markdown("#### Response console")
    st.caption("Type `help` to list the available commands.")
    with st.form("lab_response_form"):
        command = st.text_input("response>", key="lab_response_command")
        run = st.form_submit_button("Run command")
    if run:
        st.session_state["lab_last_action"] = (command, session.run_action(command))
    last = st.session_state.get("lab_last_action")
    if last:
        command, result = last
        st.caption(f"Last command: `{command}`")
        st.code(result.message, language=None)


def _command_history(session: LabSession) -> None:
    if not session.command_history:
        return
    with st.expander(f"Command history ({len(session.command_history)})"):
        for item in session.command_history:
            mark = "✗" if item.get("error") else "✓"
            st.text(f"{mark} [{item['tool']}] {item['command']}")


def _answer_box(session: LabSession) -> None:
    step = session.step
    # Feedback belongs to a step and stays visible while the student works on it.
    feedback_step, feedback = st.session_state.get("lab_feedback") or (None, None)
    if feedback_step == step.id:
        st.warning(feedback)
    else:
        st.session_state.pop("lab_feedback", None)

    def record(result) -> bool:
        if not result.accepted:
            st.session_state["lab_feedback"] = (step.id, result.message)
        elif result.model_answer:
            st.session_state["lab_model_answer"] = result.model_answer
        return result.accepted

    def submit_answer() -> None:
        if record(session.submit(st.session_state.get("lab_answer", ""))):
            st.session_state["lab_answer"] = ""

    def done_containing() -> None:
        if record(session.submit("done")):
            for key in ("lab_last_action", "lab_last_firewall", "lab_last_edr", "lab_last_mail", "lab_last_vuln", "lab_last_attack",
                        "lab_last_timeline", "lab_last_directory", "lab_last_tickets", "lab_last_netconfig",
                        "lab_last_backup", "lab_last_patch", "lab_last_mdm", "lab_last_alerts", "lab_last_agent", "lab_last_apps",
                        "lab_last_payments"):
                st.session_state.pop(key, None)

    def next_step() -> None:
        record(session.submit(""))

    if step.response_type == "run":
        st.button("I ran it. Next step", type="primary", key=f"lab_next_{step.id}", on_click=next_step)
        return
    if step.response_type == "action":
        st.button(DONE_LABELS.get(step.phase, DONE_LABEL), type="primary", key=f"lab_done_{step.id}", on_click=done_containing)
        return
    with st.form("lab_answer_form"):
        st.text_area("Your answer", key="lab_answer")
        st.form_submit_button("Submit answer", type="primary", on_click=submit_answer)


def _model_answer() -> None:
    """Practice only: after an accepted answer, show the instructor's model answer once."""
    text = st.session_state.pop("lab_model_answer", None)
    if text:
        st.success(f"**Model answer for the step you just finished:** {text}")


def _tutor_panel(session: LabSession) -> None:
    st.markdown("#### Tutor")
    st.caption("The tutor asks questions and gives pointers. It will not hand you the answer.")
    # Warn from the model this session was started with, not whatever the sidebar shows now.
    if is_cloud_model(session.main_model):
        st.warning(CLOUD_WARNING)
    for turn in st.session_state.get("lab_chat", []):
        with st.chat_message(turn["role"]):
            st.markdown(turn["text"])
            if turn.get("caption"):
                st.caption(turn["caption"])
    if session.finished:
        return

    def ask() -> None:
        question = (st.session_state.get("lab_tutor_input") or "").strip()
        if not question:
            return
        reply = session.ask_tutor(question)
        caption = f"{reply.level_name.replace('_', ' ')} · {SOURCE_LABELS.get(reply.source, reply.source)}"
        chat_log = st.session_state.setdefault("lab_chat", [])
        chat_log.append({"role": "user", "text": question})
        chat_log.append({"role": "assistant", "text": reply.text, "caption": caption})

    st.chat_input("Ask the tutor about this step", key="lab_tutor_input", on_submit=ask)


def _turn_in(session: LabSession, export_dir: Path, label: str) -> None:
    bundle = export_bundle(session.log.path, export_dir)
    st.download_button(
        label, data=bundle.read_bytes(), file_name=bundle.name, mime="application/zip", key=f"lab_dl_{label}"
    )


def hands_on_lab_page(
    project_root: Path,
    db_dir: str,
    model: str,
    log_dir: Optional[Path] = None,
    export_dir: Optional[Path] = None,
) -> None:
    project_root = Path(project_root)
    log_dir = Path(log_dir) if log_dir else project_root / "logs" / "sessions"
    export_dir = Path(export_dir) if export_dir else project_root / "exports" / "turnin"

    st.subheader("Hands-On Lab")
    session: Optional[LabSession] = st.session_state.get("lab_session")
    if session is None:
        st.markdown(
            "Work an incident or a support problem yourself with simulated tools. You run the commands, you decide what to do, "
            "and a tutor coaches you with questions along the way."
        )
        _load_package(project_root, db_dir)
        _start_form(project_root, db_dir, model, log_dir, export_dir)
        _recover_earlier_sessions(log_dir, export_dir)
        return

    st.markdown(f"**{session.exercise.title}**")
    _phase_strip(session)

    if session.is_practice:
        st.info(PRACTICE_NOTE)

    if session.finished:
        _model_answer()
        if session.is_practice:
            st.success("Practice complete. You are ready for the graded lab.")
        else:
            st.success("Exercise complete. Download your turn-in file and submit it to your instructor.")
        _turn_in(session, export_dir, "Download turn-in file")
        with st.expander("Your conversation with the tutor"):
            _tutor_panel(session)
        st.button("Start a new session", on_click=_reset_state)
        return

    # Wide tables (the SIEM's events have many columns) are cut off in the two-thirds column on a small
    # screen. Wide view gives the work area the page's full width and puts the tutor below it.
    if st.toggle("Wide view (tutor below)", key="lab_wide_view",
                 help="Gives tables the full width of the page. The tutor moves below your work."):
        work, tutor = st.container(), st.container()
    else:
        work, tutor = st.columns([2, 1], gap="large")
    with work:
        _model_answer()
        with st.container(border=True):
            st.caption(
                f"Step {session.step_index + 1} of {len(session.exercise.steps)} · {PHASE_LABELS[session.step.phase]}"
            )
            if session.step_index == 0:
                st.markdown(session.exercise.briefing)
            if session.step.teach:
                st.markdown(session.step.teach)
            st.markdown(f"**{session.step.prompt}**")
            if session.step.example_command:
                st.code(session.step.example_command, language=None)
        _consoles(session)
        _command_history(session)
        _answer_box(session)
        with st.expander("Save progress file"):
            st.caption("A copy of your session so far. You can still keep working after downloading it.")
            _turn_in(session, export_dir, "Download progress file")
    with tutor:
        _tutor_panel(session)
